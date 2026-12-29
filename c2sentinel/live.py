# -*- coding: utf-8 -*-
"""Live capture session that the web UI can start/stop and poll.

Same pipeline as `watch`, but stateful: it keeps the latest groups and a bounded
alert log, and exposes a thread-safe snapshot for the HTTP layer.
"""
from __future__ import annotations

import queue
import subprocess
import threading
import time

from .engine import build_units, evaluate_units, score_groups
from .watch import (FIELDS, FlowTracker, _flag, _int, _parse_line, _proto,
                    find_tshark, resolve_iface)


class LiveSession:
    def __init__(self, rules, iface="auto", bpf="tcp or udp", display="",
                 min_samples=12, eval_interval=2.0, cooldown=60.0,
                 max_samples=600, events_path=None):
        self.rules = rules
        self.iface = iface
        self.bpf = bpf
        self.display = display
        self.min_samples = int(min_samples)
        self.eval_interval = float(eval_interval)
        self.cooldown = float(cooldown)
        self.max_samples = int(max_samples)
        self.events_path = events_path

        self.lock = threading.Lock()
        self.tracker = FlowTracker(max_samples=max_samples)
        self.events: list[dict] = []
        self._events_pos = 0
        self.fired: dict[tuple, float] = {}
        self.log: list[dict] = []
        self.status = "idle"
        self.error: str | None = None
        self.resolved_iface: str | None = None
        self.started_at: float | None = None
        self.packets = 0

        self._proc: subprocess.Popen | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._view = {"groups": [], "alerts": [], "stats": {}}

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        if self.status == "running":
            return
        tshark = find_tshark()
        if not tshark:
            raise RuntimeError("tshark not found (install Wireshark / add to PATH)")
        iface = resolve_iface(tshark, self.iface)
        cmd = [tshark, "-i", iface, "-l", "-n", "-T", "fields",
               "-E", "separator=/t", "-E", "occurrence=f"]
        for f in FIELDS:
            cmd += ["-e", f]
        if self.bpf:
            cmd += ["-f", self.bpf]
        if self.display:
            cmd += ["-Y", self.display]

        self._proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, text=True,
                                      encoding="utf-8", errors="replace", bufsize=1)
        self._stop.clear()
        self.resolved_iface = iface
        self.started_at = time.time()
        self.status = "running"
        self.error = None
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        if self.events_path:
            threading.Thread(target=self._tail_events, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        if self._proc:
            try:
                self._proc.terminate()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=3)
        self.status = "stopped"

    # -- host events -------------------------------------------------------
    def _tail_events(self):
        """Tail a JSONL event file (Sysmon converted by scripts/sysmon2jsonl.py)."""
        import json
        import os
        while not self._stop.is_set():
            try:
                if self.events_path and os.path.exists(self.events_path):
                    size = os.path.getsize(self.events_path)
                    if size < self._events_pos:      # truncated/rotated
                        self._events_pos = 0
                    if size > self._events_pos:
                        with open(self.events_path, "r", encoding="utf-8-sig",
                                  errors="replace") as f:
                            f.seek(self._events_pos)
                            for line in f:
                                line = line.strip()
                                if not line:
                                    continue
                                try:
                                    obj = json.loads(line)
                                except json.JSONDecodeError:
                                    continue
                                self.events.append({
                                    "kind": obj.get("kind", "event"),
                                    "ts": obj.get("ts"),
                                    "fields": obj.get("fields", {}),
                                })
                            self._events_pos = f.tell()
                        if len(self.events) > 5000:
                            self.events = self.events[-5000:]
            except OSError:
                pass
            time.sleep(0.5)

    # -- worker ------------------------------------------------------------
    def _run(self) -> None:
        q: queue.Queue = queue.Queue()

        def reader():
            try:
                for line in self._proc.stdout:
                    q.put(line)
            finally:
                q.put(None)

        threading.Thread(target=reader, daemon=True).start()
        last_eval = 0.0
        while not self._stop.is_set():
            try:
                line = q.get(timeout=0.4)
            except queue.Empty:
                line = ""
            if line is None:
                break
            if line:
                self._handle(line)
            now = time.time()
            if now - last_eval >= self.eval_interval:
                last_eval = now
                self._evaluate(now)
            if self._proc.poll() is not None and q.empty():
                break
        self.status = "stopped" if not self._stop.is_set() else "idle"

    def _handle(self, line: str) -> None:
        rec = _parse_line(line)
        if not rec:
            return
        self.packets += 1
        if rec["qname"]:
            is_resp = rec["dns_response"].strip().lower() in ("1", "true", "t")
            self.tracker.on_dns({
                "ts": rec["ts"], "src": rec["src"],
                "client": rec["dst"] if is_resp else rec["src"],
                "qname": rec["qname"],
                "qtype": {"16": "TXT", "1": "A", "28": "AAAA"}.get(rec["qtype"], rec["qtype"]),
                "rcode": rec["rcode"],
                "kind": "response" if is_resp else "query",
                "id": rec["dns_id"],
            })
            return
        if _proto(rec["proto"]) != "tcp":
            dport = _int(rec["udp_dport"])
            if dport:
                self.tracker.on_udp(rec["ts"], (rec["src"], rec["dst"], dport,
                                                _proto(rec["proto"])),
                                    _int(rec["frame_len"]))
            return
        dport = _int(rec["tcp_dport"])
        sport = _int(rec["tcp_srcport"])
        key = (rec["src"], rec["dst"], dport, "tcp")
        rev = (rec["dst"], rec["src"], sport, "tcp")
        if key in self.tracker.cur or _flag(rec["syn"]):
            if not dport:
                return
            if rec["ja3"]:
                self.tracker.meta[key]["ja3"] = rec["ja3"]
            if rec["sni"]:
                self.tracker.meta[key]["sni"] = rec["sni"]
            if rec["host"]:
                self.tracker.meta[key]["host"] = rec["host"]
            self.tracker.on_tcp(rec["ts"], key, _int(rec["tcp_len"]),
                                _flag(rec["syn"]), _flag(rec["ack"]),
                                _flag(rec["fin"]), _flag(rec["rst"]))
        elif rev in self.tracker.cur:
            self.tracker.on_tcp_rev(rec["ts"], rev, _int(rec["tcp_len"]))

    def _evaluate(self, now: float) -> None:
        flows = self.tracker.records()
        units = build_units(flows, self.tracker.dns, list(self.events))
        units = [u for u in units
                 if u["scope"] != "flow_group"
                 or u["feats"]["connections"] >= self.min_samples]
        alerts = evaluate_units(self.rules, units)
        groups = score_groups(alerts)
        gmap = {(g["scope"], g["group"]): g for g in groups}
        for a in alerts:
            key = (a["rule_id"], a["group"])
            if now - self.fired.get(key, 0) < self.cooldown:
                continue
            self.fired[key] = now
            g = gmap[(a["scope"], a["group"])]
            self.log.append({
                "time": now,
                "rule_id": a["rule_id"],
                "rule_name": a["rule_name"],
                "group": a["group"],
                "score": a["score"],
                "verdict": g["verdict"],
                "attack": a["attack"],
            })
        if len(self.log) > 200:
            self.log = self.log[-200:]

        self._view = {
            "groups": groups,
            "alerts": self.log,
            "stats": {
                "packets": self.packets,
                "groups": len(groups),
                "dns": len(self.tracker.dns),
                "alerts": len(self.fired),
                "events": len(self.events),
                "uptime": int(now - (self.started_at or now)),
            },
        }

    # -- read --------------------------------------------------------------
    def snapshot(self) -> dict:
        return {
            "mode": "live",
            "status": self.status,
            "iface": self.resolved_iface,
            "error": self.error,
            "groups": self._view.get("groups", []),
            "alerts": self._view.get("alerts", []),
            "stats": self._view.get("stats", {}),
        }
