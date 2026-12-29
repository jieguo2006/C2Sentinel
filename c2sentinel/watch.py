# -*- coding: utf-8 -*-
"""Live capture mode: tshark -> flow tracker -> same rules as batch.

Design choices worth knowing:
  * tshark does the parsing; we never implement a packet decoder.
  * A TCP connection is bounded by SYN (start) and FIN/RST (end), so a 5s
    beacon produces 5s samples instead of thousands of packet timestamps.
  * Rules need `min_samples` intervals before they can fire; that is the
    detection latency floor: (min_samples-1) * interval.
  * TLS certificate fields are not captured here, so C2-NET-006 (self-signed)
    is batch-only in v0.1.
"""
from __future__ import annotations

import json
import locale
import queue
import re
import shutil
import subprocess
import threading
import time
from collections import defaultdict
from pathlib import Path

from .engine import build_units, evaluate_units, score_groups
from .report import fmt_ts

FIELDS = [
    "frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport", "udp.dstport", "ip.proto",
    "frame.len", "tcp.len", "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.fin",
    "tcp.flags.reset", "tls.handshake.ja3", "tls.handshake.extensions_server_name",
    "dns.qry.name", "dns.qry.type", "dns.flags.rcode", "dns.flags.response", "dns.id",
    "http.host", "tcp.srcport",
]
IDX = {name: i for i, name in enumerate(FIELDS)}

TSHARK_CANDIDATES = [
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
]


def find_tshark() -> str | None:
    p = shutil.which("tshark")
    if p:
        return p
    for c in TSHARK_CANDIDATES:
        if Path(c).exists():
            return c
    return None


def list_ifaces(tshark: str) -> list[dict]:
    # tshark writes localised interface names in the console codepage; never let
    # a decode error kill the command.
    raw = subprocess.run([tshark, "-D"], capture_output=True, timeout=30).stdout
    text = None
    for enc in ("utf-8", locale.getpreferredencoding(False), "mbcs", "latin-1"):
        try:
            text = raw.decode(enc)
            break
        except (UnicodeDecodeError, LookupError):
            continue
    if text is None:
        text = raw.decode("utf-8", "replace")
    ifaces = []
    for line in text.splitlines():
        m = re.match(r"^(\d+)\.\s+(\S+)\s*(?:\((.*)\))?\s*$", line.strip())
        if m:
            ifaces.append({"index": int(m.group(1)), "device": m.group(2),
                           "name": (m.group(3) or "").strip()})
    return ifaces


def resolve_iface(tshark: str, spec: str) -> str:
    low = spec.strip().lower()
    if low in ("loopback", "lo", "lo0"):
        return r"\Device\NPF_Loopback"
    ifaces = list_ifaces(tshark)
    if low == "auto":
        for i in ifaces:
            n = i["name"].lower()
            if any(k in n for k in ("wi-fi", "wlan", "以太网", "ethernet")):
                return i["device"]
        for i in ifaces:
            if "loopback" in i["name"].lower():
                continue
            return i["device"]
        return r"\Device\NPF_Loopback"
    if spec.strip().isdigit():
        n = int(spec.strip())
        for i in ifaces:
            if i["index"] == n:
                return i["device"]
        raise SystemExit(f"interface #{n} not found")
    for i in ifaces:
        if low in i["name"].lower() or low in i["device"].lower():
            return i["device"]
    return spec  # let tshark decide (accepts a device path)


class FlowTracker:
    def __init__(self, max_samples: int = 600, max_dns: int = 20000,
                 syn_dedup: float = 0.5):
        self.samples: dict[tuple, list] = defaultdict(list)
        self.cur: dict[tuple, dict] = {}
        self.meta: dict[tuple, dict] = defaultdict(dict)
        self.dns: list[dict] = []
        self.packets = 0
        self.max_samples = max_samples
        self.max_dns = max_dns
        # Loopback capture (and SYN retransmits) can deliver the same SYN twice a
        # few ms apart. Treat a SYN inside this window as a duplicate, otherwise
        # one beacon becomes two samples and every interval statistic is garbage.
        self.syn_dedup = syn_dedup

    def _close(self, key):
        c = self.cur.pop(key, None)
        if not c or (c["out"] + c["in"]) <= 0:
            return
        bucket = self.samples[key]
        bucket.append((c["start"], c["out"], c["in"], max(c["last"] - c["start"], 0.0)))
        if len(bucket) > self.max_samples:
            del bucket[0]

    def on_tcp(self, ts, key, length, syn, ack, fin, rst):
        if syn and not ack:
            c = self.cur.get(key)
            if c is not None and (ts - c["start"]) < self.syn_dedup:
                return  # duplicate SYN (loopback duplicate or retransmit)
            self._close(key)
            self.cur[key] = {"start": ts, "last": ts, "out": length, "in": 0}
            return
        c = self.cur.get(key)
        if c is None:
            # A packet without an observed SYN is either a tail of a connection
            # that started before capture, or a duplicate copy. Starting a new
            # sample here would fabricate a 1-packet "connection" and wreck the
            # interval statistics, so ignore it.
            return
        c["out"] += length
        c["last"] = ts
        if fin or rst:
            self._close(key)

    def on_tcp_rev(self, ts, key, length):
        """Server -> client bytes, attributed to the client-initiated flow."""
        c = self.cur.get(key)
        if c is None:
            return
        c["in"] += length
        c["last"] = max(c["last"], ts)

    def on_udp(self, ts, key, length):
        bucket = self.samples[key]
        # keep the same 4-tuple shape as TCP samples: (start, out, in, duration)
        bucket.append((ts, length, 0, 0.0))
        if len(bucket) > self.max_samples:
            del bucket[0]

    def on_dns(self, rec):
        self.dns.append(rec)
        if len(self.dns) > self.max_dns:
            del self.dns[: len(self.dns) - self.max_dns]

    def on_tls_cert(self, server_ip, server_port, client_ip, issuer, subject):
        """Kept for callers that already parsed a certificate (TLS 1.2 only)."""
        try:
            port = int(float(server_port))
        except (TypeError, ValueError):
            return
        if not port or not issuer:
            return
        key = (client_ip, server_ip, port, "tcp")
        self.meta[key]["issuer"] = issuer
        self.meta[key]["subject"] = subject or ""

    def records(self) -> list[dict]:
        out = []
        for key, bucket in self.samples.items():
            meta = self.meta.get(key, {})
            for item in bucket:
                if len(item) == 4:
                    ts, bout, bin_, dur = item
                else:  # tolerate old 2-tuple samples
                    ts, bout = item
                    bin_, dur = 0, 0.0
                out.append({
                    "ts": ts, "src": key[0], "dst": key[1], "dport": key[2],
                    "proto": key[3], "bytes_out": bout, "bytes_in": bin_,
                    "duration": dur, "ja3": meta.get("ja3"),
                    "sni": meta.get("sni"), "host": meta.get("host"),
                    "self_signed": meta.get("self_signed"),
                })
        # Open connections are reported as a provisional sample so long-lived
        # sessions are visible before they close (meterpreter/Chisel style).
        import time as _time
        now = _time.time()
        for key, c in self.cur.items():
            meta = self.meta.get(key, {})
            end = max(c["last"], now) if c["last"] else now
            out.append({
                "ts": c["start"], "src": key[0], "dst": key[1], "dport": key[2],
                "proto": key[3], "bytes_out": c["out"], "bytes_in": c["in"],
                "duration": max(end - c["start"], 0.001),
                "ja3": meta.get("ja3"), "sni": meta.get("sni"),
                "host": meta.get("host"), "self_signed": meta.get("self_signed"),
            })
        return out

    def groups(self) -> int:
        return len(self.samples)


def _parse_line(line: str) -> dict | None:
    parts = line.rstrip("\r\n").split("\t")
    if len(parts) < len(FIELDS):
        parts += [""] * (len(FIELDS) - len(parts))
    ts = parts[IDX["frame.time_epoch"]]
    try:
        ts = float(ts)
    except ValueError:
        return None
    return {
        "ts": ts,
        "src": parts[IDX["ip.src"]] or "?",
        "dst": parts[IDX["ip.dst"]] or "?",
        "tcp_dport": parts[IDX["tcp.dstport"]],
        "udp_dport": parts[IDX["udp.dstport"]],
        "proto": parts[IDX["ip.proto"]],
        "frame_len": parts[IDX["frame.len"]],
        "tcp_len": parts[IDX["tcp.len"]],
        "syn": parts[IDX["tcp.flags.syn"]],
        "ack": parts[IDX["tcp.flags.ack"]],
        "fin": parts[IDX["tcp.flags.fin"]],
        "rst": parts[IDX["tcp.flags.reset"]],
        "ja3": parts[IDX["tls.handshake.ja3"]],
        "sni": parts[IDX["tls.handshake.extensions_server_name"]],
        "qname": parts[IDX["dns.qry.name"]],
        "qtype": parts[IDX["dns.qry.type"]],
        "rcode": parts[IDX["dns.flags.rcode"]],
        "dns_response": parts[IDX["dns.flags.response"]],
        "dns_id": parts[IDX["dns.id"]],
        "host": parts[IDX["http.host"]],
        "tcp_srcport": parts[IDX["tcp.srcport"]],
    }


def _flag(v: str) -> bool:
    return v.strip().lower() in ("1", "true", "t")


def _proto(v: str) -> str:
    return {"6": "tcp", "17": "udp", "1": "icmp"}.get(v.strip(), v.strip() or "?")


def _int(v: str) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def _reader(proc, q: "queue.Queue[str|None]"):
    try:
        for line in proc.stdout:
            q.put(line)
    finally:
        q.put(None)


def _evaluate(tracker, rules, min_samples, fired, cooldown, verbose):
    flows = tracker.records()
    units = build_units(flows, tracker.dns, [])
    units = [u for u in units
             if u["scope"] != "flow_group" or u["feats"]["connections"] >= min_samples]
    alerts = evaluate_units(rules, units)
    groups = score_groups(alerts)
    gmap = {(g["scope"], g["group"]): g for g in groups}
    now = time.time()
    fresh = []
    for a in alerts:
        key = (a["rule_id"], a["group"])
        if now - fired.get(key, 0) < cooldown:
            continue
        fired[key] = now
        g = gmap[(a["scope"], a["group"])]
        fresh.append((a, g))
    return fresh


def run_watch(rules, iface_spec, bpf="tcp or udp", display="", min_samples=12,
              eval_interval=2.0, cooldown=60.0, duration=0, jsonl_path=None,
              verbose=False, max_samples=600):
    tshark = find_tshark()
    if not tshark:
        raise SystemExit("tshark not found; install Wireshark or add it to PATH")
    iface = resolve_iface(tshark, iface_spec)

    cmd = [tshark, "-i", iface, "-l", "-n", "-T", "fields",
           "-E", "separator=/t", "-E", "occurrence=f"]
    for f in FIELDS:
        cmd += ["-e", f]
    if bpf:
        cmd += ["-f", bpf]
    if display:
        cmd += ["-Y", display]

    print(f"[*] tshark  : {tshark}")
    print(f"[*] iface   : {iface}")
    print(f"[*] bpf     : {bpf or '-'}")
    print(f"[*] filter  : {display or '-'}")
    print(f"[*] rules   : {len(rules)}   min_samples={min_samples}  "
          f"cooldown={cooldown:.0f}s")
    print(f"[*] latency : first alert needs >= {min_samples} connections per group")
    print("[*] Ctrl+C to stop\n")

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, encoding="utf-8", errors="replace", bufsize=1)
    q: queue.Queue = queue.Queue()
    threading.Thread(target=_reader, args=(proc, q), daemon=True).start()

    tracker = FlowTracker(max_samples=max_samples)
    fired: dict[tuple, float] = {}
    started = time.time()
    last_eval = 0.0
    last_beat = 0.0
    packets = 0

    jsonl = open(jsonl_path, "a", encoding="utf-8") if jsonl_path else None
    try:
        while True:
            if duration and time.time() - started >= duration:
                break
            try:
                line = q.get(timeout=0.5)
            except queue.Empty:
                line = ""
            if line is None:
                print("[!] tshark stream closed")
                break
            if line:
                rec = _parse_line(line)
                if rec:
                    packets += 1
                    tracker.packets = packets
                    if rec["qname"]:
                        is_resp = rec["dns_response"].strip().lower() in ("1", "true", "t")
                        tracker.on_dns({
                            "ts": rec["ts"],
                            "src": rec["src"],
                            "client": rec["dst"] if is_resp else rec["src"],
                            "qname": rec["qname"],
                            "qtype": {"16": "TXT", "1": "A", "28": "AAAA"}.get(rec["qtype"], rec["qtype"]),
                            "rcode": rec["rcode"],
                            "kind": "response" if is_resp else "query",
                            "id": rec["dns_id"],
                        })
                    elif _proto(rec["proto"]) == "tcp":
                        dport = _int(rec["tcp_dport"])
                        sport = _int(rec["tcp_srcport"])
                        key = (rec["src"], rec["dst"], dport, "tcp")
                        rev = (rec["dst"], rec["src"], sport, "tcp")
                        if key in tracker.cur or _flag(rec["syn"]):
                            if dport:
                                if rec["ja3"]:
                                    tracker.meta[key]["ja3"] = rec["ja3"]
                                if rec["sni"]:
                                    tracker.meta[key]["sni"] = rec["sni"]
                                if rec["host"]:
                                    tracker.meta[key]["host"] = rec["host"]
                                tracker.on_tcp(rec["ts"], key, _int(rec["tcp_len"]),
                                               _flag(rec["syn"]), _flag(rec["ack"]),
                                               _flag(rec["fin"]), _flag(rec["rst"]))
                        elif rev in tracker.cur:
                            tracker.on_tcp_rev(rec["ts"], rev, _int(rec["tcp_len"]))
                    else:
                        dport = _int(rec["udp_dport"])
                        if dport:
                            key = (rec["src"], rec["dst"], dport, _proto(rec["proto"]))
                            tracker.on_udp(rec["ts"], key, _int(rec["frame_len"]))

            now = time.time()
            if now - last_eval >= eval_interval:
                last_eval = now
                for alert, group in _evaluate(tracker, rules, min_samples, fired,
                                              cooldown, verbose):
                    stamp = time.strftime("%H:%M:%S")
                    attack = ",".join(alert["attack"]) if alert["attack"] else "-"
                    print(f"[{stamp}] {group['verdict']:<8} {group['score']:<4} "
                          f"{alert['scope']:<10} {alert['group']}")
                    print(f"           {alert['rule_id']}  {alert['rule_name']}  "
                          f"+{alert['score']}  [{attack}]")
                    if verbose:
                        for t in alert["matches"]:
                            if t["passed"]:
                                print(f"             {t['feature']} = {t['actual']} "
                                      f"({t['op']} {t['expected']})")
                    if jsonl:
                        jsonl.write(json.dumps({"alert": alert, "group_score": group["score"],
                                                "verdict": group["verdict"]},
                                               ensure_ascii=False, default=str) + "\n")
                        jsonl.flush()

            if now - last_beat >= 30:
                last_beat = now
                print(f"[{time.strftime('%H:%M:%S')}] ... packets={packets} "
                      f"groups={tracker.groups()} dns={len(tracker.dns)} "
                      f"alerts={len(fired)}")
    except KeyboardInterrupt:
        print("\n[*] stopped by user")
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            proc.kill()
        if jsonl:
            jsonl.close()
    print(f"[*] captured {packets} packets across {tracker.groups()} flow groups; "
          f"{len(fired)} alert(s) fired")
