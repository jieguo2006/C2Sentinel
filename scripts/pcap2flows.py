#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pcap -> flow TSV, using tshark for decoding and the same tracker as live mode.

Why not `tshark -T fields | one row per packet`: the engine's features are about
*connections* (interval, payload size), not packets. This script replays the pcap
through FlowTracker so a 5s beacon becomes one row per 5s, exactly like `watch`.

Usage:
    python scripts/pcap2flows.py --pcap samples/lab_beacon.pcapng --out samples/lab_beacon.tsv
    python scripts/pcap2flows.py --pcap x.pcapng --filter "tcp.dstport==8443"
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from c2sentinel.watch import (FIELDS, FlowTracker, _flag, _parse_line,  # noqa: E402
                              _proto, find_tshark)

HEADER = ["ts", "src", "dst", "dport", "proto", "bytes_out", "bytes_in",
          "duration", "ja3", "sni", "self_signed", "host"]
DNS_HEADER = ["ts", "client", "qname", "qtype", "rcode", "kind", "id"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--filter", default="", help="display filter (-Y)")
    ap.add_argument("--bpf", default="tcp or udp", help="capture filter (-f), pcap only")
    args = ap.parse_args()

    tshark = find_tshark()
    if not tshark:
        print("tshark not found", file=sys.stderr)
        return 2

    cmd = [tshark, "-r", args.pcap, "-n", "-T", "fields",
           "-E", "separator=/t", "-E", "occurrence=f"]
    for f in FIELDS:
        cmd += ["-e", f]
    if args.filter:
        cmd += ["-Y", args.filter]

    proc = subprocess.run(cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=600)
    if proc.returncode != 0:
        print(f"tshark failed: {proc.stderr[:400]}", file=sys.stderr)
        return 2

    tracker = FlowTracker()
    packets = 0
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        rec = _parse_line(line)
        if not rec:
            continue
        packets += 1
        if rec["qname"]:
            is_resp = rec["dns_response"].strip().lower() in ("1", "true", "t")
            tracker.on_dns({"ts": rec["ts"], "src": rec["src"],
                            "client": rec["dst"] if is_resp else rec["src"],
                            "qname": rec["qname"], "qtype": rec["qtype"],
                            "rcode": rec["rcode"],
                            "kind": "response" if is_resp else "query",
                            "id": rec["dns_id"]})
        elif _proto(rec["proto"]) == "tcp":
            dport = int(float(rec["tcp_dport"] or 0))
            sport = int(float(rec["tcp_srcport"] or 0))
            key = (rec["src"], rec["dst"], dport, "tcp")
            rev = (rec["dst"], rec["src"], sport, "tcp")
            if key in tracker.cur or _flag(rec["syn"]):
                if not dport:
                    continue
                if rec["ja3"]:
                    tracker.meta[key]["ja3"] = rec["ja3"]
                if rec["sni"]:
                    tracker.meta[key]["sni"] = rec["sni"]
                if rec["host"]:
                    tracker.meta[key]["host"] = rec["host"]
                tracker.on_tcp(rec["ts"], key, int(float(rec["tcp_len"] or 0)),
                               _flag(rec["syn"]), _flag(rec["ack"]),
                               _flag(rec["fin"]), _flag(rec["rst"]))
            elif rev in tracker.cur:
                tracker.on_tcp_rev(rec["ts"], rev, int(float(rec["tcp_len"] or 0)))
        else:
            dport = int(float(rec["udp_dport"] or 0))
            if dport:
                tracker.on_udp(rec["ts"], (rec["src"], rec["dst"], dport,
                                           _proto(rec["proto"])),
                               int(float(rec["frame_len"] or 0)))

    rows = tracker.records()
    rows.sort(key=lambda r: r["ts"])
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="\n") as f:
        f.write("\t".join(HEADER) + "\n")
        for r in rows:
            f.write("\t".join([
                f"{r['ts']:.3f}", r["src"], r["dst"], str(r["dport"]), r["proto"],
                str(r["bytes_out"]), str(r["bytes_in"]),
                "-" if r["duration"] is None else str(r["duration"]),
                r["ja3"] or "-", r["sni"] or "-",
                "T" if r["self_signed"] else "F",
                r.get("host") or "-",
            ]) + "\n")

    dns_rows = sorted(tracker.dns, key=lambda r: r["ts"])
    if dns_rows:
        dns_out = out.with_suffix(out.suffix + ".dns.tsv")
        with dns_out.open("w", encoding="utf-8", newline="\n") as f:
            f.write("\t".join(DNS_HEADER) + "\n")
            for r in dns_rows:
                f.write("\t".join([
                    f"{r['ts']:.3f}", r.get("client") or r["src"], r["qname"],
                    str(r.get("qtype", "")), str(r.get("rcode", "")),
                    r.get("kind", "query"), str(r.get("id", "")),
                ]) + "\n")
        print(f"dns rows={len(dns_rows)} -> {dns_out}")

    groups = len(tracker.samples)
    print(f"packets={packets} flow_groups={groups} rows={len(rows)} -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
