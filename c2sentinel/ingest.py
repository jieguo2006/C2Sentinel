# -*- coding: utf-8 -*-
"""Input adapters: tshark TSV, Zeek conn/dns, JSONL, CSV.

All of them produce the same three record shapes the engine expects. Parsing is
permissive on purpose: a missing column becomes None, a bad row is counted and
skipped, and the caller can report the coverage.
"""
from __future__ import annotations

import csv
import json
import pathlib

TSHARK_COLS = ["ts", "src", "dst", "dport", "proto", "bytes_out", "bytes_in",
               "duration", "ja3", "sni", "self_signed", "host"]

ZEEK_CONN_MAP = {
    "ts": "ts", "id.orig_h": "src", "id.resp_h": "dst", "id.resp_p": "dport",
    "proto": "proto", "orig_bytes": "bytes_out", "resp_bytes": "bytes_in",
    "duration": "duration", "ja3": "ja3", "server_name": "sni",
}
ZEEK_DNS_MAP = {
    "ts": "ts", "id.orig_h": "src", "query": "qname",
    "qtype_name": "qtype", "rcode_name": "rcode",
}


def _num(v, default=0.0):
    if v is None:
        return default
    s = str(v).strip()
    if s in ("", "-", "(empty)"):
        return default
    try:
        return float(s)
    except ValueError:
        return default


def _opt(v):
    if v is None:
        return None
    s = str(v).strip()
    return None if s in ("", "-", "(empty)", "N/A") else s


def _proto(v) -> str:
    s = str(v).strip().lower()
    return {"6": "tcp", "17": "udp", "1": "icmp"}.get(s, s or "?")


def _dport(v) -> int:
    try:
        return int(float(str(v).strip()))
    except (TypeError, ValueError):
        return 0


def _bool(v):
    s = str(v).strip().lower()
    if s in ("t", "true", "1", "yes"):
        return True
    if s in ("f", "false", "0", "no"):
        return False
    return None


def parse_tsv_line(cols: list[str], parts: list[str]) -> dict:
    row = dict(zip(cols, parts))
    return {
        "ts": _num(row.get("ts"), 0.0),
        "src": row.get("src") or "?",
        "dst": row.get("dst") or "?",
        "dport": _dport(row.get("dport")),
        "proto": _proto(row.get("proto")),
        "bytes_out": _num(row.get("bytes_out")),
        "bytes_in": _num(row.get("bytes_in")),
        "duration": _num(row.get("duration"), None) if _opt(row.get("duration")) else None,
        "ja3": _opt(row.get("ja3")),
        "sni": _opt(row.get("sni")),
        "self_signed": _bool(row.get("self_signed")),
        "tls_untrusted": _bool(row.get("tls_untrusted")),
        "host": _opt(row.get("host")),
    }


def _read_tsv(path: pathlib.Path, delim: str = "\t") -> dict:
    flows, skipped = [], 0
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
        rows = [line.rstrip("\r\n").split(delim) for line in f if line.strip()]
    if not rows:
        return {"flows": [], "dns": [], "events": [], "skipped": 0}
    cols = TSHARK_COLS
    first = rows[0]
    if first[0].strip().lower() in ("ts", "frame.time_epoch", "time"):
        header = [c.strip() for c in first]
        alias = {"frame.time_epoch": "ts", "ip.src": "src", "ip.dst": "dst",
                 "tcp.dstport": "dport", "udp.dstport": "dport", "ip.proto": "proto",
                 "frame.len": "bytes_out"}
        cols = [alias.get(c, c) for c in header]
        rows = rows[1:]
    for parts in rows:
        if len(parts) < 4:
            skipped += 1
            continue
        try:
            rec = parse_tsv_line(cols, parts)
        except Exception:  # noqa: BLE001 - one bad row must not kill the scan
            skipped += 1
            continue
        if rec["ts"] <= 0:
            skipped += 1
            continue
        flows.append(rec)
    return {"flows": flows, "dns": [], "events": [], "skipped": skipped}


def _zeek(path: pathlib.Path, mapping: dict, kind: str) -> dict:
    flows, dns, skipped = [], [], 0
    fields: list[str] | None = None
    with path.open("r", encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#") or not fields:
                continue
            parts = line.split("\t")
            if len(parts) != len(fields):
                skipped += 1
                continue
            raw = dict(zip(fields, parts))
            if kind == "conn":
                rec = {
                    "ts": _num(raw.get("ts")),
                    "src": raw.get("id.orig_h", "?"),
                    "dst": raw.get("id.resp_h", "?"),
                    "dport": _dport(raw.get("id.resp_p")),
                    "proto": _proto(raw.get("proto")),
                    "bytes_out": _num(raw.get("orig_bytes")),
                    "bytes_in": _num(raw.get("resp_bytes")),
                    "duration": _num(raw.get("duration"), None),
                    "ja3": _opt(raw.get("ja3")),
                    "sni": _opt(raw.get("server_name")),
                    "self_signed": _bool(raw.get("validation_status") == "self signed"),
                }
                if rec["ts"] <= 0:
                    skipped += 1
                    continue
                flows.append(rec)
            else:
                rec = {
                    "ts": _num(raw.get("ts")),
                    "src": raw.get("id.orig_h", "?"),
                    "qname": _opt(raw.get("query")) or "",
                    "qtype": _opt(raw.get("qtype_name")) or "",
                    "rcode": _opt(raw.get("rcode_name")) or "",
                }
                if rec["ts"] <= 0 or not rec["qname"]:
                    skipped += 1
                    continue
                dns.append(rec)
    return {"flows": flows, "dns": dns, "events": [], "skipped": skipped}


def _jsonl(path: pathlib.Path) -> dict:
    flows, dns, events, skipped = [], [], [], 0
    with path.open("r", encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue
            kind = obj.get("kind", "flow")
            if kind == "flow":
                flows.append({
                    "ts": _num(obj.get("ts")), "src": obj.get("src", "?"),
                    "dst": obj.get("dst", "?"), "dport": _dport(obj.get("dport")),
                    "proto": _proto(obj.get("proto")),
                    "bytes_out": _num(obj.get("bytes_out")),
                    "bytes_in": _num(obj.get("bytes_in")),
                    "duration": _num(obj.get("duration"), None),
                    "ja3": _opt(obj.get("ja3")), "sni": _opt(obj.get("sni")),
                    "self_signed": obj.get("self_signed"),
                })
            elif kind == "dns":
                dns.append({
                    "ts": _num(obj.get("ts")), "src": obj.get("src", "?"),
                    "qname": obj.get("qname", ""), "qtype": obj.get("qtype", ""),
                    "rcode": obj.get("rcode", ""),
                })
            else:
                events.append({"kind": kind, "ts": _num(obj.get("ts")),
                               "fields": obj.get("fields", {})})
    return {"flows": flows, "dns": dns, "events": events, "skipped": skipped}


def detect_format(path: pathlib.Path) -> str:
    name = path.name.lower()
    if name.endswith(".jsonl") or name.endswith(".json"):
        return "jsonl"
    if name.startswith("conn") and name.endswith(".log"):
        return "zeek-conn"
    if name.startswith("dns") and name.endswith(".log"):
        return "zeek-dns"
    if name.endswith(".csv"):
        return "csv"
    with path.open("r", encoding="utf-8-sig", errors="replace") as f:
        head = f.readline()
    if head.startswith("#fields") and "\tquery\t" in head:
        return "zeek-dns"
    if head.startswith("#fields") and "\tid.orig_h\t" in head:
        return "zeek-conn"
    if head.lstrip().startswith("{"):
        return "jsonl"
    return "tshark"


def load_events(path: str) -> list[dict]:
    """Load host events as JSONL (kind/ts/fields)."""
    p = pathlib.Path(path)
    if not p.exists():
        raise FileNotFoundError(path)
    out = []
    with p.open("r", encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            out.append({"kind": obj.get("kind", "event"), "ts": obj.get("ts"),
                        "fields": obj.get("fields", {})})
    return out


def load_dns(path: str) -> list[dict]:
    """Load a DNS sidecar (ts client qname qtype rcode kind) produced by pcap2flows."""
    p = pathlib.Path(path)
    if not p.exists():
        raise FileNotFoundError(path)
    rows, out = [], []
    with p.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
        for line in f:
            if not line.strip():
                continue
            rows.append(line.rstrip("\r\n").split("\t"))
    if not rows:
        return out
    cols = [c.strip().lower() for c in rows[0]]
    if cols[0] not in ("ts", "frame.time_epoch"):
        cols = ["ts", "client", "qname", "qtype", "rcode", "kind", "id"]
    else:
        rows = rows[1:]
    for parts in rows:
        row = dict(zip(cols, parts))
        qname = _opt(row.get("qname")) or ""
        if not qname:
            continue
        out.append({
            "ts": _num(row.get("ts")),
            "src": row.get("client") or "?",
            "client": row.get("client") or "?",
            "qname": qname,
            "qtype": _opt(row.get("qtype")) or "",
            "rcode": _opt(row.get("rcode")) or "",
            "kind": (row.get("kind") or "query").strip().lower(),
            "id": _opt(row.get("id")),
        })
    return out


def load(path: str, fmt: str = "auto") -> dict:
    p = pathlib.Path(path)
    if not p.exists():
        raise FileNotFoundError(path)
    fmt = detect_format(p) if fmt in ("auto", None) else fmt
    if fmt == "tshark":
        res = _read_tsv(p, "\t")
    elif fmt == "csv":
        res = _read_tsv(p, ",")
    elif fmt == "zeek-conn":
        res = _zeek(p, ZEEK_CONN_MAP, "conn")
    elif fmt == "zeek-dns":
        res = _zeek(p, ZEEK_DNS_MAP, "dns")
    elif fmt == "jsonl":
        res = _jsonl(p)
    else:
        raise ValueError(f"unknown format: {fmt}")
    res["format"] = fmt
    res["path"] = str(p)
    return res
