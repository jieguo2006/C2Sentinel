# -*- coding: utf-8 -*-
"""Sysmon XML -> C2Sentinel JSONL events.

Input is what `wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml` prints:
one <Events><Event>...</Event>...</Events> document, or a stream of <Event>.

Only fields that arrive in the event are copied. Sysmon does NOT provide
`region_type` / `new_protect` / `target_module` (those need ETW-TI or an EDR),
so HOST-002/004 need an EDR feed, not this converter. Documented in README.
"""
from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

KIND = {
    "1": "process", "3": "network", "7": "image_load", "8": "remote_thread",
    "10": "process_access", "11": "file_create", "12": "registry", "13": "registry",
    "14": "registry", "17": "pipe", "18": "pipe", "22": "dns", "25": "tampering",
}
FIELDS = {
    "1": ["Image", "ParentImage", "CommandLine", "User", "IntegrityLevel", "Hashes"],
    "3": ["Image", "DestinationIp", "DestinationPort", "Protocol", "Initiated"],
    "7": ["Image", "ImageLoaded", "Signed", "Signature", "SignatureStatus"],
    "8": ["SourceImage", "TargetImage", "StartAddress", "StartModule"],
    "10": ["SourceImage", "TargetImage", "GrantedAccess", "CallTrace"],
    "11": ["Image", "TargetFilename", "CreationUtcTime"],
    "12": ["Image", "TargetObject", "EventType"],
    "13": ["Image", "TargetObject", "Details", "EventType"],
    "14": ["Image", "TargetObject", "Details", "EventType"],
    "17": ["Image", "PipeName", "EventType"],
    "18": ["Image", "PipeName", "EventType"],
    "22": ["Image", "QueryName", "QueryStatus", "QueryResults"],
    "25": ["Image", "Type"],
}


def _tag(elem) -> str:
    return elem.tag.split("}")[-1]


def _find(elem, *names):
    for child in elem.iter():
        if _tag(child) in names:
            return child
    return None


def _epoch(system_time: str | None):
    if not system_time:
        return None
    s = system_time.strip().replace("Z", "+00:00")
    # wevtutil emits 7 fractional digits; fromisoformat accepts 6
    if "." in s:
        head, rest = s.split(".", 1)
        frac = "".join(ch for ch in rest if ch.isdigit())[:6]
        tz = "+00:00" if "+" not in rest and "-" not in rest else rest[rest.find("+"):]
        s = f"{head}.{frac}{tz}"
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def convert(xml_text: str) -> list[dict]:
    out: list[dict] = []
    root = ET.fromstring(xml_text)
    events = [root] if _tag(root) == "Event" else [e for e in root.iter() if _tag(e) == "Event"]
    for ev in events:
        eid = None
        for e in ev.iter():
            if _tag(e) == "EventID":
                eid = (e.text or "").strip()
                break
        if eid not in KIND:
            continue
        ts = None
        for e in ev.iter():
            if _tag(e) == "TimeCreated":
                ts = _epoch(e.attrib.get("SystemTime"))
                break
        data: dict[str, str] = {}
        for e in ev.iter():
            if _tag(e) == "Data":
                name = e.attrib.get("Name")
                if name:
                    data[name] = e.text or ""
        fields = {k: data[k] for k in FIELDS.get(eid, []) if k in data}
        out.append({"kind": KIND[eid], "ts": ts or 0.0, "fields": fields,
                    "event_id": int(eid)})
    return out


def to_jsonl(records: list[dict]) -> str:
    return "\n".join(json.dumps(r, ensure_ascii=False) for r in records)


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Sysmon XML -> C2Sentinel JSONL")
    ap.add_argument("input", nargs="?", help="XML file (default: stdin)")
    ap.add_argument("-o", "--out", help="output JSONL (default: stdout)")
    args = ap.parse_args(argv)
    text = Path(args.input).read_text(encoding="utf-8-sig", errors="replace") if args.input else sys.stdin.read()
    records = convert(text)
    body = to_jsonl(records)
    if args.out:
        Path(args.out).write_text(body + ("\n" if body else ""), encoding="utf-8")
        print(f"[+] {len(records)} events -> {args.out}")
    else:
        print(body)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
