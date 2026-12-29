# -*- coding: utf-8 -*-
"""Command line entry point."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .engine import run
from .ingest import load
from .report import format_demo_row, format_text, write_json
from .rules import RuleError, load_rules

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def _rules(args):
    try:
        return load_rules(args.rules or RULES_DIR)
    except RuleError as exc:
        print(f"[!] rule error:\n{exc}", file=sys.stderr)
        raise SystemExit(2)


def cmd_validate(args) -> int:
    rules = _rules(args)
    print(f"{len(rules)} rule(s) valid")
    for r in rules:
        print(f"  {r['id']:<12} {r['severity']:<8} {r['scope']:<11} "
              f"score={r.get('score', 0):<3} {r.get('name', '')}")
    return 0


def cmd_demo(args) -> int:
    from .synth import datasets
    rules = _rules(args)
    failures = []
    print(f"C2Sentinel {__version__}  rules={len(rules)}\n")
    for name, ds in datasets().items():
        res = run(rules, ds["flows"], ds["dns"], ds["events"])
        print(format_demo_row(name, res))
        if args.verbose:
            print(format_text(res))
        fired = {a["rule_id"] for a in res["alerts"]}
        verdicts = {g["verdict"] for g in res["groups"]}
        for want in ds["expect"].get("must", []):
            if want not in fired:
                failures.append(f"{name}: expected {want}, got none")
        for bad in ds["expect"].get("must_not", []):
            if bad in fired:
                failures.append(f"{name}: unexpected {bad}")
            if bad in ("HIGH", "CRITICAL") and bad in verdicts:
                failures.append(f"{name}: unexpected verdict {bad}")
    print()
    if failures:
        print("[FAIL]")
        for f in failures:
            print("  -", f)
        return 1 if args.strict else 0
    print("[OK] all dataset expectations met")
    return 0


def cmd_scan(args) -> int:
    rules = _rules(args)
    data = load(args.input, args.format)
    dns_records = list(data["dns"])
    if args.dns:
        from .ingest import load_dns
        dns_records += load_dns(args.dns)
    events = list(data["events"])
    if args.events:
        from .ingest import load_events
        events += load_events(args.events)
    res = run(rules, data["flows"], dns_records, events)
    if args.min_score:
        res["groups"] = [g for g in res["groups"] if g["score"] >= args.min_score]
    if args.json:
        write_json(res, args.json)
        print(f"[+] json -> {args.json}")
    print(f"input={data['path']} format={data['format']} "
          f"flows={len(data['flows'])} dns={len(dns_records)} "
          f"events={len(events)} skipped={data.get('skipped', 0)}")
    print(format_text(res))
    return 0


def cmd_detect(args) -> int:
    """One pcap in, one verdict out (malicious / suspicious / benign / insufficient)."""
    from .detect import detect, ensure_tsv, to_json

    rules = _rules(args)
    tsv, dns_side = ensure_tsv(args.input)
    data = load(tsv, "auto")
    dns_records = list(data["dns"])
    if args.dns:
        from .ingest import load_dns
        dns_records += load_dns(args.dns)
    elif dns_side:
        from .ingest import load_dns
        dns_records += load_dns(dns_side)
    events = list(data["events"])
    if args.events:
        from .ingest import load_events
        events += load_events(args.events)

    res = detect(rules, data["flows"], dns_records, events, args.input)

    if args.json:
        Path(args.json).write_text(to_json(res), encoding="utf-8")
        print(f"[+] json -> {args.json}")

    cov = res["coverage"]
    print(f"input={args.input}  rules={cov['rules_evaluated']}  "
          f"flows={cov['flows']}  tcp={cov['tcp_sessions']}  dns={cov['dns_records']}")
    print(f"VERDICT: {res['verdict'].upper()}  score={res['score']}  "
          f"confidence={res['confidence']}")
    print(f"  {res['summary']}")
    if res["evidence"]:
        print("  evidence:")
        for e in res["evidence"]:
            print(f"    - {e['rule']:<12} {e['group']}  (+{e['score']})")
            if e["why"]:
                print(f"        {e['why']}")
    if args.verbose:
        print("  blind spots:")
        for b in cov["blind_spots"]:
            print(f"    ! {b}")
    return 0


def cmd_explain(args) -> int:
    rules = _rules(args)
    data = load(args.input, args.format)
    res = run(rules, data["flows"], data["dns"], data["events"])
    needle = (args.group or "").lower()
    matched = [g for g in res["groups"] if needle in g["group"].lower()]
    if not matched:
        print(f"no group matched '{args.group}'. groups seen:")
        for g in res["groups"][:20]:
            print(f"  [{g['verdict']:<8}] {g['score']:<4} {g['group']}")
        return 1
    for g in matched:
        print(f"[{g['verdict']}] score={g['score']}  {g['group']}")
        for a in g["alerts"]:
            print(f"  {a['rule_id']}  {a['rule_name']}  +{a['score']}")
            for t in a["matches"]:
                print(f"    {'PASS' if t['passed'] else 'fail'}  {t['feature']:<18} "
                      f"actual={t['actual']!r:<18} {t['op']} {t['expected']!r}")
            print(f"    fp={a['fp']}")
            print(f"    break={a['break']}")
    return 0


def cmd_ifaces(args) -> int:
    from .watch import find_tshark, list_ifaces
    tshark = find_tshark()
    if not tshark:
        print("tshark not found", file=sys.stderr)
        return 2
    print(f"tshark: {tshark}")
    for i in list_ifaces(tshark):
        print(f"  {i['index']:>2}. {i['device']}  {i['name']}")
    return 0


def cmd_watch(args) -> int:
    from .watch import run_watch
    rules = _rules(args)
    run_watch(rules, args.iface, bpf=args.bpf, display=args.filter,
              min_samples=args.min_samples, eval_interval=args.eval_interval,
              cooldown=args.cooldown, duration=args.duration,
              jsonl_path=args.jsonl, verbose=args.verbose,
              max_samples=args.window)
    return 0


def cmd_ui(args) -> int:
    from .web import serve
    rules = _rules(args)
    serve(rules, host=args.host, port=args.port, open_browser=args.open,
          token=args.token)
    return 0


def cmd_bench(args) -> int:
    from .bench import write_bench
    res = write_bench(args.out)
    print(f"{'dataset':<12}{'verdict':<10}{'score':<7}rules")
    for r in res["matrix"]:
        print(f"{r['name']:<12}{r['verdict']:<10}{r['score']:<7}{', '.join(r['rules']) or '-'}")
    print()
    print(f"{'case':<38}{'baseline':<10}{'after':<10}result")
    for b in res["breaks"]:
        print(f"{b['case']:<38}{'hit' if b['baseline_fired'] else 'miss':<10}"
              f"{', '.join(b['evasion_fired']) or 'none':<10}{b['result']}")
    print(f"\n[+] {res['metrics']}\n[+] {res['breaks_md']}")
    return 0


def cmd_export(args) -> int:
    from .export import export
    rules = _rules(args)
    manifest = export(rules, args.out, fmt=args.format)
    print(f"written={len(manifest['written'])} skipped={len(manifest['skipped'])} -> {args.out}")
    for s in manifest["skipped"]:
        print(f"  skip {s['id']}: {s['reason']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="c2sentinel",
                                description="Explainable C2 traffic detector")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("validate", help="check rule files")
    v.add_argument("--rules")
    v.set_defaults(func=cmd_validate)

    d = sub.add_parser("demo", help="run synthetic datasets")
    d.add_argument("--rules")
    d.add_argument("--verbose", action="store_true")
    d.add_argument("--strict", action="store_true", help="exit 1 if expectations fail")
    d.set_defaults(func=cmd_demo)

    s = sub.add_parser("scan", help="scan a log file")
    s.add_argument("--input", required=True)
    s.add_argument("--format", default="auto",
                   choices=["auto", "tshark", "csv", "zeek-conn", "zeek-dns", "jsonl"])
    s.add_argument("--rules")
    s.add_argument("--json")
    s.add_argument("--min-score", type=int, default=0)
    s.add_argument("--dns", help="DNS sidecar produced by pcap2flows (*.dns.tsv)")
    s.add_argument("--events", help="host events JSONL (Sysmon converter output)")
    s.set_defaults(func=cmd_scan)

    dd = sub.add_parser("detect", help="decide whether a pcap is C2 traffic")
    dd.add_argument("--input", required=True, help="pcap/pcapng (or an existing flows TSV)")
    dd.add_argument("--format", default="auto",
                    choices=["auto", "tshark", "csv", "zeek-conn", "zeek-dns", "jsonl"])
    dd.add_argument("--rules")
    dd.add_argument("--json")
    dd.add_argument("--dns", help="extra DNS sidecar")
    dd.add_argument("--events", help="host events JSONL")
    dd.add_argument("-v", "--verbose", action="store_true", help="also print blind spots")
    dd.set_defaults(func=cmd_detect)

    e = sub.add_parser("explain", help="show every condition for one group")
    e.add_argument("--input", required=True)
    e.add_argument("--format", default="auto",
                   choices=["auto", "tshark", "csv", "zeek-conn", "zeek-dns", "jsonl"])
    e.add_argument("--rules")
    e.add_argument("--group", required=True)
    e.set_defaults(func=cmd_explain)

    i = sub.add_parser("ifaces", help="list capture interfaces")
    i.set_defaults(func=cmd_ifaces)

    w = sub.add_parser("watch", help="live capture and detect")
    w.add_argument("--iface", default="auto",
                   help="index, name substring, 'loopback', or auto (default)")
    w.add_argument("--bpf", default="tcp or udp")
    w.add_argument("--filter", default="", help="display filter (-Y)")
    w.add_argument("--rules")
    w.add_argument("--min-samples", type=int, default=12)
    w.add_argument("--eval-interval", type=float, default=2.0)
    w.add_argument("--cooldown", type=float, default=60.0)
    w.add_argument("--duration", type=float, default=0)
    w.add_argument("--window", type=int, default=600)
    w.add_argument("--jsonl")
    w.add_argument("--verbose", action="store_true")
    w.set_defaults(func=cmd_watch)

    u = sub.add_parser("ui", help="local web dashboard")
    u.add_argument("--host", default="127.0.0.1")
    u.add_argument("--port", type=int, default=8770)
    u.add_argument("--open", action="store_true", help="open the browser")
    u.add_argument("--token", help="require this token on /api/* (X-Auth-Token or ?token=)")
    u.add_argument("--rules")
    u.set_defaults(func=cmd_ui)

    b = sub.add_parser("bench", help="regenerate METRICS.md and BREAK_TESTS.md")
    b.add_argument("--out", default="docs")
    b.add_argument("--rules")
    b.set_defaults(func=cmd_bench)

    x = sub.add_parser("export", help="export rules (sigma for host, json for all)")
    x.add_argument("--format", default="sigma", choices=["sigma", "json"])
    x.add_argument("--out", default="rules/export")
    x.add_argument("--rules")
    x.set_defaults(func=cmd_export)
    return p


def main(argv=None) -> int:
    try:  # never crash on a console that cannot render Chinese rule text
        sys.stdout.reconfigure(errors="replace")
    except Exception:  # noqa: BLE001
        pass
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
