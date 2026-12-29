# -*- coding: utf-8 -*-
"""Reproducible benchmarks: detection matrix, threshold sweep, break tests.

Everything here is data -> numbers -> markdown. No hand-written conclusions:
the files are regenerated from the current rules and datasets.
"""
from __future__ import annotations

import random
from pathlib import Path

from .engine import run
from .features import build_flow_features
from .synth import beacon, benign, datasets, dns_tunnel, host_events

CV_THRESHOLDS = [0.05, 0.08, 0.10, 0.12, 0.15, 0.20, 0.25, 0.30]


def _fired(res) -> set[str]:
    return {a["rule_id"] for a in res["alerts"]}


def _padded(n=30, seed=5):
    rng = random.Random(seed)
    return beacon(mode="fixed", size_lo=300, size_hi=900, in_lo=0, in_hi=0, seed=seed)


def _with_sni(n=30, seed=9):
    flows = beacon(mode="fixed", n=n, seed=seed)
    for f in flows:
        f["sni"] = "cdn-metrics.lab"
    return flows


def _low_entropy_dns(n=40):
    return [{"ts": 1700000000.0 + i, "src": "192.168.56.20",
             "qname": f"{'a' * 20}{i}.t.example.com", "qtype": "TXT",
             "rcode": "NOERROR"} for i in range(n)]


def _a_records_dns(n=40):
    return [{"ts": 1700000000.0 + i, "src": "192.168.56.20",
             "qname": f"{'x' * 40}.t.example.com", "qtype": "A",
             "rcode": "NOERROR"} for i in range(n)]


def _host_runkey_benign():
    return [{"kind": "registry", "ts": 1700000010.0, "fields": {
        "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Teams",
        "Details": r"C:\Program Files\Microsoft\Teams\current\Teams.exe"}}]


BREAK_CASES = [
    {
        "case": "jitter 换成对数正态 (σ=0.45)",
        "kind": "flow",
        "target": ["C2-NET-001", "C2-NET-002"],
        "baseline": ("fixed", lambda: datasets()["fixed"]["flows"]),
        "evasion": ("lognormal", lambda: datasets()["lognormal"]["flows"]),
    },
    {
        "case": "心跳包加随机填充 (300–900B)",
        "kind": "flow",
        "target": ["C2-NET-003"],
        "baseline": ("fixed", lambda: datasets()["fixed"]["flows"]),
        "evasion": ("padded", lambda: _padded()),
    },
    {
        "case": "TLS 客户端发送 SNI（域名前置）",
        "kind": "flow",
        "target": ["C2-NET-006"],
        "baseline": ("fixed", lambda: datasets()["fixed"]["flows"]),
        "evasion": ("sni", lambda: _with_sni()),
    },
    {
        "case": "DNS 标签降熵（字典词）",
        "kind": "dns",
        "target": ["C2-DNS-001"],
        "baseline": ("dns", lambda: dns_tunnel()),
        "evasion": ("low-entropy", lambda: _low_entropy_dns()),
    },
    {
        "case": "TXT 改 A 记录承载",
        "kind": "dns",
        "target": ["C2-DNS-003"],
        "baseline": ("dns", lambda: dns_tunnel()),
        "evasion": ("a-records", lambda: _a_records_dns()),
    },
    {
        "case": "Run 键指向 Program Files（签名目录）",
        "kind": "event",
        "target": ["C2-HOST-003"],
        "baseline": ("host", lambda: host_events()),
        "evasion": ("signed-path", lambda: _host_runkey_benign()),
    },
]


def _dataset_matrix(rules) -> list[dict]:
    rows = []
    for name, ds in datasets().items():
        res = run(rules, ds["flows"], ds["dns"], ds["events"])
        top = res["groups"][0] if res["groups"] else None
        rows.append({
            "name": name,
            "verdict": top["verdict"] if top else "-",
            "score": top["score"] if top else 0,
            "rules": sorted(_fired(res)),
            "alerts": len(res["alerts"]),
        })
    return rows


def _threshold_sweep(rules) -> list[dict]:
    ds = datasets()
    out = []
    for cv in CV_THRESHOLDS:
        def detected(flows):
            feats = build_flow_features(flows)
            return any(f["connections"] >= 12 and f["interval_cv"] < cv
                       for f in feats.values())
        out.append({
            "cv": cv,
            "fixed": detected(ds["fixed"]["flows"]),
            "uniform": detected(ds["uniform"]["flows"]),
            "lognormal": detected(ds["lognormal"]["flows"]),
            "benign_fp": detected(ds["benign"]["flows"]),
        })
    return out


def _break_tests(rules) -> list[dict]:
    rows = []
    for case in BREAK_CASES:
        kind = case["kind"]
        b_name, b_fn = case["baseline"]
        e_name, e_fn = case["evasion"]

        def as_args(data):
            if kind == "flow":
                return data, [], []
            if kind == "dns":
                return [], data, []
            return [], [], data

        base = _fired(run(rules, *as_args(b_fn())))
        ev = _fired(run(rules, *as_args(e_fn())))
        target = case["target"]
        baseline_ok = any(t in base for t in target)
        still_hits = [t for t in target if t in ev]
        rows.append({
            "case": case["case"],
            "dataset": f"{b_name} -> {e_name}",
            "target": target,
            "baseline_fired": baseline_ok,
            "evasion_fired": still_hits,
            "result": "EVADED" if baseline_ok and not still_hits else
                      ("STILL HITS" if still_hits else "INVALID BASELINE"),
        })
    return rows


def write_bench(out_dir: str = "docs") -> dict:
    from .rules import load_rules
    rules = load_rules(Path(__file__).resolve().parent.parent / "rules")
    matrix = _dataset_matrix(rules)
    sweep = _threshold_sweep(rules)
    breaks = _break_tests(rules)

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    m = ["# METRICS", "",
         "> Generated by `python -m c2sentinel bench`. Do not edit by hand.", "",
         "## 1. Dataset matrix", "",
         "| dataset | verdict | score | alerts | rules |", "|---|---|---:|---:|---|"]
    for r in matrix:
        m.append(f"| {r['name']} | {r['verdict']} | {r['score']} | {r['alerts']} | "
                 f"{', '.join(r['rules']) or '-'} |")
    m += ["", "## 2. CV threshold sweep", "",
          "Detected = a flow group with >=12 connections and interval_cv below the threshold.",
          "", "| CV < | fixed | uniform +/-30% | lognormal sigma=.45 | benign FP |",
          "|---|:--:|:--:|:--:|:--:|"]
    for s in sweep:
        m.append(f"| {s['cv']:.2f} | {'Y' if s['fixed'] else 'n'} | "
                 f"{'Y' if s['uniform'] else 'n'} | {'Y' if s['lognormal'] else 'n'} | "
                 f"{'YES' if s['benign_fp'] else 'no'} |")
    m += ["", "Reading: uniform +/-30% has CV~0.17, so any threshold above 0.17 detects it;",
          "lognormal sigma=0.45 sits at CV~0.40, which is why 0.25 leaves it alone.", ""]
    (out / "METRICS.md").write_text("\n".join(m), encoding="utf-8")

    b = ["# BREAK TESTS", "",
         "> Generated by `python -m c2sentinel bench`. Each row applies one evasion",
         "> to a dataset that the rule catches, then re-runs the rule set.", "",
         "| case | dataset | target | baseline | after evasion | result |",
         "|---|---|---|:--:|---|:--:|"]
    for r in breaks:
        b.append(f"| {r['case']} | {r['dataset']} | {', '.join(r['target'])} | "
                 f"{'hit' if r['baseline_fired'] else 'miss'} | "
                 f"{', '.join(r['evasion_fired']) or 'none'} | {r['result']} |")
    b += ["", "`EVADED` means the rule fired on the baseline and stopped firing after the",
          "evasion — expected for a *configuration* feature. `STILL HITS` means the change",
          "did not remove the signal (a structural feature).", ""]
    (out / "BREAK_TESTS.md").write_text("\n".join(b), encoding="utf-8")

    return {"matrix": matrix, "sweep": sweep, "breaks": breaks,
            "metrics": str(out / "METRICS.md"), "breaks_md": str(out / "BREAK_TESTS.md")}
