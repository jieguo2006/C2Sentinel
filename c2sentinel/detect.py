# -*- coding: utf-8 -*-
"""Capture-level verdict: turn per-group alerts into one answer for a pcap.

The engine already answers "which flow groups look like C2, and why". What a user
who drops a pcap on the tool actually wants is one answer:

    malicious | suspicious | benign | insufficient

`insufficient` exists because "no alerts" is not "benign": a capture with no TCP,
no DNS, or five flows cannot exercise the cadence rules at all, and saying
"benign" there is a lie the user will eventually catch.

Every verdict carries `coverage` and `blind_spots` so the user can see what the
tool did and did not look at.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from .engine import verdict_for

PCAP_SUFFIXES = {".pcap", ".pcapng"}

RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def ensure_tsv(path: str) -> tuple[str, str | None]:
    """Convert a pcap to flows TSV; return (tsv_path, dns_sidecar or None)."""
    p = Path(path)
    if p.suffix.lower() not in PCAP_SUFFIXES:
        side = Path(str(p) + ".dns.tsv")
        return str(p), (str(side) if side.exists() else None)

    repo = Path(__file__).resolve().parents[1]
    script = repo / "scripts" / "pcap2flows.py"
    if not script.exists():
        raise FileNotFoundError(f"pcap2flows.py not found at {script}")

    tmpdir = Path(tempfile.mkdtemp(prefix="c2detect-"))
    out = tmpdir / (p.stem + ".tsv")
    proc = subprocess.run(
        [sys.executable, str(script), "--pcap", str(p), "--out", str(out)],
        capture_output=True, text=True,
    )
    if proc.returncode != 0 or not out.exists():
        raise RuntimeError(f"pcap2flows failed: {proc.stderr.strip()[:400]}")
    side = Path(str(out) + ".dns.tsv")
    return str(out), (str(side) if side.exists() else None)


def _why(alert: dict, limit: int = 3) -> str:
    parts = []
    for m in alert.get("matches", []):
        if not m.get("passed"):
            continue
        actual = m.get("actual")
        if isinstance(actual, float):
            actual = round(actual, 3)
        parts.append(f"{m['feature']}={actual} {m['op']} {m.get('expected')}")
    return "; ".join(parts[:limit])


def coverage_of(flows: list[dict], dns: list[dict], events: list[dict],
                rules_evaluated: int) -> dict:
    tcp = [f for f in flows if str(f.get("proto", "")).lower() == "tcp"]
    tls = [f for f in tcp if f.get("ja3") not in (None, "", "-")]
    tls_no_sni = [f for f in tls if f.get("sni") in (None, "", "-")]

    blind: list[str] = []
    if not tcp:
        blind.append("no TCP sessions: cadence/session rules cannot be evaluated")
    if not dns:
        blind.append("no DNS records: DNS-based triage unavailable")
    if tls_no_sni:
        blind.append(f"{len(tls_no_sni)} TLS sessions without SNI (SNI-dependent rules skipped)")
    if len(flows) < 5:
        blind.append(f"only {len(flows)} flows: statistics below usable sample size")
    blind.append("payload content not inspected (no decryption); verdict uses metadata only")

    return {
        "flows": len(flows),
        "tcp_sessions": len(tcp),
        "tls_sessions": len(tls),
        "dns_records": len(dns),
        "events": len(events),
        "rules_evaluated": rules_evaluated,
        "blind_spots": blind,
    }


def decide(groups: list[dict], coverage: dict) -> tuple[str, str, int]:
    """Return (verdict, confidence, score)."""
    top = max((g.get("score", 0) for g in groups), default=0)
    highs = [g for g in groups if RANK.get(str(g.get("verdict")), 0) >= RANK["HIGH"]]
    mediums = [g for g in groups if str(g.get("verdict")) == "MEDIUM"]

    if highs:
        confidence = "high" if (len(highs) >= 2 or top >= 80) else "medium"
        return "malicious", confidence, top
    if mediums:
        return "suspicious", "medium", top
    if coverage["tcp_sessions"] == 0 or coverage["flows"] < 5:
        return "insufficient", "low", top
    return "benign", "medium", top


# Rules that name a *C2 channel* rather than a traffic shape. When a capture has
# both, the summary should quote the channel rule first: "long-lived session" fires
# on Microsoft long-poll too, and leading with it would point the analyst at the
# wrong flow.
TARGETED_RULES = {
    "C2-NET-006", "C2-NET-009", "C2-NET-010", "C2-NET-011", "C2-NET-012",
    "C2-NET-013", "C2-DNS-001", "C2-DNS-003",
}


def _targeted(group: dict) -> bool:
    return any(a.get("rule_id") in TARGETED_RULES for a in group.get("alerts", []))


def evidence_of(groups: list[dict], limit: int = 5) -> list[dict]:
    out: list[dict] = []
    ordered = sorted(groups, key=lambda g: (_targeted(g), g.get("score", 0)), reverse=True)
    for g in ordered:
        if not g.get("alerts"):
            continue
        best = max(g["alerts"], key=lambda a: a.get("score", 0))
        out.append({
            "rule": best.get("rule_id"),
            "rule_name": best.get("rule_name"),
            "group": g.get("group"),
            "score": g.get("score"),
            "verdict": g.get("verdict"),
            "why": _why(best),
            "fp": best.get("fp"),
            "break": best.get("break"),
        })
        if len(out) >= limit:
            break
    return out


def summarise(verdict: str, score: int, evidence: list[dict], coverage: dict) -> str:
    if verdict == "malicious":
        head = f"C2 evidence found (score {score})"
    elif verdict == "suspicious":
        head = f"C2 features present but not conclusive (score {score})"
    elif verdict == "insufficient":
        head = "not enough traffic to decide"
    else:
        head = "no C2 features in the evaluated traffic"
    if evidence:
        head += f"; strongest: {evidence[0]['rule']} on {evidence[0]['group']}"
    return head


def detect(rules, flows, dns, events, source: str) -> dict:
    """Run the rule engine and reduce it to one capture-level verdict."""
    from .engine import run, verdict_for as _vf  # noqa: F401

    res = run(rules, flows, dns, events)
    groups = res["groups"]
    for g in groups:
        g.setdefault("verdict", verdict_for(g.get("score", 0)))

    coverage = coverage_of(flows, dns, events, len(rules))
    verdict, confidence, score = decide(groups, coverage)
    evidence = evidence_of(groups)

    return {
        "source": source,
        "verdict": verdict,
        "confidence": confidence,
        "score": score,
        "evidence": evidence,
        "coverage": coverage,
        "summary": summarise(verdict, score, evidence, coverage),
        "groups": groups,
        "stats": res.get("stats", {}),
    }


def to_json(result: dict) -> str:
    slim = {k: v for k, v in result.items() if k != "groups"}
    return json.dumps(slim, ensure_ascii=False, indent=2)
