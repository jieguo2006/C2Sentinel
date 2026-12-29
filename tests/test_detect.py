# -*- coding: utf-8 -*-
"""Capture-level verdict tests.

These lock the behaviour a user depends on: one pcap in, one of four answers out,
and the answer never claims "benign" when the capture could not be evaluated.
"""
from __future__ import annotations

from pathlib import Path

from c2sentinel.detect import coverage_of, decide, detect, evidence_of
from c2sentinel.engine import run
from c2sentinel.features import build_flow_features
from c2sentinel.rules import load_rules

RULES = Path(__file__).resolve().parents[1] / "rules"


def flow(ts, dst, dport, proto="tcp", out=100, inn=100, dur=1.0, src="10.0.0.5"):
    return {"ts": ts, "src": src, "dst": dst, "dport": dport, "proto": proto,
            "bytes_out": out, "bytes_in": inn, "duration": dur}


def backoff_flows(dst="45.142.152.45", dport=6666, steps=7):
    """1, 2, 4, 8, 16, 32, 64 s apart -- exponential backoff, high CV."""
    ts, gap, out = 1000.0, 1.0, []
    for _ in range(steps):
        out.append(flow(ts, dst, dport))
        ts += gap
        gap *= 2
    return out


def test_interval_growth_detects_doubling():
    feats = build_flow_features(backoff_flows())
    group = next(iter(feats.values()))
    assert 1.9 <= group["interval_growth"] <= 2.1
    assert group["interval_cv"] > 0.5      # jitter metric alone would miss this
    assert group["dst_is_ip"] is True
    assert group["plaintext"] is True


def test_net_010_fires_on_plaintext_backoff():
    rules = load_rules(RULES)
    res = run(rules, backoff_flows(), [], [])
    fired = {a["rule_id"] for a in res["alerts"]}
    assert "C2-NET-010" in fired
    assert "C2-NET-001" not in fired        # periodic-beacon rule must not claim it


def test_net_011_fires_on_uplink_dominance():
    rules = load_rules(RULES)
    flows = [flow(1000.0, "203.0.113.9", 443, out=900_000, inn=900, dur=300.0),
             flow(1400.0, "203.0.113.9", 443, out=900_000, inn=900, dur=300.0)]
    res = run(rules, flows, [], [])
    fired = {a["rule_id"] for a in res["alerts"]}
    assert "C2-NET-011" in fired


def test_net_010_ignores_plain_http_80():
    rules = load_rules(RULES)
    res = run(rules, backoff_flows(dst="198.51.100.7", dport=80), [], [])
    assert "C2-NET-010" not in {a["rule_id"] for a in res["alerts"]}


def test_decide_states():
    cov_ok = {"flows": 100, "tcp_sessions": 30, "dns_records": 20}
    cov_bad = {"flows": 100, "tcp_sessions": 0, "dns_records": 20}
    high = [{"score": 85, "verdict": "CRITICAL", "group": "a", "alerts": []}]
    med = [{"score": 45, "verdict": "MEDIUM", "group": "b", "alerts": []}]
    none: list[dict] = []

    assert decide(high, cov_ok)[0] == "malicious"
    assert decide(med, cov_ok)[0] == "suspicious"
    assert decide(none, cov_ok)[0] == "benign"
    assert decide(none, cov_bad)[0] == "insufficient"
    # evidence beats coverage: a high finding is still malicious in a thin capture
    assert decide(high, cov_bad)[0] == "malicious"


def test_coverage_lists_blind_spots():
    cov = coverage_of([flow(1.0, "1.1.1.1", 53, proto="udp")], [], [], 19)
    assert cov["tcp_sessions"] == 0
    assert any("no TCP" in b for b in cov["blind_spots"])
    assert any("payload content not inspected" in b for b in cov["blind_spots"])


def test_detect_end_to_end_on_flows():
    rules = load_rules(RULES)
    flows = backoff_flows()
    flows += [flow(t, "203.0.113.9", 443, out=400_000, inn=500, dur=120.0)
              for t in (2000.0, 2100.0)]
    res = detect(rules, flows, [], [], source="synthetic")
    assert res["verdict"] in ("malicious", "suspicious")
    assert res["score"] >= 45
    assert res["evidence"], "a non-benign verdict must carry evidence"
    assert res["evidence"][0]["rule"].startswith("C2-NET-")
    assert res["coverage"]["tcp_sessions"] == len(flows)


def test_benign_not_claimed_on_empty_capture():
    rules = load_rules(RULES)
    res = detect(rules, [], [], [], source="empty")
    assert res["verdict"] == "insufficient"
    assert evidence_of([]) == []
