import json
import math

import pytest

from c2sentinel.engine import eval_cond, run, score_groups, verdict_for
from c2sentinel.features import build_flow_features
from c2sentinel.ingest import load
from c2sentinel.rules import RuleError, load_rules, validate_rule
from c2sentinel.synth import datasets, beacon


@pytest.fixture(scope="module")
def rules():
    return load_rules("rules")


def _fired(res):
    return {a["rule_id"] for a in res["alerts"]}


def test_rules_load(rules):
    assert len(rules) >= 20
    assert len({r["id"] for r in rules}) == len(rules)
    assert {r["scope"] for r in rules} == {"flow_group", "dns_group", "event"}


def test_fixed_beacon_is_critical(rules):
    ds = datasets()["fixed"]
    res = run(rules, ds["flows"], [], [])
    assert "C2-NET-001" in _fired(res)
    assert "C2-NET-003" in _fired(res)
    assert res["groups"][0]["verdict"] == "CRITICAL"


def test_uniform_jitter_hits_002_not_001(rules):
    ds = datasets()["uniform"]
    res = run(rules, ds["flows"], [], [])
    fired = _fired(res)
    assert "C2-NET-002" in fired
    assert "C2-NET-001" not in fired


def test_multicast_ssdp_is_ignored():
    flows = [{
        "ts": 1.0 + i * 25, "src": "192.168.65.1", "dst": "239.255.255.250",
        "dport": 1900, "proto": "udp", "bytes_out": 212, "bytes_in": 0,
        "duration": 0.0,
    } for i in range(20)]
    assert build_flow_features(flows) == {}


def test_lognormal_evades(rules):
    ds = datasets()["lognormal"]
    res = run(rules, ds["flows"], [], [])
    fired = _fired(res)
    assert not ({"C2-NET-001", "C2-NET-002", "C2-NET-003"} & fired)


def test_long_lived_session(rules):
    res = run(rules, datasets()["session"]["flows"], [], [])
    assert "C2-NET-007" in _fired(res)


def test_domain_fronting(rules):
    res = run(rules, datasets()["fronting"]["flows"], [], [])
    assert "C2-NET-009" in _fired(res)


def test_saas_channel(rules):
    res = run(rules, datasets()["saas"]["flows"], [], [])
    assert "C2-NET-008" in _fired(res)


def test_pipe_event(rules):
    res = run(rules, [], [], datasets()["host"]["events"])
    assert "C2-HOST-005" in _fired(res)


def test_benign_has_no_high(rules):
    ds = datasets()["benign"]
    res = run(rules, ds["flows"], [], [])
    assert not any(g["verdict"] in ("HIGH", "CRITICAL") for g in res["groups"])


def test_dns_rules(rules):
    ds = datasets()["dns"]
    res = run(rules, [], ds["dns"], [])
    fired = _fired(res)
    assert "C2-DNS-001" in fired


def test_host_rules(rules):
    ds = datasets()["host"]
    res = run(rules, [], [], ds["events"])
    fired = _fired(res)
    assert {"C2-HOST-001", "C2-HOST-002", "C2-HOST-003"} <= fired


def test_interval_cv_matches_math():
    flows = beacon(mode="uniform", n=200)
    feats = next(iter(build_flow_features(flows).values()))
    # uniform +/-30% -> CV ~ p/sqrt(3) ~= 0.173
    assert abs(feats["interval_cv"] - 0.173) < 0.05


def test_eval_traces_record_failures():
    cond = {"all": [{"feature": "a", "op": "gte", "value": 10},
                    {"feature": "b", "op": "lt", "value": 1}]}
    ok, traces = eval_cond(cond, {"a": 5, "b": 0.5})
    assert ok is False
    assert [t["passed"] for t in traces] == [False, True]
    assert traces[0]["actual"] == 5


def test_validate_rejects_unknown_feature():
    bad = {"id": "X-1", "name": "x", "severity": "high", "scope": "flow_group",
           "score": 10, "when": {"all": [{"feature": "nope", "op": "gt", "value": 1}]}}
    errs = validate_rule(bad)
    assert any("unknown flow_group feature" in e for e in errs)


def test_validate_rejects_bad_op():
    bad = {"id": "X-2", "name": "x", "severity": "high", "scope": "flow_group",
           "score": 10, "when": {"all": [{"feature": "connections", "op": "wat", "value": 1}]}}
    assert any("unknown op" in e for e in validate_rule(bad))


def test_ingest_tsv_roundtrip(tmp_path):
    flows = beacon(mode="fixed", n=12)
    p = tmp_path / "flows.tsv"
    lines = ["\t".join(["ts", "src", "dst", "dport", "proto", "bytes_out",
                        "bytes_in", "duration", "ja3", "sni", "self_signed"])]
    for f in flows:
        lines.append("\t".join([str(f["ts"]), f["src"], f["dst"], str(f["dport"]),
                                f["proto"], str(f["bytes_out"]), str(f["bytes_in"]),
                                str(f["duration"]), f["ja3"] or "-", "-", "T"]))
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    data = load(str(p), "tshark")
    assert len(data["flows"]) == 12
    assert data["flows"][0]["self_signed"] is True


def test_ingest_jsonl(tmp_path):
    p = tmp_path / "events.jsonl"
    p.write_text(json.dumps({"kind": "process", "ts": 1700000000,
                             "fields": {"Image": "cmd.exe"}}) + "\n", encoding="utf-8")
    data = load(str(p), "jsonl")
    assert len(data["events"]) == 1


def test_score_cap_and_verdict():
    alerts = [{"scope": "flow_group", "group": "g", "score": 60,
               "rule_id": "A", "first_seen": 1, "last_seen": 2},
              {"scope": "flow_group", "group": "g", "score": 60,
               "rule_id": "B", "first_seen": 1, "last_seen": 2}]
    g = score_groups(alerts)[0]
    assert g["score"] == 100
    assert g["verdict"] == "CRITICAL"
    assert verdict_for(0) == "INFO"
    assert verdict_for(35) == "MEDIUM"
