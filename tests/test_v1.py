import json
import re
from pathlib import Path

import pytest
import yaml

from c2sentinel.bench import write_bench
from c2sentinel.engine import run
from c2sentinel.export import export, rule_to_sigma
from c2sentinel.features import build_dns_features
from c2sentinel.ingest import load, load_dns, load_events
from c2sentinel.rules import load_rules
from c2sentinel.sysmon import convert

SYSMON_XML = """<?xml version="1.0" encoding="utf-8"?>
<Events>
  <Event>
    <System><EventID>1</EventID>
      <TimeCreated SystemTime="2026-11-13T05:00:00.1234567Z"/>
    </System>
    <EventData>
      <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
      <Data Name="ParentImage">C:\\Program Files\\WINWORD.EXE</Data>
      <Data Name="CommandLine">cmd.exe /c whoami</Data>
      <Data Name="User">LAB\\alice</Data>
      <Data Name="Unused">x</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>13</EventID>
      <TimeCreated SystemTime="2026-11-13T05:00:01.0000000Z"/>
    </System>
    <EventData>
      <Data Name="TargetObject">HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\X</Data>
      <Data Name="Details">C:\\Users\\alice\\AppData\\Roaming\\svc.exe</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>9999</EventID></System>
    <EventData><Data Name="Image">ignored</Data></EventData>
  </Event>
</Events>"""


def test_loaders_tolerate_bom(tmp_path):
    e = tmp_path / "bom.jsonl"
    e.write_text(json.dumps({"kind": "process", "ts": 1, "fields": {"Image": "x"}}),
                 encoding="utf-8-sig")
    assert load_events(str(e))[0]["fields"]["Image"] == "x"
    d = tmp_path / "bom.dns.tsv"
    d.write_text("ts\tclient\tqname\tqtype\trcode\tkind\n"
                 "1.0\t10.0.0.5\ta.example.com\tA\tNOERROR\tquery\n", encoding="utf-8-sig")
    assert load_dns(str(d))[0]["qname"] == "a.example.com"


def test_sysmon_convert():
    ev = convert(SYSMON_XML)
    assert len(ev) == 2
    assert ev[0]["kind"] == "process"
    assert ev[0]["fields"]["CommandLine"] == "cmd.exe /c whoami"
    assert "Unused" not in ev[0]["fields"]
    assert ev[1]["kind"] == "registry"
    assert ev[0]["ts"] > 1_700_000_000


def test_sigma_export(tmp_path):
    rules = load_rules("rules")
    manifest = export(rules, str(tmp_path), "sigma")
    assert len(manifest["written"]) == 5
    assert len(manifest["skipped"]) >= 15
    data = yaml.safe_load(open(tmp_path / "c2-host-001.yml", encoding="utf-8"))
    assert data["logsource"]["category"] == "process_creation"
    assert "kind" not in data["detection"]["selection"]
    assert "any_1" in data["detection"]
    assert data["detection"]["condition"] == "selection and 1 of any_1*"


def test_rule_to_sigma_skips_network(rules=None):
    rules = load_rules("rules")
    net = next(r for r in rules if r["id"] == "C2-NET-001")
    assert rule_to_sigma(net) is None


def test_bench_all_cases_evaded(tmp_path):
    res = write_bench(str(tmp_path))
    assert (tmp_path / "METRICS.md").exists()
    assert (tmp_path / "BREAK_TESTS.md").exists()
    assert all(b["result"] == "EVADED" for b in res["breaks"]), res["breaks"]


def test_dns_responses_ratio():
    dns = []
    for i in range(10):
        dns.append({"ts": 1 + i, "src": "10.0.0.5", "qname": f"a{i}.t.example.com",
                    "qtype": "A", "rcode": "NOERROR", "kind": "query"})
        dns.append({"ts": 1.1 + i, "src": "10.0.0.53", "client": "10.0.0.5",
                    "qname": f"a{i}.t.example.com", "qtype": "A",
                    "rcode": "NXDOMAIN" if i % 2 else "NOERROR", "kind": "response"})
    f = next(iter(build_dns_features(dns).values()))
    assert f["queries"] == 10 and f["responses"] == 10
    assert abs(f["nxdomain_ratio"] - 0.5) < 1e-9


def test_dns_response_matched_by_id():
    dns = [
        {"ts": 1.0, "src": "10.0.0.5", "client": "10.0.0.5",
         "qname": "a.t.example.com", "qtype": "A", "kind": "query", "id": "7"},
        {"ts": 1.1, "src": "10.0.0.53", "client": "10.0.0.5",
         "qname": "cdn.other.net", "qtype": "A", "rcode": "NXDOMAIN",
         "kind": "response", "id": "7"},
    ]
    feats = build_dns_features(dns)
    key = ("10.0.0.5", "example.com")
    assert key in feats
    assert feats[key]["responses"] == 1
    assert feats[key]["nxdomain_ratio"] == 1.0
    assert not any("other.net" in k[1] for k in feats)


SLIVER_TSV = Path(__file__).resolve().parents[1] / "samples" / "sliver" / "sliver_mtls.tsv"


@pytest.mark.skipif(not SLIVER_TSV.exists(), reason="real Sliver capture not present")
def test_real_sliver_capture_is_detected():
    """Regression for the one capture we made with a real Sliver beacon."""
    rules = load_rules("rules")
    data = load(str(SLIVER_TSV), "tshark")
    res = run(rules, data["flows"], [], [])
    fired = {a["rule_id"] for a in res["alerts"]}
    assert {"C2-NET-001", "C2-NET-003", "C2-NET-006"} <= fired
    assert res["groups"][0]["verdict"] == "CRITICAL"


def test_dns_and_event_loaders(tmp_path):
    p = tmp_path / "x.dns.tsv"
    p.write_text("ts\tclient\tqname\tqtype\trcode\tkind\n"
                 "1.0\t10.0.0.5\ta.example.com\tA\tNXDOMAIN\tresponse\n", encoding="utf-8")
    rows = load_dns(str(p))
    assert rows[0]["kind"] == "response" and rows[0]["client"] == "10.0.0.5"

    e = tmp_path / "e.jsonl"
    e.write_text(json.dumps({"kind": "process", "ts": 1, "fields": {"Image": "x"}}) + "\n",
                 encoding="utf-8")
    assert load_events(str(e))[0]["fields"]["Image"] == "x"
