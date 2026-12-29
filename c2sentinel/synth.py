# -*- coding: utf-8 -*-
"""Synthetic traffic with known labels.

These are unit-test fixtures, not a claim about real networks. The real-traffic
evaluation lives in samples/ and is wired in week 3.
"""
from __future__ import annotations

import random

C2_DST = "203.0.113.10"
C2_PORT = 8443
BENIGN_DSTS = [f"198.51.100.{i}" for i in range(1, 13)]


def _flow(ts, dst, dport, out, inn=0.0, self_signed=None, ja3=None,
          proto="tcp", src="192.168.56.20", duration=0.02):
    return {
        "ts": ts, "src": src, "dst": dst, "dport": dport, "proto": proto,
        "bytes_out": out, "bytes_in": inn, "duration": duration,
        "ja3": ja3, "sni": None, "self_signed": self_signed,
    }


def beacon(n=30, base=5.0, mode="fixed", sigma=0.45, pct=30.0,
           size_lo=410, size_hi=414, in_lo=80, in_hi=120,
           self_signed=True, seed=7):
    rng = random.Random(seed)
    t, flows = 1700000000.0, []
    for _ in range(n):
        if mode == "fixed":
            gap = base
        elif mode == "uniform":
            gap = base * (1 + rng.uniform(-pct, pct) / 100.0)
        elif mode == "lognormal":
            gap = base * rng.lognormvariate(0, sigma)
        else:
            raise ValueError(mode)
        t += gap
        flows.append(_flow(round(t, 3), C2_DST, C2_PORT,
                           rng.randint(size_lo, size_hi), rng.randint(in_lo, in_hi),
                           self_signed=self_signed, ja3="5d41402abc4b2a76"))
    return flows


def benign(n=80, seed=11):
    rng = random.Random(seed)
    t, flows = 1700000000.0, []
    for _ in range(n):
        t += rng.expovariate(1 / 8.0)
        dst = rng.choice(BENIGN_DSTS)
        flows.append(_flow(round(t, 3), dst, rng.choice([443, 443, 80, 8080]),
                           rng.randint(400, 6000), rng.randint(200, 20000),
                           self_signed=False, ja3=None))
    return flows


def dns_tunnel(n=60, seed=13):
    rng = random.Random(seed)
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    t, dns = 1700000000.0, []
    for _ in range(n):
        t += rng.uniform(0.5, 2.0)
        sub = "".join(rng.choice(alphabet) for _ in range(40))
        dns.append({
            "ts": round(t, 3), "src": "192.168.56.20",
            "qname": f"{sub}.t.example.com",
            "qtype": "TXT" if rng.random() < 0.6 else "A",
            "rcode": "NOERROR",
        })
    return dns


def long_session():
    """meterpreter / Chisel shape: one long-lived connection, steady bytes."""
    return [{
        "ts": 1700000000.0, "src": "192.168.56.20", "dst": "203.0.113.7",
        "dport": 4444, "proto": "tcp", "bytes_out": 40000, "bytes_in": 20000,
        "duration": 900.0, "ja3": None, "sni": None, "self_signed": False,
    }]


def fronted(n=12):
    """Domain fronting: TLS SNI is the CDN, HTTP Host is the real target."""
    flows = beacon(mode="fixed", n=n, base=30, size_lo=400, size_hi=500,
                   in_lo=80, in_hi=120, self_signed=False)
    for f in flows:
        f["sni"] = "cdn.example.com"
        f["host"] = "evil.example.net"
    return flows


def saas(n=15):
    """Cloud-service C2: periodic small requests to a SaaS SNI."""
    flows = beacon(mode="fixed", n=n, base=30, size_lo=400, size_hi=500,
                   in_lo=80, in_hi=120, self_signed=False)
    for f in flows:
        f["sni"] = "slack.com"
    return flows


def host_events(seed=17):
    return [
        {"kind": "process", "ts": 1700000010.0, "fields": {
            "Image": r"C:\Windows\System32\cmd.exe",
            "ParentImage": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            "CommandLine": "cmd.exe /c whoami /all"}},
        {"kind": "memory", "ts": 1700000011.0, "fields": {
            "target_module": "amsi.dll", "new_protect": "EXECUTE_READWRITE",
            "region_type": "private"}},
        {"kind": "registry", "ts": 1700000012.0, "fields": {
            "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WindowsMetricsCache",
            "Details": r"C:\Users\lab\AppData\Roaming\svc.exe"}},
        {"kind": "process", "ts": 1700000013.0, "fields": {
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "ParentImage": r"C:\Users\lab\Downloads\a.exe",
            "CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgA"}},
        {"kind": "pipe", "ts": 1700000014.0, "fields": {
            "Image": r"C:\Users\lab\AppData\Roaming\svc.exe",
            "PipeName": r"\\.\pipe\msagent_12",
            "EventType": "CreatePipe"}},
    ]


def datasets() -> dict[str, dict]:
    return {
        # fixed: constant interval + constant size + self-signed -> three signals stack
        "fixed": {"flows": beacon(mode="fixed", size_lo=512, size_hi=512,
                                  in_lo=0, in_hi=0, self_signed=True),
                  "dns": [], "events": [],
                  "expect": {"must": ["C2-NET-001", "C2-NET-003", "C2-NET-006"],
                             "must_not": []}},
        # uniform jitter: only the "jittered but periodic" rule should fire
        "uniform": {"flows": beacon(mode="uniform", size_lo=400, size_hi=500, self_signed=False),
                    "dns": [], "events": [],
                    "expect": {"must": ["C2-NET-002"],
                               "must_not": ["C2-NET-001", "C2-NET-003", "C2-NET-006"]}},
        # lognormal: CV ~0.4 and varied sizes -> nothing should fire
        "lognormal": {"flows": beacon(mode="lognormal", size_lo=300, size_hi=900,
                                      self_signed=False),
                      "dns": [], "events": [],
                      "expect": {"must": [],
                                 "must_not": ["C2-NET-001", "C2-NET-002", "C2-NET-003"]}},
        "benign": {"flows": benign(), "dns": [], "events": [],
                   "expect": {"must": [], "must_not": ["HIGH", "CRITICAL"]}},
        "dns": {"flows": [], "dns": dns_tunnel(), "events": [],
                "expect": {"must": ["C2-DNS-001"], "must_not": []}},
        "host": {"flows": [], "dns": [], "events": host_events(),
                 "expect": {"must": ["C2-HOST-001", "C2-HOST-002", "C2-HOST-003",
                                     "C2-HOST-005"],
                            "must_not": []}},
        "session": {"flows": long_session(), "dns": [], "events": [],
                    "expect": {"must": ["C2-NET-007"], "must_not": []}},
        "fronting": {"flows": fronted(), "dns": [], "events": [],
                     "expect": {"must": ["C2-NET-009"], "must_not": []}},
        "saas": {"flows": saas(), "dns": [], "events": [],
                 "expect": {"must": ["C2-NET-008"], "must_not": []}},
    }
