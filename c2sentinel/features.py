# -*- coding: utf-8 -*-
"""Feature extraction for C2Sentinel.

Three record shapes:
  flow  : one connection (ts, src, dst, dport, proto, bytes_out, bytes_in,
          ja3, sni, self_signed, tls_untrusted, ...)
  dns   : one DNS query or response (ts, client, qname, qtype, rcode, kind)
  event : one host event (ts, kind, **fields) -- process / image_load / registry / memory

Features are what rules talk to; rules never see raw records.
"""
from __future__ import annotations

import math
import re
from collections import Counter, defaultdict

FLOW_FEATURES = {
    "connections", "interval_mean", "interval_stdev", "interval_cv", "interval_skew",
    "interval_min", "interval_p50", "interval_p95", "interval_max",
    "bytes_mean", "bytes_stdev", "bytes_cv", "bytes_total",
    "duration_mean", "conn_span", "dst_share", "ja3_unique",
    "self_signed", "tls_seen", "sni_missing", "port", "proto",
    # v1.2: session / cloud / fronting
    "up_down_ratio", "bytes_per_sec", "sni_host_mismatch", "sni_saas",
    # v1.3: pcap-level verdict support
    "interval_growth", "growth_fit", "dst_is_ip", "plaintext",
}

_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Domains commonly abused as a C2 transport (T1102). Matched on SNI suffix.
SAAS_DOMAINS = (
    "slack.com", "slack-edge.com", "teams.microsoft.com", "discord.com",
    "dropbox.com", "api.telegram.org", "graph.microsoft.com",
    "drive.google.com", "pastebin.com", "notion.so", "trello.com",
)
DNS_FEATURES = {
    "queries", "responses", "unique_qnames", "sub_len_mean", "sub_len_max",
    "entropy_mean", "txt_ratio", "nxdomain_ratio", "label_mean", "dst_share",
}


def _f(v, default=None):
    if v is None:
        return default
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v)
    s = str(v).strip()
    if s in ("", "-", "N/A", "null", "None"):
        return default
    try:
        return float(s)
    except ValueError:
        return default


def _bool(v):
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in ("t", "true", "1", "yes", "y"):
        return True
    if s in ("f", "false", "0", "no", "n"):
        return False
    return None


def _stats(xs):
    n = len(xs)
    if n == 0:
        return 0.0, 0.0
    m = sum(xs) / n
    if n == 1:
        return m, 0.0
    var = sum((x - m) ** 2 for x in xs) / (n - 1)
    return m, math.sqrt(var)


def _skew(xs, mean, sd):
    if len(xs) < 3 or sd == 0:
        return 0.0
    return sum(((x - mean) / sd) ** 3 for x in xs) / len(xs)


def _growth(deltas: list[float]) -> float:
    """Median ratio of consecutive intervals; 2.0 means the cadence doubles.

    Exponential backoff (1,2,4,8,16,32s) has a ratio of ~2 with tiny spread, which
    is invisible to interval_cv (that measures jitter, not growth)."""
    ratios = []
    for a, b in zip(deltas, deltas[1:]):
        if a and a > 0 and b is not None:
            r = b / a
            if 0 < r < 100:
                ratios.append(r)
    if not ratios:
        return 0.0
    ratios.sort()
    n = len(ratios)
    return ratios[n // 2] if n % 2 else (ratios[n // 2 - 1] + ratios[n // 2]) / 2


def _growth_fit(deltas: list[float]) -> float:
    """Fraction of consecutive-interval ratios close to 2.0 (+-25%).

    A doubling beacon (1,2,4,8,16,32s) scores ~1.0; random traffic lands near 0.
    interval_growth alone only says what the median ratio is, which random
    intervals can match by chance.
    """
    ratios = []
    for a, b in zip(deltas, deltas[1:]):
        if a and a > 0:
            r = b / a
            if 0 < r < 100:
                ratios.append(r)
    if not ratios:
        return 0.0
    good = sum(1 for r in ratios if 1.5 <= r <= 2.5)
    return good / len(ratios)


def _quantile(sorted_xs, q):
    if not sorted_xs:
        return 0.0
    i = min(len(sorted_xs) - 1, max(0, int(round(q * (len(sorted_xs) - 1)))))
    return sorted_xs[i]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def registered_domain(qname: str) -> str:
    """Deliberately naive: last two labels. Documented as such in the README."""
    labels = [x for x in qname.strip(".").split(".") if x]
    if len(labels) <= 2:
        return ".".join(labels)
    return ".".join(labels[-2:])


def _is_multicast(addr: str | None) -> bool:
    """SSDP/mDNS/broadcast discovery is noise, not unicast C2."""
    if not addr:
        return False
    a = str(addr).strip()
    if a.lower().startswith("ff"):  # IPv6 multicast
        return True
    if a == "255.255.255.255":
        return True
    parts = a.split(".")
    if len(parts) == 4:
        try:
            first = int(parts[0])
        except ValueError:
            return False
        return 224 <= first <= 239
    return False


def build_flow_features(flows: list[dict]) -> dict[tuple, dict]:
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for r in flows:
        if _is_multicast(r.get("dst")):
            continue
        groups[(r["src"], r["dst"], r["dport"], r["proto"])].append(r)

    usable = [r for r in flows if not _is_multicast(r.get("dst"))]
    total = len(usable) or 1
    dst_count = Counter(r["dst"] for r in usable)
    out: dict[tuple, dict] = {}

    for key, recs in groups.items():
        recs.sort(key=lambda r: r["ts"])
        deltas = [b["ts"] - a["ts"] for a, b in zip(recs, recs[1:]) if b["ts"] >= a["ts"]]
        sizes, durs = [], []
        for r in recs:
            bo = _f(r.get("bytes_out"), 0.0) or 0.0
            bi = _f(r.get("bytes_in"), 0.0) or 0.0
            sizes.append(bo + bi)
            d = _f(r.get("duration"))
            if d is not None:
                durs.append(d)
        mean, sd = _stats(deltas)
        bmean, bsd = _stats(sizes)
        ds = sorted(deltas)
        self_signed = any(_bool(r.get("self_signed")) is True for r in recs)
        ja3 = {r.get("ja3") for r in recs if r.get("ja3") not in (None, "", "-")}
        snis = [r.get("sni") for r in recs if r.get("sni") not in (None, "", "-")]
        hosts = [r.get("host") for r in recs if r.get("host") not in (None, "", "-")]
        out_bytes = sum((_f(r.get("bytes_out"), 0.0) or 0.0) for r in recs)
        in_bytes = sum((_f(r.get("bytes_in"), 0.0) or 0.0) for r in recs)
        span = (recs[-1]["ts"] - recs[0]["ts"]) if len(recs) > 1 else 0.0
        if span <= 0:
            span = max((_f(r.get("duration"), 0.0) or 0.0) for r in recs) or 1.0
        mismatch = any(h and s and h.strip().lower() != s.strip().lower()
                       for s in snis for h in hosts)
        saas = any(s and any(s.lower().endswith(d) for d in SAAS_DOMAINS) for s in snis)

        out[key] = {
            "connections": len(recs),
            "interval_mean": mean,
            "interval_stdev": sd,
            "interval_cv": (sd / mean) if mean else 0.0,
            "interval_skew": _skew(deltas, mean, sd),
            "interval_min": ds[0] if ds else 0.0,
            "interval_p50": _quantile(ds, 0.50),
            "interval_p95": _quantile(ds, 0.95),
            "interval_max": ds[-1] if ds else 0.0,
            "bytes_mean": bmean,
            "bytes_stdev": bsd,
            "bytes_cv": (bsd / bmean) if bmean else 0.0,
            "bytes_total": sum(sizes),
            "duration_mean": (sum(durs) / len(durs)) if durs else 0.0,
            "conn_span": (recs[-1]["ts"] - recs[0]["ts"]) if len(recs) > 1 else 0.0,
            "dst_share": dst_count[key[1]] / total,
            "ja3_unique": len(ja3),
            "self_signed": self_signed,
            # TLS 1.3 encrypts the certificate, so issuer/subject are not
            # observable passively. SNI and JA3 still are, and a TLS client
            # talking to a bare IP sends no SNI -- which is the usable signal.
            "tls_seen": bool(ja3),
            "sni_missing": bool(ja3) and not snis,
            "up_down_ratio": out_bytes / max(in_bytes, 1.0),
            "bytes_per_sec": (out_bytes + in_bytes) / span,
            "sni_host_mismatch": mismatch,
            "sni_saas": saas,
            "port": key[2],
            "proto": key[3],
            "interval_growth": _growth(deltas),
            "growth_fit": _growth_fit(deltas),
            "dst_is_ip": bool(_IPV4.match(str(key[1])) or ":" in str(key[1])),
            "plaintext": (not bool(ja3)) and key[2] not in (443, 8443, 993, 995, 465, 587),
        }
    return out


def build_dns_features(dns: list[dict]) -> dict[tuple, dict]:
    # Pair responses to queries by (client, dns.id) so a CNAME/rewritten answer is
    # still attributed to the name that was asked for. Falls back to the response
    # qname when the query was not captured.
    qmap: dict[tuple, str] = {}
    for r in dns:
        if r.get("kind", "query") == "query" and r.get("id") not in (None, ""):
            qmap[(r.get("client") or r["src"], str(r["id"]))] = r["qname"]

    def effective_name(r: dict) -> str:
        if r.get("kind") == "response" and r.get("id") not in (None, ""):
            client = r.get("client") or r["src"]
            return qmap.get((client, str(r["id"])), r["qname"])
        return r["qname"]

    groups: dict[tuple, list[dict]] = defaultdict(list)
    for r in dns:
        client = r.get("client") or r["src"]
        groups[(client, registered_domain(effective_name(r)))].append(r)

    total = len(dns) or 1
    out: dict[tuple, dict] = {}
    for key, recs in groups.items():
        queries = [r for r in recs if r.get("kind", "query") == "query"]
        responses = [r for r in recs if r.get("kind") == "response"]
        qnames = [r["qname"] for r in queries] or [r["qname"] for r in recs]
        subs, labels = [], []
        for q in qnames:
            parts = [x for x in q.strip(".").split(".") if x]
            labels.append(len(parts))
            base = registered_domain(q)
            sub = q[: -len(base)].strip(".") if q.endswith(base) else q
            subs.append(sub)
        ents = [_entropy(s) for s in subs if s]
        txt = sum(1 for r in queries if str(r.get("qtype", "")).upper() in ("TXT", "16"))
        nx = sum(1 for r in responses
                 if str(r.get("rcode", "")).upper() in ("NXDOMAIN", "3"))
        out[key] = {
            "queries": len(queries),
            "responses": len(responses),
            "unique_qnames": len(set(qnames)),
            "sub_len_mean": (sum(len(s) for s in subs) / len(subs)) if subs else 0.0,
            "sub_len_max": max((len(s) for s in subs), default=0),
            "entropy_mean": (sum(ents) / len(ents)) if ents else 0.0,
            "txt_ratio": (txt / len(queries)) if queries else 0.0,
            "nxdomain_ratio": (nx / len(responses)) if responses else 0.0,
            "label_mean": (sum(labels) / len(labels)) if labels else 0.0,
            "dst_share": len(recs) / total,
        }
    return out


def event_features(rec: dict) -> dict:
    feats = dict(rec.get("fields") or {})
    feats["ts"] = rec.get("ts")
    feats["kind"] = rec.get("kind")
    return feats
