# -*- coding: utf-8 -*-
"""Rule evaluation + scoring.

The engine has no I/O and no globals: give it rules and records, get alerts.
Live mode reuses `evaluate_units` with a sliding set of units.
"""
from __future__ import annotations

import re
from collections import defaultdict

from .features import build_dns_features, build_flow_features, event_features, registered_domain

NUMERIC_OPS = {"lt", "lte", "gt", "gte", "between"}
STRING_OPS = {"eq", "ne", "contains", "icontains", "startswith", "endswith",
              "regex", "in", "not_in"}
BOOL_OPS = {"is_true", "is_false", "exists"}

VERDICTS = ((80, "CRITICAL"), (60, "HIGH"), (35, "MEDIUM"), (15, "LOW"))


def _num(v):
    if isinstance(v, bool):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def match_leaf(op: str, actual, expected) -> bool:
    if op == "exists":
        return actual is not None
    if op == "is_true":
        return actual is True
    if op == "is_false":
        return actual is False
    if actual is None:
        return False

    if op in NUMERIC_OPS:
        a = _num(actual)
        if a is None:
            return False
        if op == "between":
            lo, hi = expected
            return float(lo) <= a <= float(hi)
        b = _num(expected)
        if b is None:
            return False
        return {"lt": a < b, "lte": a <= b, "gt": a > b, "gte": a >= b}[op]

    if op in ("eq", "ne"):
        an, en = _num(actual), _num(expected)
        if an is not None and en is not None:
            equal = an == en
        elif isinstance(actual, bool) or isinstance(expected, bool):
            equal = actual is expected or actual == expected
        else:
            equal = str(actual).strip().lower() == str(expected).strip().lower()
        return equal if op == "eq" else not equal

    s = str(actual)
    e = str(expected)
    if op == "contains":
        return e in s
    if op == "icontains":
        return e.lower() in s.lower()
    if op == "startswith":
        return s.startswith(e)
    if op == "endswith":
        return s.endswith(e)
    if op == "regex":
        return re.search(e, s) is not None
    if op == "in":
        return s.lower() in [str(x).lower() for x in expected]
    if op == "not_in":
        return s.lower() not in [str(x).lower() for x in expected]
    return False


def eval_cond(cond: dict, feats: dict, path: str = "") -> tuple[bool, list[dict]]:
    """Return (passed, traces). Traces keep every leaf: what was compared,
    against what, and the actual value. That is what `explain` prints."""
    traces: list[dict] = []

    if "all" in cond:
        results = []
        for i, sub in enumerate(cond["all"]):
            ok, t = eval_cond(sub, feats, f"{path}all[{i}].")
            results.append(ok)
            traces += t
        return all(results), traces
    if "any" in cond:
        results = []
        for i, sub in enumerate(cond["any"]):
            ok, t = eval_cond(sub, feats, f"{path}any[{i}].")
            results.append(ok)
            traces += t
        return any(results), traces
    if "not" in cond:
        ok, t = eval_cond(cond["not"], feats, f"{path}not.")
        return (not ok), t

    feat = cond.get("feature")
    op = cond.get("op")
    expected = cond.get("value")
    actual = feats.get(feat)
    ok = match_leaf(op, actual, expected)
    traces.append({
        "path": path.rstrip(".") or "root",
        "feature": feat,
        "op": op,
        "expected": expected,
        "actual": actual,
        "passed": ok,
    })
    return ok, traces


def _group_records(flows):
    g = defaultdict(list)
    for r in flows:
        g[(r["src"], r["dst"], r["dport"], r["proto"])].append(r)
    return g


def _dns_records(dns):
    g = defaultdict(list)
    for r in dns:
        g[(r["src"], registered_domain(r["qname"]))].append(r)
    return g


def build_units(flows, dns, events) -> list[dict]:
    units: list[dict] = []
    fg = _group_records(flows)
    for key, feats in build_flow_features(flows).items():
        recs = sorted(fg[key], key=lambda r: r["ts"])
        units.append({
            "scope": "flow_group",
            "label": f'{key[0]} -> {key[1]}:{key[2]}/{key[3]}',
            "feats": feats,
            "first_seen": recs[0]["ts"],
            "last_seen": recs[-1]["ts"],
            "count": len(recs),
        })
    dg = _dns_records(dns)
    for key, feats in build_dns_features(dns).items():
        recs = sorted(dg[key], key=lambda r: r["ts"])
        units.append({
            "scope": "dns_group",
            "label": f"{key[0]} -> {key[1]}",
            "feats": feats,
            "first_seen": recs[0]["ts"],
            "last_seen": recs[-1]["ts"],
            "count": len(recs),
        })
    for i, e in enumerate(events):
        units.append({
            "scope": "event",
            "label": f"{e.get('kind', 'event')} #{i + 1}",
            "feats": event_features(e),
            "first_seen": e.get("ts"),
            "last_seen": e.get("ts"),
            "count": 1,
        })
    return units


def evaluate_units(rules, units, include_disabled: bool = False) -> list[dict]:
    alerts = []
    by_scope = defaultdict(list)
    for u in units:
        by_scope[u["scope"]].append(u)
    for rule in rules:
        if rule.get("disabled") and not include_disabled:
            continue
        for u in by_scope.get(rule["scope"], []):
            ok, traces = eval_cond(rule["when"], u["feats"])
            if not ok:
                continue
            ev_keys = rule.get("evidence") or [t["feature"] for t in traces]
            evidence = {k: u["feats"].get(k) for k in ev_keys if k in u["feats"]}
            alerts.append({
                "rule_id": rule["id"],
                "rule_name": rule.get("name", ""),
                "severity": rule.get("severity", "low"),
                "score": int(rule.get("score", 0)),
                "attack": rule.get("attack", []),
                "scope": u["scope"],
                "group": u["label"],
                "first_seen": u["first_seen"],
                "last_seen": u["last_seen"],
                "matches": traces,
                "evidence": evidence,
                "fp": rule.get("fp", ""),
                "break": rule.get("break", ""),
            })
    return alerts


def score_groups(alerts: list[dict]) -> list[dict]:
    agg: dict[tuple, dict] = {}
    for a in alerts:
        key = (a["scope"], a["group"])
        g = agg.setdefault(key, {
            "scope": a["scope"], "group": a["group"], "score": 0,
            "rules": [], "first_seen": a["first_seen"], "last_seen": a["last_seen"],
            "alerts": [],
        })
        g["score"] = min(100, g["score"] + a["score"])
        g["rules"].append(a["rule_id"])
        g["alerts"].append(a)
        if a["first_seen"] is not None:
            g["first_seen"] = min(x for x in (g["first_seen"], a["first_seen"]) if x is not None)
        if a["last_seen"] is not None:
            g["last_seen"] = max(x for x in (g["last_seen"], a["last_seen"]) if x is not None)
    for g in agg.values():
        g["verdict"] = verdict_for(g["score"])
    return sorted(agg.values(), key=lambda g: (-g["score"], g["group"]))


def verdict_for(score: int) -> str:
    for threshold, name in VERDICTS:
        if score >= threshold:
            return name
    return "INFO"


def run(rules, flows, dns, events, include_disabled: bool = False) -> dict:
    units = build_units(flows, dns, events)
    alerts = evaluate_units(rules, units, include_disabled=include_disabled)
    groups = score_groups(alerts)
    return {
        "alerts": alerts,
        "groups": groups,
        "stats": {
            "flows": len(flows), "dns": len(dns), "events": len(events),
            "units": len(units), "alerts": len(alerts), "groups": len(groups),
        },
    }
