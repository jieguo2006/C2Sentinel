# -*- coding: utf-8 -*-
"""Rule model + loader + validator.

A rule is plain YAML so it can be reviewed in a PR. The engine only understands
the condition tree described here; there is no hidden magic.

    id: C2-NET-001
    name: Periodic beacon (low jitter)
    severity: high
    scope: flow_group          # flow_group | dns_group | event
    attack: [T1071.001, T1573]
    score: 45
    when:
      all:
        - {feature: interval_cv, op: lt,  value: 0.10}
        - {feature: connections, op: gte, value: 12}
    evidence: [interval_cv, connections, interval_mean]
    fp: "..."
    break: "..."

Condition tree:  all / any / not  containing leaves {feature, op, value}, nested freely.
"""
from __future__ import annotations

import pathlib
import re

import yaml

from .features import DNS_FEATURES, FLOW_FEATURES

SCOPES = {"flow_group", "dns_group", "event"}
SEVERITIES = {"low", "medium", "high", "critical"}
NUMERIC_OPS = {"lt", "lte", "gt", "gte", "between"}
STRING_OPS = {"eq", "ne", "contains", "icontains", "startswith", "endswith",
              "regex", "in", "not_in"}
BOOL_OPS = {"is_true", "is_false", "exists"}
OPS = NUMERIC_OPS | STRING_OPS | BOOL_OPS

REQUIRED = ("id", "name", "severity", "scope", "when")


class RuleError(ValueError):
    pass


def _walk_leaves(cond: dict):
    if not isinstance(cond, dict):
        raise RuleError(f"condition must be a mapping, got {type(cond).__name__}")
    for key in ("all", "any"):
        if key in cond:
            items = cond[key]
            if not isinstance(items, list) or not items:
                raise RuleError(f"'{key}' must be a non-empty list")
            for item in items:
                yield from _walk_leaves(item)
    if "not" in cond:
        yield from _walk_leaves(cond["not"])
    if "feature" in cond:
        yield cond


def validate_rule(rule: dict, path: str = "") -> list[str]:
    errs: list[str] = []
    where = path or rule.get("id", "?")

    for field in REQUIRED:
        if field not in rule:
            errs.append(f"{where}: missing required field '{field}'")
    if errs:
        return errs

    if rule["scope"] not in SCOPES:
        errs.append(f"{where}: scope must be one of {sorted(SCOPES)}")
    if rule["severity"] not in SEVERITIES:
        errs.append(f"{where}: severity must be one of {sorted(SEVERITIES)}")
    if not isinstance(rule.get("score", 0), int):
        errs.append(f"{where}: score must be an integer")

    attack = rule.get("attack", [])
    if not isinstance(attack, list):
        errs.append(f"{where}: attack must be a list")
    else:
        for a in attack:
            if not re.match(r"^T\d{4}(\.\d{3})?$", str(a)):
                errs.append(f"{where}: attack id '{a}' does not look like T####[.###]")

    known = FLOW_FEATURES if rule["scope"] == "flow_group" else (
        DNS_FEATURES if rule["scope"] == "dns_group" else None)
    try:
        leaves = list(_walk_leaves(rule["when"]))
    except RuleError as exc:
        return errs + [f"{where}: {exc}"]
    if not leaves:
        errs.append(f"{where}: condition tree has no leaf")

    for leaf in leaves:
        feat = leaf.get("feature")
        op = leaf.get("op")
        if not feat:
            errs.append(f"{where}: leaf without 'feature'")
            continue
        if op not in OPS:
            errs.append(f"{where}: unknown op '{op}'")
        if op in NUMERIC_OPS and not isinstance(leaf.get("value"), (int, float)) \
                and op != "between":
            errs.append(f"{where}: op '{op}' needs a numeric value")
        if op == "between":
            v = leaf.get("value")
            if not (isinstance(v, list) and len(v) == 2):
                errs.append(f"{where}: 'between' needs [lo, hi]")
        if op in ("in", "not_in") and not isinstance(leaf.get("value"), list):
            errs.append(f"{where}: op '{op}' needs a list value")
        if known is not None and feat not in known:
            errs.append(f"{where}: unknown {rule['scope']} feature '{feat}'")
        if op == "regex":
            try:
                re.compile(str(leaf.get("value")))
            except re.error as exc:
                errs.append(f"{where}: bad regex: {exc}")

    for field in ("evidence", "fp", "break"):
        if field in rule and not isinstance(rule[field], (list, str)):
            errs.append(f"{where}: '{field}' must be a list or string")
    return errs


def load_rules(path: str | pathlib.Path) -> list[dict]:
    p = pathlib.Path(path)
    files = sorted(p.glob("*.yml")) + sorted(p.glob("*.yaml")) if p.is_dir() else [p]
    rules, seen, all_errs = [], {}, []
    for f in files:
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001 - report and continue
            all_errs.append(f"{f.name}: YAML parse error: {exc}")
            continue
        items = data if isinstance(data, list) else [data]
        for item in items:
            if not isinstance(item, dict):
                all_errs.append(f"{f.name}: rule must be a mapping")
                continue
            errs = validate_rule(item, f"{f.name}:{item.get('id', '?')}")
            all_errs.extend(errs)
            if errs:
                continue
            if item["id"] in seen:
                all_errs.append(f"{f.name}: duplicate id {item['id']}")
                continue
            seen[item["id"]] = True
            rules.append(item)
    if all_errs:
        raise RuleError("\n".join(all_errs))
    return rules
