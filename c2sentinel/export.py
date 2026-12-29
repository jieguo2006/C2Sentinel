# -*- coding: utf-8 -*-
"""Rule export.

Host (event) rules translate to Sigma; network rules cannot, because Sigma's
logsource model is about host telemetry. They are exported as a JSON bundle with
the reason stated, instead of pretending the translation is meaningful.
"""
from __future__ import annotations

import json
from pathlib import Path

import yaml

LOGSOURCE = {
    "process": ("process_creation", "windows"),
    "registry": ("registry_set", "windows"),
    "memory": ("image_load", "windows"),
    "image_load": ("image_load", "windows"),
    "dns": ("dns_query", "windows"),
}

OP_MOD = {
    "contains": "contains",
    "icontains": "contains",
    "startswith": "startswith",
    "endswith": "endswith",
    "regex": "re",
}

LEVEL = {"low": "low", "medium": "medium", "high": "high", "critical": "critical"}


def _leaf(feature: str, op: str, value):
    if op in ("is_true", "is_false"):
        return feature, bool(op == "is_true")
    if op == "eq":
        return feature, value
    if op == "in":
        return feature, list(value)
    if op in OP_MOD:
        return f"{feature}|{OP_MOD[op]}", value
    if op in ("gt", "gte", "lt", "lte", "between"):
        # Sigma has no numeric modifiers; keep the raw value so an analyst can
        # turn it into a backend-specific expression.
        return f"{feature}|{op}", value
    return feature, value


def _kind_of(rule: dict) -> str | None:
    for leaf in _leaves(rule["when"]):
        if leaf.get("feature") == "kind" and leaf.get("op") == "eq":
            return str(leaf.get("value", "")).lower()
    return None


def _leaves(cond):
    if "all" in cond:
        for sub in cond["all"]:
            yield from _leaves(sub)
    elif "any" in cond:
        for sub in cond["any"]:
            yield from _leaves(sub)
    elif "not" in cond:
        yield from _leaves(cond["not"])
    elif "feature" in cond:
        yield cond


def _flatten_all(cond):
    """Return (selection dict, [any-blocks]) for the subset our rules use."""
    sel, anys = {}, []
    if "all" in cond:
        for sub in cond["all"]:
            if "any" in sub:
                block = {}
                for leaf in sub["any"]:
                    k, v = _leaf(leaf["feature"], leaf["op"], leaf.get("value"))
                    block.setdefault(k, []).append(v)
                anys.append({k: (v[0] if len(v) == 1 else v) for k, v in block.items()})
            elif "feature" in sub:
                if sub["feature"] == "kind":
                    continue          # carried by logsource.category instead
                k, v = _leaf(sub["feature"], sub["op"], sub.get("value"))
                sel[k] = v
    return sel, anys


def rule_to_sigma(rule: dict) -> dict | None:
    if rule.get("scope") != "event":
        return None
    kind = _kind_of(rule)
    category, product = LOGSOURCE.get(kind, ("process_creation", "windows"))
    sel, anys = _flatten_all(rule["when"])
    detection: dict = {"selection": sel}
    cond = "selection"
    for i, block in enumerate(anys, 1):
        detection[f"any_{i}"] = block
        cond += f" and 1 of any_{i}*"
    detection["condition"] = cond
    return {
        "title": rule["name"],
        "id": rule["id"],
        "status": "experimental",
        "description": f"Exported from C2Sentinel. fp: {rule.get('fp', '')} | "
                       f"break: {rule.get('break', '')}",
        "logsource": {"product": product, "category": category},
        "detection": detection,
        "falsepositives": [rule.get("fp", "unknown")],
        "level": LEVEL.get(rule.get("severity", "medium"), "medium"),
        "tags": [f"attack.{a.lower()}" for a in rule.get("attack", [])],
    }


def export(rules: list[dict], out_dir: str, fmt: str = "sigma") -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written, skipped = [], []

    if fmt == "json":
        path = out / "c2sentinel_rules.json"
        path.write_text(json.dumps(rules, ensure_ascii=False, indent=2), encoding="utf-8")
        return {"written": [str(path)], "skipped": []}

    for rule in rules:
        sigma = rule_to_sigma(rule)
        if sigma is None:
            skipped.append({"id": rule["id"],
                            "reason": "network/dns scope has no Sigma logsource; "
                                      "use the JSON bundle or a network sensor"})
            continue
        path = out / f"{rule['id'].lower()}.yml"
        path.write_text(yaml.safe_dump(sigma, allow_unicode=True, sort_keys=False),
                        encoding="utf-8")
        written.append(str(path))

    manifest = {
        "written": written,
        "skipped": skipped,
        "note": "Sigma covers host telemetry only; network rules stay in YAML/JSON.",
    }
    (out / "MANIFEST.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2),
                                       encoding="utf-8")
    return manifest
