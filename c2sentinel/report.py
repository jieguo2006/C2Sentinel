# -*- coding: utf-8 -*-
"""Text / JSON rendering. No analysis happens here."""
from __future__ import annotations

import json
import time


def fmt_ts(ts) -> str:
    if ts is None:
        return "-"
    try:
        return time.strftime("%H:%M:%S", time.localtime(float(ts)))
    except (ValueError, OSError):
        return "-"


def _fmt_val(v) -> str:
    if isinstance(v, float):
        return f"{v:.4f}".rstrip("0").rstrip(".")
    return str(v)


def format_text(result: dict, show_remediation: bool = True, only_passed: bool = True) -> str:
    out: list[str] = []
    groups = result["groups"]
    if not groups:
        return "no alerts"
    for g in groups:
        out.append(f"[{g['verdict']}] score={g['score']}  {g['scope']}  {g['group']}")
        out.append(f"    window {fmt_ts(g['first_seen'])} -> {fmt_ts(g['last_seen'])}"
                   f"   rules: {', '.join(g['rules'])}")
        for a in g["alerts"]:
            attack = f"  [{','.join(a['attack'])}]" if a["attack"] else ""
            out.append(f"    {a['rule_id']:<12} {a['rule_name']:<34} +{a['score']:<3}{attack}")
            for t in a["matches"]:
                if only_passed and not t["passed"]:
                    continue
                mark = "PASS" if t["passed"] else "fail"
                out.append(f"        {t['feature']:<18} = {_fmt_val(t['actual']):<14} "
                           f"{t['op']} {_fmt_val(t['expected']):<14} {mark}")
            if show_remediation:
                if a.get("fp"):
                    out.append(f"        fp   : {a['fp']}")
                if a.get("break"):
                    out.append(f"        break: {a['break']}")
        out.append("")
    return "\n".join(out)


def format_demo_row(name: str, result: dict) -> str:
    fired = sorted({a["rule_id"] for a in result["alerts"]})
    top = result["groups"][0] if result["groups"] else None
    verdict = top["verdict"] if top else "-"
    score = top["score"] if top else 0
    return (f"{name:<12} verdict={verdict:<8} score={score:<4} "
            f"alerts={len(result['alerts']):<3} rules={','.join(fired) or '-'}")


def write_json(result: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2, default=str)
