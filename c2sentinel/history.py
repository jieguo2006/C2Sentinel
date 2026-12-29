# -*- coding: utf-8 -*-
"""Tiny SQLite history so the UI is not amnesiac across restarts.

Only a summary + the rendered groups are stored; no packet data.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path

DEFAULT_DB = Path(__file__).resolve().parent.parent / "history.db"


def _db(path: str | Path | None = None) -> str | Path:
    return path or os.environ.get("C2SENTINEL_HISTORY") or DEFAULT_DB

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    mode    TEXT NOT NULL,
    name    TEXT,
    started REAL NOT NULL,
    groups  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_runs_started ON runs(started DESC);
"""


def connect(path: str | Path | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(str(_db(path)), timeout=5)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def save_run(mode: str, name: str | None, groups: list[dict],
             path: str | Path | None = None) -> int:
    # keep the payload bounded: 50 groups, evidence included but already small
    payload = json.dumps(groups[:50], ensure_ascii=False, default=str)
    with connect(path) as conn:
        cur = conn.execute(
            "INSERT INTO runs(mode,name,started,groups) VALUES(?,?,?,?)",
            (mode, name, time.time(), payload))
        conn.execute("DELETE FROM runs WHERE id NOT IN "
                     "(SELECT id FROM runs ORDER BY id DESC LIMIT 200)")
        return int(cur.lastrowid)


def recent(limit: int = 20, path: str | Path | None = None) -> list[dict]:
    with connect(path) as conn:
        rows = conn.execute(
            "SELECT id,mode,name,started,groups FROM runs ORDER BY id DESC LIMIT ?",
            (limit,)).fetchall()
    out = []
    for r in rows:
        groups = json.loads(r["groups"])
        top = groups[0] if groups else {}
        out.append({
            "id": r["id"], "mode": r["mode"], "name": r["name"],
            "started": r["started"],
            "groups": len(groups),
            "verdict": top.get("verdict", "-"),
            "score": top.get("score", 0),
        })
    return out


def load_run(run_id: int, path: str | Path | None = None) -> dict | None:
    with connect(path) as conn:
        r = conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
    if not r:
        return None
    return {"id": r["id"], "mode": r["mode"], "name": r["name"],
            "started": r["started"], "groups": json.loads(r["groups"])}
