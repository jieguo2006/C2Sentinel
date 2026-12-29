# -*- coding: utf-8 -*-
"""Local web UI: one page, no external assets, polls JSON every 1.5s.

Routes
  GET  /                 dashboard
  GET  /api/state        current view (live or demo)
  POST /api/live/start   {iface, filter, min_samples}
  POST /api/live/stop
  POST /api/demo/<name>  run a synthetic dataset
  GET  /api/rules        rule inventory
  GET  /api/ifaces       capture interfaces (tshark -D)
"""
from __future__ import annotations

import threading
import webbrowser
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

from .engine import run
from .history import load_run, recent, save_run
from .live import LiveSession
from .watch import find_tshark, list_ifaces

WEBUI = Path(__file__).resolve().parent / "webui"


def threading_time() -> str:
    import time
    return time.strftime("%Y-%m-%d %H:%M:%S")


def create_app(rules, token: str | None = None) -> Flask:
    app = Flask(__name__, static_folder=None)
    session = LiveSession(rules)
    demo_state: dict = {"mode": "idle", "name": None, "result": None}
    lock = threading.Lock()

    @app.before_request
    def _auth():
        if not token or not request.path.startswith("/api/"):
            return None
        supplied = (request.headers.get("X-Auth-Token")
                    or request.args.get("token")
                    or request.cookies.get("c2s_token"))
        if supplied != token:
            return jsonify(ok=False, error="unauthorized"), 401
        return None

    @app.get("/")
    def index():
        return send_from_directory(WEBUI, "index.html")

    @app.get("/api/state")
    def state():
        with lock:
            if demo_state["mode"] == "demo" and demo_state["result"]:
                res = demo_state["result"]
                return jsonify({
                    "mode": "demo",
                    "name": demo_state["name"],
                    "status": "done",
                    "groups": res["groups"],
                    "alerts": [
                        {"time": a["last_seen"], "rule_id": a["rule_id"],
                         "rule_name": a["rule_name"], "group": a["group"],
                         "score": a["score"],
                         "verdict": next((g["verdict"] for g in res["groups"]
                                          if g["group"] == a["group"]), "INFO"),
                         "attack": a["attack"]}
                        for a in res["alerts"]
                    ],
                    "stats": {"packets": 0, "groups": len(res["groups"]),
                              "dns": res["stats"]["dns"], "alerts": len(res["alerts"]),
                              "uptime": 0},
                    "error": None,
                    "iface": None,
                })
            if session.status in ("running", "stopped"):
                return jsonify(session.snapshot())
            return jsonify({"mode": "idle", "status": "idle", "groups": [],
                            "alerts": [], "stats": {}, "error": None, "iface": None})

    @app.post("/api/live/start")
    def live_start():
        data = request.get_json(force=True, silent=True) or {}
        try:
            session.iface = data.get("iface") or "auto"
            session.display = data.get("filter") or ""
            session.min_samples = int(data.get("min_samples") or 12)
            session.events_path = (data.get("events") or "").strip() or None
            session.start()
        except Exception as exc:  # noqa: BLE001 - surfaced to the UI
            session.error = str(exc)
            return jsonify(ok=False, error=str(exc)), 400
        with lock:
            demo_state.update({"mode": "idle", "result": None, "name": None})
        return jsonify(ok=True, iface=session.resolved_iface)

    @app.post("/api/live/stop")
    def live_stop():
        session.stop()
        snap = session.snapshot()
        if snap.get("groups"):
            save_run("live", snap.get("iface"), snap["groups"])
        return jsonify(ok=True)

    @app.post("/api/demo/<name>")
    def demo(name):
        from .synth import datasets
        ds = datasets()
        if name not in ds:
            return jsonify(ok=False, error=f"unknown dataset {name}"), 404
        if session.status == "running":
            session.stop()
        d = ds[name]
        res = run(rules, d["flows"], d["dns"], d["events"])
        save_run("demo", name, res["groups"])
        with lock:
            demo_state.update({"mode": "demo", "name": name, "result": res})
        return jsonify(ok=True, name=name, groups=len(res["groups"]),
                       alerts=len(res["alerts"]))

    @app.get("/api/rules")
    def rule_list():
        return jsonify(rules=[
            {"id": r["id"], "name": r.get("name"), "severity": r.get("severity"),
             "scope": r.get("scope"), "score": r.get("score"),
             "attack": r.get("attack", []), "fp": r.get("fp", ""),
             "break": r.get("break", ""), "disabled": bool(r.get("disabled"))}
            for r in rules
        ])

    @app.get("/api/ifaces")
    def ifaces():
        tshark = find_tshark()
        if not tshark:
            return jsonify(ok=False, error="tshark not found", ifaces=[]), 400
        try:
            return jsonify(ok=True, ifaces=list_ifaces(tshark))
        except Exception as exc:  # noqa: BLE001
            return jsonify(ok=False, error=str(exc), ifaces=[]), 400

    @app.get("/api/history")
    def history_list():
        return jsonify(runs=recent(20))

    @app.get("/api/history/<int:run_id>")
    def history_one(run_id: int):
        run = load_run(run_id)
        if not run:
            return jsonify(ok=False, error="not found"), 404
        return jsonify(run)

    @app.post("/api/rules/toggle")
    def rule_toggle():
        data = request.get_json(force=True, silent=True) or {}
        rid = data.get("id")
        enabled = bool(data.get("enabled", True))
        for r in rules:
            if r["id"] == rid:
                r["disabled"] = not enabled
                return jsonify(ok=True, id=rid, enabled=enabled)
        return jsonify(ok=False, error="unknown rule"), 404

    @app.get("/api/report")
    def report():
        """Markdown snapshot of whatever the dashboard currently shows."""
        from flask import Response
        with lock:
            if demo_state["mode"] == "demo" and demo_state["result"]:
                payload = {
                    "mode": f"demo:{demo_state['name']}",
                    "groups": demo_state["result"]["groups"],
                }
            else:
                payload = {"mode": "live", "groups": session.snapshot()["groups"]}
        lines = ["# C2Sentinel report", "",
                 f"- mode: {payload['mode']}",
                 f"- generated: {threading_time()}",
                 f"- groups: {len(payload['groups'])}", ""]
        for g in payload["groups"]:
            lines.append(f"## {g['verdict']}  {g['group']}  (score {g['score']})")
            for a in g.get("alerts", []):
                lines.append(f"- **{a['rule_id']}** {a['rule_name']} "
                             f"(+{a['score']}, {','.join(a.get('attack', []))})")
                for t in a.get("matches", []):
                    if t.get("passed"):
                        lines.append(f"  - {t['feature']} = {t['actual']} "
                                     f"({t['op']} {t['expected']})")
                if a.get("fp"):
                    lines.append(f"  - fp: {a['fp']}")
                if a.get("break"):
                    lines.append(f"  - break: {a['break']}")
            lines.append("")
        body = "\n".join(lines)
        return Response(body, mimetype="text/markdown",
                        headers={"Content-Disposition": "attachment; filename=c2sentinel-report.md"})

    return app


def serve(rules, host="127.0.0.1", port=8770, open_browser=False,
          token: str | None = None) -> None:
    app = create_app(rules, token=token)
    url = f"http://{host}:{port}/"
    print(f"[*] C2Sentinel UI: {url}")
    if token:
        print(f"[*] API token required (X-Auth-Token or ?token=)")
    if open_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    app.run(host=host, port=port, threaded=True, debug=False, use_reloader=False)
