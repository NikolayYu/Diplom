"""Локальный реестр компонентов и результатов рассмотрения рисков."""
from __future__ import annotations

import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, abort, flash, g, jsonify, redirect, render_template, request, session, url_for

SEVERITIES = {"critical": "Критическая", "high": "Высокая", "medium": "Средняя", "low": "Низкая"}
STATUSES = {"open": "Открыт", "in_progress": "В работе", "resolved": "Устранён", "accepted": "Риск принят"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS components (
 id INTEGER PRIMARY KEY, name TEXT NOT NULL, version TEXT NOT NULL,
 supplier TEXT NOT NULL DEFAULT '', purl TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL, UNIQUE(name, version)
);
CREATE TABLE IF NOT EXISTS findings (
 id INTEGER PRIMARY KEY, component_id INTEGER NOT NULL REFERENCES components(id),
 identifier TEXT NOT NULL, severity TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL DEFAULT 'open', resolution TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 UNIQUE(component_id, identifier)
);
CREATE INDEX IF NOT EXISTS idx_findings_component ON findings(component_id);
"""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def create_app(config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(DATABASE=str(Path(app.instance_path) / "register.sqlite3"),
                            SECRET_KEY=os.environ.get("APP_SECRET_KEY") or secrets.token_hex(32),
                            MAX_CONTENT_LENGTH=64 * 1024)
    if config:
        app.config.update(config)
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"], timeout=10)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys=ON")
        return g.db

    @app.teardown_appcontext
    def close_db(_error):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    with app.app_context():
        db().executescript(SCHEMA)
        db().commit()

    @app.before_request
    def csrf_protection():
        if request.method == "POST":
            expected = session.get("csrf_token", "")
            supplied = request.form.get("csrf_token", "")
            if not expected or not secrets.compare_digest(expected, supplied):
                abort(400, description="Недействительный защитный токен формы")

    @app.context_processor
    def labels():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return {"severities": SEVERITIES, "statuses": STATUSES, "csrf_token": session["csrf_token"]}

    def field(name, *, required=False, limit=200):
        value = request.form.get(name, "").strip()
        if (required and not value) or len(value) > limit:
            raise ValueError(f"Поле «{name}» должно содержать от {1 if required else 0} до {limit} символов.")
        return value

    @app.get("/")
    def index():
        query = request.args.get("q", "").strip()[:100]
        conn = db()
        components = conn.execute("""SELECT c.*, COUNT(f.id) AS total,
            SUM(CASE WHEN f.status IN ('open','in_progress') THEN 1 ELSE 0 END) AS active
            FROM components c LEFT JOIN findings f ON f.component_id=c.id
            WHERE c.name LIKE ? OR c.version LIKE ? OR c.supplier LIKE ?
            GROUP BY c.id ORDER BY c.name COLLATE NOCASE, c.version""", (f"%{query}%",)*3).fetchall()
        summary = conn.execute("""SELECT (SELECT COUNT(*) FROM components) AS components,
            COUNT(*) AS findings, COALESCE(SUM(status IN ('open','in_progress')),0) AS active,
            COALESCE(SUM(severity IN ('critical','high') AND status IN ('open','in_progress')),0) AS serious
            FROM findings""").fetchone()
        return render_template("index.html", components=components, summary=summary, query=query)

    @app.post("/components")
    def add_component():
        try:
            name, version = field("name", required=True, limit=100), field("version", required=True, limit=80)
            supplier, purl = field("supplier", limit=150), field("purl", limit=500)
            if purl and not purl.startswith("pkg:"):
                raise ValueError("Идентификатор purl должен начинаться с pkg:.")
            db().execute("INSERT INTO components(name,version,supplier,purl,created_at) VALUES (?,?,?,?,?)",
                         (name, version, supplier, purl, now()))
            db().commit()
            flash("Компонент добавлен.", "success")
        except (ValueError, sqlite3.IntegrityError) as exc:
            db().rollback()
            flash(str(exc) if isinstance(exc, ValueError) else "Компонент с таким именем и версией уже есть.", "error")
        return redirect(url_for("index"))

    @app.get("/components/<int:component_id>")
    def component(component_id):
        item = db().execute("SELECT * FROM components WHERE id=?", (component_id,)).fetchone()
        if item is None:
            abort(404)
        findings = db().execute("SELECT * FROM findings WHERE component_id=? ORDER BY id DESC", (component_id,)).fetchall()
        return render_template("component.html", item=item, findings=findings)

    @app.post("/components/<int:component_id>/findings")
    def add_finding(component_id):
        if db().execute("SELECT 1 FROM components WHERE id=?", (component_id,)).fetchone() is None:
            abort(404)
        try:
            identifier = field("identifier", required=True, limit=120)
            severity = field("severity", required=True, limit=20)
            description = field("description", limit=2000)
            if severity not in SEVERITIES:
                raise ValueError("Выберите допустимый уровень критичности.")
            timestamp = now()
            db().execute("""INSERT INTO findings(component_id,identifier,severity,description,created_at,updated_at)
                VALUES (?,?,?,?,?,?)""", (component_id, identifier, severity, description, timestamp, timestamp))
            db().commit()
            flash("Риск добавлен в реестр.", "success")
        except (ValueError, sqlite3.IntegrityError) as exc:
            db().rollback()
            flash(str(exc) if isinstance(exc, ValueError) else "Такое обнаружение для этого компонента уже есть.", "error")
        return redirect(url_for("component", component_id=component_id))

    @app.post("/findings/<int:finding_id>/status")
    def update_status(finding_id):
        item = db().execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        if item is None:
            abort(404)
        try:
            status = field("status", required=True, limit=20)
            resolution = field("resolution", limit=2000)
            if status not in STATUSES:
                raise ValueError("Выберите допустимый статус.")
            if status in {"resolved", "accepted"} and not resolution:
                raise ValueError("Для закрытия или принятия риска укажите обоснование.")
            db().execute("UPDATE findings SET status=?, resolution=?, updated_at=? WHERE id=?",
                         (status, resolution, now(), finding_id))
            db().commit()
            flash("Статус обновлён.", "success")
        except ValueError as exc:
            flash(str(exc), "error")
        return redirect(url_for("component", component_id=item["component_id"]))

    @app.get("/api/export")
    def export():
        conn = db()
        return jsonify(exported_at=now(), components=[dict(row) for row in conn.execute("SELECT * FROM components ORDER BY id")],
                       findings=[dict(row) for row in conn.execute("SELECT * FROM findings ORDER BY id")])

    @app.get("/health")
    def health():
        db().execute("SELECT 1")
        return jsonify(status="ok", application="component-risk-register")

    return app


app = create_app()
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("APP_PORT", "5000")), debug=False)
