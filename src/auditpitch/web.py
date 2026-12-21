"""A small local web app around the same pipeline."""

from __future__ import annotations

import secrets
import tempfile
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from threading import Lock
from urllib.parse import urlsplit

from flask import Flask, Response, abort, redirect, render_template, request, url_for

from .batch import slug
from .checks import run_audit
from .demo import demo_snapshot
from .fetch import take_snapshot
from .model import CATEGORIES, Audit, AuditError
from .pitch import Profile, build_email, build_quote
from .report import find_browser, render_report, verdict, write_pdf

KEEP = 50  # audits held in memory


def create_app(profile: Profile | None = None, snapshot: Callable = take_snapshot) -> Flask:
    app = Flask(__name__)
    # Only answer to local names, which stops other websites reaching the app through DNS rebinding.
    app.config.update(TRUSTED_HOSTS=["127.0.0.1", "localhost"], MAX_CONTENT_LENGTH=20_000)
    default = profile or Profile()
    store: OrderedDict[str, tuple[Audit, Profile]] = OrderedDict()
    lock = Lock()

    def lookup(key: str) -> tuple[Audit, Profile]:
        with lock:
            return store.get(key) or abort(404)

    def save(audit: Audit, sender: Profile) -> Response:
        key = secrets.token_urlsafe(9)
        with lock:
            store[key] = (audit, sender)
            while len(store) > KEEP:
                store.popitem(last=False)
        return redirect(url_for("result", key=key), 303)

    @app.before_request
    def same_origin():
        origin = request.headers.get("Origin")
        if request.method == "POST" and origin and urlsplit(origin).netloc != request.host:
            abort(403)

    @app.after_request
    def headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/")
    def home():
        return render_template("home.html", form={}, sender=default, error=None)

    @app.post("/audit")
    def audit():
        form = request.form
        try:
            sender = replace(
                default,
                name=form.get("name", "").strip()[:80] or default.name,
                currency=form.get("currency", "").strip()[:8] or default.currency,
                rate=form.get("rate", "").strip() or default.rate,
            )
            found = run_audit(snapshot(form.get("url", "")[:2000]))
        except AuditError as exc:
            return render_template("home.html", form=form, sender=default, error=str(exc)), 422
        return save(found, sender)

    @app.post("/demo")
    def demo():
        return save(run_audit(demo_snapshot()), default)

    @app.get("/result/<key>")
    def result(key):
        found, sender = lookup(key)
        return render_template(
            "result.html", key=key, audit=found, categories=CATEGORIES, verdict=verdict(found.score),
            email=build_email(found, sender), quote=build_quote(found, sender), can_pdf=bool(find_browser()),
        )

    @app.get("/result/<key>/report")
    def report(key):
        found, sender = lookup(key)
        html = render_report(found, sender, "noquote" not in request.args)
        disposition = "attachment" if "download" in request.args else "inline"
        name = f'{disposition}; filename="{slug(found.url)}.html"'
        return Response(html, mimetype="text/html", headers={"Content-Disposition": name})

    @app.get("/result/<key>/report.pdf")
    def pdf(key):
        found, sender = lookup(key)
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp, "report.pdf")
            try:
                write_pdf(render_report(found, sender, "noquote" not in request.args), target)
            except AuditError as exc:
                return Response(str(exc), 500, mimetype="text/plain")
            data = target.read_bytes()
        name = f'attachment; filename="{slug(found.url)}.pdf"'
        return Response(data, mimetype="application/pdf", headers={"Content-Disposition": name})

    return app
