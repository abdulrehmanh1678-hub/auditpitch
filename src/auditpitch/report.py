"""Renders the client-facing report as one self-contained HTML file, and optionally as a PDF."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote, urlsplit

from jinja2 import Environment, PackageLoader, StrictUndefined

from .model import CATEGORIES, Audit, AuditError
from .pitch import Profile, build_quote
from .progress import Progress


def _day(when: datetime) -> str:
    local = when.astimezone()  # the sender's local date, not UTC
    return f"{local.day} {local:%B %Y}"


env = Environment(
    loader=PackageLoader("auditpitch"),
    autoescape=True,  # everything read from an audited site is untrusted
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)
env.filters["day"] = _day
env.filters["path"] = lambda url: unquote(urlsplit(url).path) or "/"
env.filters["hours"] = lambda h: f"{h:g} hour" if h == 1 else f"{h:g} hours"


def verdict(score: int) -> str:
    if score >= 90:
        return "In great shape"
    if score >= 70:
        return "Good, with room to improve"
    if score >= 50:
        return "Needs attention"
    return "Needs serious work"


def render_report(audit: Audit, profile: Profile, show_quote: bool = True) -> str:
    return env.get_template("report.html").render(
        audit=audit,
        profile=profile,
        quote=build_quote(audit, profile) if show_quote else None,
        categories=CATEGORIES,
        verdict=verdict(audit.score),
    )


def render_progress(progress: Progress, profile: Profile) -> str:
    return env.get_template("progress.html").render(p=progress, profile=profile, categories=CATEGORIES)


def find_browser() -> str | None:
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"):
        if found := shutil.which(name):
            return found
    places = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
    for var in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
        if base := os.environ.get(var):
            places += [
                rf"{base}\Google\Chrome\Application\chrome.exe",
                rf"{base}\Microsoft\Edge\Application\msedge.exe",
            ]
    return next((p for p in places if Path(p).is_file()), None)


def write_pdf(html: str, target: Path) -> None:
    browser = find_browser()
    if not browser:
        raise AuditError("PDF export needs Chrome, Edge or Chromium. You can also print the HTML report.")
    target = target.resolve()
    target.unlink(missing_ok=True)  # so a stale file is never mistaken for a new one
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        source = Path(tmp, "report.html")
        source.write_text(html, encoding="utf-8")
        command = [
            browser, "--headless", "--disable-gpu", "--no-first-run", "--no-pdf-header-footer",
            f"--user-data-dir={Path(tmp, 'profile')}", f"--print-to-pdf={target}", source.as_uri(),
        ]
        try:
            subprocess.run(command, capture_output=True, timeout=60, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise AuditError("The browser could not create the PDF.") from None
    if not target.is_file() or target.stat().st_size == 0:
        raise AuditError("The browser could not create the PDF.")
