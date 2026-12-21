"""Audits a list of leads and ranks them by how promising they are."""

from __future__ import annotations

import csv
import re
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .model import Audit, AuditError
from .pitch import Profile, build_email, build_quote, opportunity
from .report import render_report

URL_COLUMNS = ("url", "website", "site", "domain", "link", "web")
COLUMNS = [
    "rank", "opportunity", "business", "url", "score", "critical", "important", "minor",
    "top_issue", "quote", "email", "phone", "report", "error",
]


@dataclass
class Lead:
    url: str
    name: str = ""


@dataclass
class Result:
    lead: Lead
    audit: Audit | None = None
    error: str = ""


def read_leads(path: Path) -> list[Lead]:
    """Accepts a CSV with a url/website column, or a plain list with one address per line."""
    try:
        with path.open(encoding="utf-8-sig", newline="") as f:
            rows = [r for r in csv.reader(f) if any(c.strip() for c in r)]
    except OSError:
        raise AuditError(f"Could not read {path}.") from None
    except (UnicodeDecodeError, csv.Error):
        raise AuditError(f"{path} is not a readable CSV file. Save it as UTF-8 CSV.") from None
    if not rows:
        raise AuditError(f"{path} is empty.")
    header = [c.strip().lower() for c in rows[0]]
    url_at = next((header.index(c) for c in URL_COLUMNS if c in header), None)
    name_at = next((header.index(c) for c in ("name", "business", "company") if c in header), None)
    if url_at is None:
        if "." not in rows[0][0]:
            raise AuditError(f"{path} needs a column called 'url' or 'website'.")
        url_at, body = 0, rows
    else:
        body = rows[1:]
    leads: dict[str, Lead] = {}
    for row in body:
        url = row[url_at].strip() if url_at < len(row) else ""
        name = row[name_at].strip() if name_at is not None and name_at < len(row) else ""
        if url and not url.startswith("#"):
            leads.setdefault(url.lower().rstrip("/"), Lead(url, name))
    return list(leads.values())


def audit_leads(
    leads: Iterable[Lead],
    audit: Callable[[str], Audit],
    workers: int = 4,
    on_result: Callable[[Result], None] = lambda _r: None,
) -> list[Result]:
    def one(lead: Lead) -> Result:
        try:
            result = audit(lead.url)
        except AuditError as exc:
            return Result(lead, error=str(exc))
        except Exception as exc:  # one odd site must not lose the rest of the list
            return Result(lead, error=f"Unexpected problem ({type(exc).__name__}).")
        if lead.name:
            result.site_name = lead.name
        return Result(lead, result)

    results = []
    with ThreadPoolExecutor(workers) as pool:
        for job in as_completed([pool.submit(one, lead) for lead in leads]):
            results.append(job.result())
            on_result(results[-1])
    # Best leads first, failures last. The address breaks ties so the order is always the same.
    return sorted(results, key=lambda r: (-opportunity(r.audit) if r.audit else 1, r.lead.url))


def slug(url: str) -> str:
    parts = urlsplit(url if "://" in url else "https://" + url)
    raw = (parts.netloc.removeprefix("www.") + parts.path).lower()
    return re.sub(r"[^a-z0-9.]+", "-", raw).strip("-.")[:80] or "site"


def safe_cell(value) -> str:
    """Stop spreadsheets from running text taken from a website as a formula."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def write_results(results: list[Result], out: Path, profile: Profile, show_quote: bool = True) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    used: set[str] = set()
    table = out / "leads.csv"
    try:
        with table.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, COLUMNS)
            writer.writeheader()
            for rank, r in enumerate(results, 1):
                row = _row(r, rank, out, used, profile, show_quote)
                writer.writerow({k: safe_cell(v) for k, v in row.items()})
    except PermissionError:
        raise AuditError(f"Could not write {table}. Close it if it's open in Excel.") from None
    return table


def _row(r: Result, rank: int, out: Path, used: set[str], profile: Profile, show_quote: bool) -> dict:
    if not r.audit:
        return {"business": r.lead.name, "url": r.lead.url, "error": r.error}
    a, base = r.audit, slug(r.audit.url)
    name, n = base, 2
    while name in used:
        name, n = f"{base}-{n}", n + 1
    used.add(name)
    (out / f"{name}.html").write_text(render_report(a, profile, show_quote), encoding="utf-8")
    email = build_email(a, profile)
    (out / f"{name}.email.txt").write_text(f"Subject: {email.subject}\n\n{email.body}", encoding="utf-8")
    return {
        "rank": rank,
        "opportunity": opportunity(a),
        "business": a.site_name,
        "url": a.url,
        "score": a.score,
        "critical": a.count("critical"),
        "important": a.count("important"),
        "minor": a.count("minor"),
        "top_issue": a.issues[0].title if a.issues else "",
        "quote": build_quote(a, profile).total_price,
        "email": ", ".join(a.emails),
        "phone": ", ".join(a.phones),
        "report": f"{name}.html",
    }
