"""Compares two audits of one site, to show a client what changed."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .model import PASS, Audit, AuditError, Finding
from .pitch import Email, Profile


@dataclass
class Progress:
    before: Audit
    after: Audit
    fixed: list[Finding]
    new: list[Finding]
    still_open: list[Finding]


def _host(audit: Audit) -> str:
    return (urlsplit(audit.url).hostname or "").removeprefix("www.")


def compare(before: Audit, after: Audit) -> Progress:
    """Sort findings into fixed, new and still open.

    A check that ran in only one of the audits proves nothing, so it is never called fixed or new.
    """
    if _host(before) != _host(after):
        raise AuditError(f"These audits are for different sites: {_host(before)} and {_host(after)}.")
    if before.audited_at > after.audited_at:
        before, after = after, before
    old = {f.id: f for f in before.findings}
    was_fine = {i for i, f in old.items() if f.status == PASS}
    return Progress(
        before=before,
        after=after,
        fixed=[f for f in after.passed if f.id in old and f.id not in was_fine],
        new=[f for f in after.issues if f.id in was_fine],
        still_open=[f for f in after.issues if f.id not in was_fine],
    )


def save(audit: Audit, folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{audit.audited_at:%Y%m%dT%H%M%S%f}.json"
    path.write_text(json.dumps(audit.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def load(path: Path) -> Audit:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except OSError:
        raise AuditError(f"Could not read {path}.") from None
    except ValueError:
        raise AuditError(f"{path} is not valid JSON.") from None
    return Audit.from_dict(data)


def latest(folder: Path) -> Audit | None:
    saved = sorted(folder.glob("*.json"))  # names start with the time, so the last is the newest
    return load(saved[-1]) if saved else None


def build_update_email(p: Progress, profile: Profile) -> Email:
    site = p.after.site_name
    lines = [f"Hi,\n\nHere is the latest check of the {site} website."]
    if p.after.score != p.before.score:
        lines.append(f"The score went from {p.before.score} to {p.after.score} out of 100.")
    else:
        lines.append(f"The score is unchanged at {p.after.score} out of 100.")
    for heading, group in (("Fixed since last time", p.fixed), ("New, and worth a look", p.new)):
        if group:
            lines.append(f"{heading}:\n" + "\n".join(f"- {f.title}" for f in group))
    if p.still_open:
        lines.append(f"The most important thing still open: {p.still_open[0].title}. {p.still_open[0].fix}")
    signature = "\n".join(x for x in (profile.name, profile.business, profile.website) if x)
    lines.append(f"The full report is attached.\n\n{signature}")
    return Email(f"Website update for {site}", "\n\n".join(lines) + "\n")
