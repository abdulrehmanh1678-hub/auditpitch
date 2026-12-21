"""Plain data types shared by every part of the pipeline."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cached_property

from bs4 import BeautifulSoup

PASS, WARN, FAIL = "pass", "warn", "fail"

CATEGORIES = {
    "security": "Security",
    "seo": "Search visibility",
    "speed": "Speed",
    "accessibility": "Accessibility",
    "conversion": "Turning visitors into customers",
}


class AuditError(Exception):
    """The site could not be audited. The message is safe to show to the user."""


@dataclass
class Asset:
    url: str
    kind: str  # "image" | "script" | "style"
    size: int | None = None
    cache_control: str | None = None
    reachable: bool = False


@dataclass
class Link:
    url: str
    text: str
    status: int | None = None  # None when the answer was unclear


@dataclass
class Snapshot:
    """Everything observed about a site. Checks only read this, so they never touch the network.

    ``None`` always means "could not be determined", which is different from "missing".
    """

    url: str
    html: str
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)  # lower-case names
    cookies: list[str] = field(default_factory=list)  # raw Set-Cookie values
    ttfb_ms: float | None = None
    html_bytes: int = 0
    assets: list[Asset] = field(default_factory=list)
    assets_total: int = 0
    links: list[Link] = field(default_factory=list)
    pages: list[Snapshot] = field(default_factory=list)  # other pages of the same site
    http_redirects: bool | None = None
    has_robots: bool | None = None
    has_sitemap: bool | None = None
    cert_days_left: int | None = None
    cert_error: str | None = None
    fetched_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @cached_property
    def soup(self) -> BeautifulSoup:
        return BeautifulSoup(self.html, "html.parser")

    @cached_property
    def text(self) -> str:
        """Visible text, with scripts and styles left out."""
        soup = BeautifulSoup(self.html, "html.parser")
        for tag in soup(["script", "style", "noscript", "template", "head"]):
            tag.decompose()
        return " ".join(soup.get_text(" ").split())

    @property
    def is_https(self) -> bool:
        return self.url.startswith("https://")

    @cached_property
    def is_js_shell(self) -> bool:
        """True when the content is drawn by JavaScript, so the raw HTML says little about the page."""
        if len(self.text) >= 200 or not self.soup.find("script", src=True):
            return False
        mount = self.soup.find(id=re.compile(r"^(root|app|__next|__nuxt|___gatsby|svelte)$"))
        asks_for_js = any("javascript" in n.get_text().lower() for n in self.soup("noscript"))
        return mount is not None or asks_for_js or len(self.text) < 30


@dataclass
class Finding:
    id: str
    category: str
    status: str
    title: str
    evidence: str
    impact: str
    fix: str
    weight: int
    hours: float

    @property
    def severity(self) -> str:
        if self.status == PASS:
            return "good"
        if self.status == WARN:
            return "minor"
        return "critical" if self.weight >= 8 else "important" if self.weight >= 4 else "minor"


@dataclass
class PageAudit:
    url: str
    issues: list[Finding]


SEVERITY_ORDER = {"critical": 0, "important": 1, "minor": 2, "good": 3}


@dataclass
class Audit:
    url: str
    audited_at: datetime
    findings: list[Finding]
    scores: dict[str, int | None]
    score: int
    notes: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)
    site_name: str = ""
    pages: list[PageAudit] = field(default_factory=list)

    @property
    def issues(self) -> list[Finding]:
        found = [f for f in self.findings if f.status != PASS]
        return sorted(found, key=lambda f: (SEVERITY_ORDER[f.severity], -f.weight, f.id))

    @property
    def passed(self) -> list[Finding]:
        return [f for f in self.findings if f.status == PASS]

    def count(self, severity: str) -> int:
        return sum(1 for f in self.issues if f.severity == severity)

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "site_name": self.site_name,
            "audited_at": self.audited_at.isoformat(timespec="seconds"),
            "score": self.score,
            "category_scores": self.scores,
            "notes": self.notes,
            "contacts": {"emails": self.emails, "phones": self.phones},
            "findings": [_finding_to_dict(f) for f in [*self.issues, *self.passed]],
            "other_pages": [
                {"url": p.url, "issues": [_finding_to_dict(f) for f in p.issues]} for p in self.pages
            ],
        }

    @classmethod
    def from_dict(cls, data: dict) -> Audit:
        """Load a saved audit. Raises AuditError when the data isn't one."""
        try:
            return cls(
                url=str(data["url"]),
                audited_at=datetime.fromisoformat(data["audited_at"]),
                findings=[_finding_from_dict(f) for f in data["findings"]],
                scores={c: data["category_scores"][c] for c in CATEGORIES},
                score=int(data["score"]),
                notes=list(data["notes"]),
                emails=list(data["contacts"]["emails"]),
                phones=list(data["contacts"]["phones"]),
                site_name=str(data["site_name"]),
                pages=[
                    PageAudit(p["url"], [_finding_from_dict(f) for f in p["issues"]])
                    for p in data["other_pages"]
                ],
            )
        except (KeyError, TypeError, ValueError, AttributeError):
            raise AuditError("This file is not a saved AuditPitch audit.") from None


def _finding_to_dict(f: Finding) -> dict:
    return {
        "id": f.id,
        "category": f.category,
        "status": f.status,
        "severity": f.severity,
        "title": f.title,
        "evidence": f.evidence,
        "impact": f.impact,
        "fix": f.fix,
        "weight": f.weight,
        "estimated_hours": f.hours,
    }


def _finding_from_dict(d: dict) -> Finding:
    if d["category"] not in CATEGORIES or d["status"] not in (PASS, WARN, FAIL):
        raise ValueError(d["id"])
    text = [str(d[k]) for k in ("id", "category", "status", "title", "evidence", "impact", "fix")]
    return Finding(*text, weight=int(d["weight"]), hours=float(d["estimated_hours"]))
