"""Turns findings into the things that win work: a quote and an email."""

from __future__ import annotations

import math
import re
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path

from .model import CATEGORIES, Audit, AuditError, Finding


@dataclass
class Profile:
    """Who is sending the report. Loaded from auditpitch.toml."""

    name: str = "Your Name"
    business: str = ""
    email: str = ""
    website: str = ""
    color: str = "#0f4c5c"
    currency: str = "USD"
    rate: float = 25.0
    hours: dict[str, float] = field(default_factory=dict)  # your own estimates, by rule id

    def __post_init__(self):
        if not re.fullmatch(r"#[0-9a-fA-F]{6}", self.color):
            raise AuditError("The color must look like #0f4c5c.")
        try:
            self.rate = float(self.rate)
        except (TypeError, ValueError):
            raise AuditError("The hourly rate must be a number.") from None
        if not (math.isfinite(self.rate) and 0 <= self.rate <= 1_000_000):
            raise AuditError("The hourly rate must be a positive number.")
        self._check_hours()
        if self.website and not re.match(r"https?://", self.website, re.I):
            self.website = "https://" + self.website

    def _check_hours(self) -> None:
        from .checks import RULES

        known = {r.id for r in RULES}
        if not isinstance(self.hours, dict):
            raise AuditError("Write your own estimates in a [hours] section.")
        for rule, value in self.hours.items():
            if rule not in known:
                raise AuditError(f"[hours] has an unknown check: {rule}. See 'auditpitch rules'.")
            if type(value) not in (int, float) or not (math.isfinite(value) and 0 <= value <= 1000):
                raise AuditError(f"The hours for {rule} must be a positive number.")

    def estimate(self, finding: Finding) -> float:
        return self.hours.get(finding.id, finding.hours)

    @property
    def on_color(self) -> str:
        """Black or white, whichever is easier to read on the brand color."""
        channels = [int(self.color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        luminance = 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]
        return "#ffffff" if 1.05 / (luminance + 0.05) >= (luminance + 0.05) / 0.05 else "#111111"

    @classmethod
    def load(cls, path: Path) -> Profile:
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8-sig"))
        except OSError:
            raise AuditError(f"Could not read {path}.") from None
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
            raise AuditError(f"{path} is not valid TOML: {exc}") from None
        known = {f.name for f in fields(cls)}
        if unknown := sorted(set(data) - known):
            raise AuditError(f"{path} has unknown settings: {', '.join(unknown)}.")
        return cls(**data)


@dataclass
class Package:
    name: str
    summary: str
    items: list[str]
    hours: float
    price: str


@dataclass
class Quote:
    packages: list[Package]
    by_category: dict[str, float]
    total_hours: float
    total_price: str


def money(profile: Profile, amount: float) -> str:
    return f"{profile.currency} {amount:,.0f}"


def _hours(issues: list[Finding], profile: Profile) -> float:
    """Total effort rounded up to the next half hour."""
    return math.ceil(sum(profile.estimate(f) for f in issues) * 2) / 2


def build_quote(audit: Audit, profile: Profile) -> Quote:
    issues = audit.issues
    urgent = [f for f in issues if f.severity in ("critical", "important")]
    packages = []
    if urgent and len(urgent) < len(issues):
        packages.append(_package("Essentials", "Fixes the critical and important issues.", urgent, profile))
    if issues:
        packages.append(_package("Complete", "Fixes everything in this report.", issues, profile))
    by_category = {c: sum(profile.estimate(f) for f in issues if f.category == c) for c in CATEGORIES}
    total = _hours(issues, profile)
    return Quote(
        packages, {c: h for c, h in by_category.items() if h}, total, money(profile, total * profile.rate)
    )


def _package(name, summary, issues, profile) -> Package:
    hours = _hours(issues, profile)
    return Package(name, summary, [f.title for f in issues], hours, money(profile, hours * profile.rate))


@dataclass
class Email:
    subject: str
    body: str


def build_email(audit: Audit, profile: Profile) -> Email:
    """A short draft based only on what was found. The freelancer should personalise it before sending."""
    site = audit.site_name
    top = audit.issues[:3]
    signature = "\n".join(x for x in (profile.name, profile.business, profile.website) if x)
    if not top:
        body = (
            f"Hi,\n\nI reviewed the {site} homepage and it's in great shape: it passed every check I ran.\n\n"
            f"If you ever need help with new features or upkeep, I'd be glad to talk.\n\n{signature}\n"
        )
        return Email(f"Your website, {site}", body)
    points = "\n\n".join(f"{i}. {f.title}\n   {f.evidence} {f.impact}" for i, f in enumerate(top, 1))
    count = len(audit.issues)
    lead = "one thing" if count == 1 else f"{count} things"
    if count > len(top):
        intro = f"These {len(top)} matter most:"
    else:
        intro = "Here it is:" if count == 1 else "Here they are:"
    subject = f"{lead.capitalize()} I noticed on the {site} website"
    body = (
        f"Hi,\n\nI had a look at the {site} homepage and found {lead} worth fixing. "
        f"{intro}\n\n{points}\n\n"
        "I've put the details in a short report, with how to fix each point. You're welcome to keep it "
        "either way.\n\nWould a 10-minute call this week be useful?\n\n"
        f"{signature}\n\nIf you'd rather not hear from me again, just reply and say so.\n"
    )
    return Email(subject, body)


def opportunity(audit: Audit) -> int:
    """0 to 100: how promising a lead is. Mostly need, plus whether you can actually reach them."""
    need = 100 - audit.score
    reachable = 10 if audit.emails else 5 if audit.phones else 0
    return round(need * 0.9) + reachable
