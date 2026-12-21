import pytest

from auditpitch.checks import RULES, run_audit
from auditpitch.fetch import take_snapshot
from auditpitch.pitch import Profile
from auditpitch.report import render_report

HTML = {"Content-Type": "text/html"}
HOME = b"""<title>Shoe shop in Leeds</title><a href="/about">About</a><a href="/gone">Old offer</a>
<a href="/private/x">Staff</a><a href="/basket?add=1">Add</a><a href="/#top">Top</a><a href="/list.pdf">List</a>
<a href="/services">Services</a><a href="mailto:a@b.co">Mail</a>"""


@pytest.fixture
def site(server):
    server.routes.update(
        {
            "/": (200, HTML, HOME),
            "/robots.txt": (200, {}, b"User-agent: *\nDisallow: /private/"),
            "/about": (200, HTML, b"<title>Shoe shop in Leeds</title><h1>About</h1><img src=a.png>"),
            "/services": (200, HTML, b"<title>Repairs, resoling and care</title><h1>Services</h1>"),
            "/list.pdf": (200, {"Content-Type": "application/pdf"}, b"%PDF"),
        }
    )
    return server


def test_broken_links(site):
    snap = take_snapshot(site.url, allow_private=True)
    finding = next(f for f in run_audit(snap).findings if f.id == "broken-links")
    assert finding.status == "fail"
    assert "1 of 4 checked" in finding.evidence and "Old offer" in finding.evidence


def test_links_that_could_do_something_or_are_off_limits_are_never_opened(site):
    take_snapshot(site.url, allow_private=True, pages=10)
    opened = {path for _, path in site.hits}
    assert "/private/x" not in opened
    assert not any("?" in path for path in opened)
    assert ("GET", "/list.pdf") not in site.hits


def test_unclear_answers_are_not_called_broken(page):
    from auditpitch.model import Link

    rule = next(r for r in RULES if r.id == "broken-links")
    assert rule.run(page(links=[Link("https://a.example/", "A")])) is None
    assert rule.run(page(links=[Link("https://a.example/", "A", 403)])).status == "pass"


def test_other_pages(site):
    assert take_snapshot(site.url, allow_private=True).pages == []
    audit = run_audit(take_snapshot(site.url, allow_private=True, pages=5))
    issues = {p.url.rsplit("/", 1)[1]: {f.id for f in p.issues} for p in audit.pages}
    assert set(issues) == {"about", "services"}
    assert {"duplicate-title", "alt-text", "mobile"} <= issues["about"]
    assert "duplicate-title" not in issues["services"]
    html = render_report(audit, Profile())
    assert "Other pages we checked" in html and "/services" in html


def test_page_limit(site):
    assert len(take_snapshot(site.url, allow_private=True, pages=2).pages) == 1
