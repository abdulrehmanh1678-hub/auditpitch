import pytest

from auditpitch.checks import RULES, run_audit
from auditpitch.demo import demo_snapshot
from auditpitch.model import Asset, Snapshot

RULE = {r.id: r for r in RULES}


def status(rule, snap):
    out = RULE[rule].run(snap)
    return out and out.status


def test_rule_ids_are_unique():
    assert len(RULE) == len(RULES)


@pytest.mark.parametrize(
    ("rule", "body", "expected"),
    [
        ("tap-to-call", '<a href="tel:+15550100">Call</a>', "pass"),
        ("tap-to-call", '<a href="https://wa.me/15550100">Chat</a>', "pass"),
        ("tap-to-call", "Call 0555 010 0199 today", "fail"),
        ("tap-to-call", "Visit us or dial +44 20 7946 0958", "fail"),
        ("tap-to-call", "Office: (555) 010-0199", "fail"),
        ("tap-to-call", "0 1 1 2 3 5 8 13 21 34 55 89 144 233 377 610 987", "warn"),
        ("tap-to-call", "Open 2019 - 2024, order 12345 6789", "warn"),
        ("alt-text", '<img src="a.png" alt="">', "pass"),
        ("alt-text", '<img src="a.png">', "fail"),
        ("alt-text", "no images", None),
        ("form-labels", '<label for="e">Email</label><input id="e">', "pass"),
        ("form-labels", "<label>Email <input></label>", "pass"),
        ("form-labels", '<input placeholder="Email">', "fail"),
        ("form-labels", '<input type="hidden"><input type="submit">', None),
        ("link-names", '<a href="/x"><i class="icon"></i></a>', "fail"),
        ("link-names", '<a href="/x"><img src="a.png" alt="Home"></a>', "pass"),
        ("call-to-action", '<a href="/b">Book a table</a>', "pass"),
        ("call-to-action", '<a href="/b">Our story</a>', "fail"),
        ("contact", '<a href="/contact-us">Contact</a>', "pass"),
        ("contact", "nothing here", "fail"),
        ("freshness", "© 2015 Shop", "fail"),
        ("freshness", "© 2015-2099 Shop", "pass"),
        ("freshness", "Since 1998", None),
        ("h1", '<h1><img src="l.png" alt="Shop"></h1>', "pass"),
        ("h1", "<h1> </h1>", "fail"),
    ],
)
def test_body_rules(page, rule, body, expected):
    assert status(rule, page(body)) == expected


@pytest.mark.parametrize(
    ("rule", "head", "expected"),
    [
        ("indexable", '<meta name="ROBOTS" content="NOINDEX, follow">', "fail"),
        ("indexable", "", "pass"),
        ("title", "<title>Hi</title>", "warn"),
        ("title", "<title>Sourdough bakery in Leeds | Sunrise</title>", "pass"),
        ("title", "", "fail"),
        ("zoom", '<meta name="viewport" content="width=device-width, maximum-scale=1.0">', "fail"),
        ("zoom", '<meta name="viewport" content="width=device-width, maximum-scale=10">', "pass"),
        ("mobile", '<meta name="viewport" content="width=device-width">', "pass"),
        ("mobile", "", "fail"),
        ("render-blocking", '<script src="a.js" defer></script>', "pass"),
        ("render-blocking", '<script src="a.js"></script>', "warn"),
        ("canonical", '<link rel="canonical" href="/">', "pass"),
        ("social-preview", '<meta property="og:title" content="x">', "warn"),
    ],
)
def test_head_rules(page, rule, head, expected):
    assert status(rule, page(head=head)) == expected


@pytest.mark.parametrize(
    ("rule", "fields", "expected"),
    [
        ("https", {"url": "http://shop.example/"}, "fail"),
        ("https", {"cert_error": "certificate has expired"}, "fail"),
        ("http-redirect", {"http_redirects": None}, None),
        ("http-redirect", {"http_redirects": False}, "fail"),
        ("hsts", {"headers": {"strict-transport-security": "max-age=0"}}, "fail"),
        ("hsts", {"headers": {"strict-transport-security": "max-age=31536000"}}, "pass"),
        ("clickjacking", {"headers": {"content-security-policy": "frame-ancestors 'self'"}}, "pass"),
        ("version-leak", {"headers": {"server": "nginx/1.18.0"}}, "fail"),
        ("version-leak", {"headers": {"server": "cloudflare"}}, "pass"),
        ("cookies", {"cookies": ["id=1; Path=/"]}, "fail"),
        ("cookies", {"cookies": ["id=1; Secure; HttpOnly"]}, "pass"),
        ("cookies", {}, None),
        ("cert-expiry", {"cert_days_left": 3}, "warn"),
        ("server-response", {"ttfb_ms": 2500}, "fail"),
        ("server-response", {"ttfb_ms": 120}, "pass"),
        ("sitemap", {"has_sitemap": None}, None),
    ],
)
def test_server_rules(page, rule, fields, expected):
    assert status(rule, page(**fields)) == expected


def test_page_weight_does_not_praise_what_it_could_not_measure(page):
    assets = [Asset("https://shop.example/a.js", "script", 1000, "", True)]
    assert status("page-weight", page(assets=assets, assets_total=10)) is None
    assert status("page-weight", page(assets=assets, assets_total=1)) == "pass"
    assets[0].size = 6_000_000
    assert status("page-weight", page(assets=assets, assets_total=10)) == "fail"


def test_javascript_pages_skip_content_checks():
    html = '<html><body><div id="root"></div><script src="/app.js"></script></body></html>'
    audit = run_audit(Snapshot("https://app.example/", html))
    ids = {f.id for f in audit.findings}
    assert "h1" not in ids and "https" in ids
    assert "drawn by JavaScript" in audit.notes[0]


def test_short_static_page_with_a_script_is_still_checked():
    html = '<h1>Example</h1><p>This short page has some real words on it.</p><script src="/x.js"></script>'
    assert not Snapshot("https://a.example/", html).is_js_shell


@pytest.mark.parametrize("html", ["", "<", "<html>", "<a href><img src><meta><input>", "\x00\ufffd" * 50])
def test_broken_html_never_crashes(html):
    assert 0 <= run_audit(Snapshot("http://x.example/", html)).score <= 100


def test_demo_audit():
    audit = run_audit(demo_snapshot())
    assert audit.site_name == "Sunrise Bakery"
    assert audit.emails == ["hello@sunrise-bakery.example"]
    assert audit.score < 50
    assert audit.issues[0].severity == "critical"
    assert len(audit.issues) + len(audit.passed) == len(audit.findings)
