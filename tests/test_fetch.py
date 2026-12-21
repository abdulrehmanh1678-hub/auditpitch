import socket

import pytest

from auditpitch import fetch
from auditpitch.fetch import ensure_public, normalise_url, take_snapshot
from auditpitch.model import AuditError

HTML = {"Content-Type": "text/html; charset=utf-8"}


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "https://example.com/"),
        (" http://example.com/a?b=1#c ", "http://example.com/a?b=1"),
        ("localhost:8000", "https://localhost:8000/"),
    ],
)
def test_normalise(raw, expected):
    assert normalise_url(raw) == expected


@pytest.mark.parametrize(
    "raw", ["", "ftp://a.com", "file:///etc/passwd", "https://", "http://a:b@c.com", "a b.com", "http://[x", "a.com:x"]
)
def test_rejects_bad_addresses(raw):
    with pytest.raises(AuditError):
        normalise_url(raw)


@pytest.mark.parametrize(
    "ip", ["127.0.0.1", "10.0.0.8", "192.168.1.1", "169.254.169.254", "0.0.0.0", "::1", "::ffff:127.0.0.1", "fd00::1"]
)
def test_private_addresses_are_blocked(monkeypatch, ip):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", (ip, 80))])
    with pytest.raises(AuditError, match="private network"):
        ensure_public("http://innocent.example/")


def test_one_private_answer_among_public_ones_is_blocked(monkeypatch):
    answers = [(0, 0, 0, "", (ip, 80)) for ip in ("93.184.216.34", "10.0.0.1")]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: answers)
    with pytest.raises(AuditError):
        ensure_public("http://mixed.example/")


def test_redirect_into_private_network_is_blocked(server, monkeypatch):
    server.routes["/"] = (302, {"Location": "/secret"}, b"")
    server.routes["/secret"] = (200, HTML, b"secret")
    real, calls = fetch.ensure_public, []

    def first_hop_is_public(url):
        calls.append(url)
        if len(calls) > 1:
            real(url)

    monkeypatch.setattr(fetch, "ensure_public", first_hop_is_public)
    with pytest.raises(AuditError, match="private network"):
        take_snapshot(server.url)
    assert ("GET", "/secret") not in server.hits


def test_full_snapshot(server):
    body = '<html><title>Caf\u00e9</title><img src="/a.png"><img src="data:x"><script src="b.js"></script></html>'
    server.routes["/"] = (301, {"Location": "/home", "Set-Cookie": "a=1"}, b"")
    server.routes["/home"] = (200, HTML, body.encode())
    server.routes["/a.png"] = (200, {"Cache-Control": "max-age=60"}, b"x" * 500)
    server.routes["/robots.txt"] = (200, {}, f"Sitemap: {server.url}/map.xml".encode())
    server.routes["/map.xml"] = (200, {}, b"<?xml version='1.0'?><urlset></urlset>")
    snap = take_snapshot(server.url, allow_private=True)
    assert snap.url == server.url + "/home"
    assert "Caf\u00e9" in snap.html
    assert snap.cookies == ["a=1"]
    assert snap.has_robots and snap.has_sitemap
    image, script = snap.assets
    assert (image.size, image.cache_control, image.reachable) == (500, "max-age=60", True)
    assert not script.reachable
    assert ("GET", "/a.png") not in server.hits  # files are measured, not downloaded


def test_html_error_page_is_not_a_sitemap(server):
    server.routes["/"] = (200, HTML, b"<p>hi</p>")
    server.routes["/sitemap.xml"] = (200, HTML, b"<html>Not found</html>")
    assert take_snapshot(server.url, allow_private=True).has_sitemap is False


@pytest.mark.parametrize(
    ("route", "message"),
    [
        ((403, HTML, b"no"), "blocks automated visits"),
        ((200, HTML, b"<title>Just a moment...</title>"), "blocks automated visits"),
        ((500, HTML, b"oops"), "error page"),
        ((200, {"Content-Type": "application/pdf"}, b"%PDF"), "not a web page"),
        ((302, {"Location": "/"}, b""), "redirects too many"),
        ((302, {"Location": "file:///etc/passwd"}, b""), "Could not connect"),
    ],
)
def test_pages_that_cannot_be_judged(server, route, message):
    server.routes["/"] = route
    with pytest.raises(AuditError, match=message):
        take_snapshot(server.url, allow_private=True)


@pytest.mark.parametrize(
    ("url", "status", "expected"),
    [
        ("https://a.example/", 200, True),
        ("https://a.example/", 404, True),
        ("http://a.example/", 200, False),
        ("http://a.example/", 404, None),
    ],
)
def test_only_a_working_insecure_page_counts_against_a_site(url, status, expected):
    reply = fetch.Reply(url, status, {}, [], b"", "utf-8", 1, 1)
    assert fetch._redirects_to_https(reply) is expected


def test_the_insecure_version_of_the_same_page_is_checked(monkeypatch):
    asked = []

    def fake(self, url, method="GET", max_bytes=0):
        asked.append(url)
        return fetch.Reply(url, 200, {"content-type": "text/html"}, [], b"<p>hi</p>", "utf-8", 1, 1)

    monkeypatch.setattr(fetch.Fetcher, "request", fake)
    monkeypatch.setattr(fetch, "_cert_days_left", lambda *a: 90)
    assert take_snapshot("https://a.example/shop/").http_redirects is False
    assert "http://a.example/shop/" in asked


def test_connection_refused_is_a_clean_error():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(AuditError, match="Could not connect"):
        take_snapshot(f"http://127.0.0.1:{port}", timeout=5, allow_private=True)


def test_unknown_charset_falls_back(server):
    server.routes["/"] = (200, {"Content-Type": "text/html; charset=nonsense"}, b"<p>hello</p>")
    assert "hello" in take_snapshot(server.url, allow_private=True).html
