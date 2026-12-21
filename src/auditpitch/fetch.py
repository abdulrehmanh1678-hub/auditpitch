"""Collects a Snapshot of a site using ordinary, read-only page requests."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urldefrag, urljoin, urlsplit
from urllib.robotparser import RobotFileParser

import httpx

from . import __version__
from .model import Asset, AuditError, Link, Snapshot

USER_AGENT = f"Mozilla/5.0 (compatible; AuditPitch/{__version__}; website audit)"
MAX_HTML = 5_000_000
MAX_ASSETS = 40
MAX_LINKS = 40
MAX_PAGES = 10
NOT_A_PAGE = re.compile(
    r"\.(pdf|jpe?g|png|gif|webp|svg|zip|docx?|xlsx?|pptx?|mp[34]|xml|json|txt|css|js)$", re.I
)
KEY_PAGE = re.compile(r"service|product|shop|menu|pric|about|contact|book|work|portfolio", re.I)
MAX_REDIRECTS = 8
CHALLENGE = re.compile(r"cf-chl|challenge-platform/h/|<title>\s*just a moment|captcha-delivery\.com", re.I)


@dataclass
class Reply:
    url: str
    status: int
    headers: dict[str, str]
    cookies: list[str]
    body: bytes
    encoding: str
    ttfb_ms: float
    downloaded: int

    @property
    def text(self) -> str:
        return self.body.decode(self.encoding, errors="replace")


def normalise_url(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise AuditError("Enter a website address.")
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        host, _ = parts.hostname, parts.port
    except ValueError:
        raise AuditError(f"'{raw}' is not a valid website address.") from None
    if parts.scheme not in ("http", "https") or not host or re.search(r"\s", raw):
        raise AuditError(f"'{raw}' is not a valid website address.")
    if parts.username or parts.password:
        raise AuditError("Remove the username and password from the address.")
    return parts._replace(path=parts.path or "/", fragment="").geturl()


def ensure_public(url: str) -> None:
    """Refuse addresses inside private networks, so the web app can't be used to probe them (SSRF)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise AuditError("The site redirected to an unsupported address.")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(parts.hostname, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise AuditError(f"Could not find a website at {parts.hostname}.") from None
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if not ip.is_global or ip.is_multicast:
            raise AuditError(f"{parts.hostname} is on a private network, so it can't be audited.")


class Fetcher:
    def __init__(self, timeout: float = 15, allow_private: bool = False, verify: bool = True):
        self.allow_private = allow_private
        self.client = httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            verify=verify,
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip, deflate"},
        )

    def __enter__(self) -> Fetcher:
        return self

    def __exit__(self, *_exc) -> None:
        self.client.close()

    def request(self, url: str, method: str = "GET", max_bytes: int = MAX_HTML) -> Reply:
        """Follow redirects by hand so that every hop goes through the private-network check."""
        cookies: list[str] = []
        for _ in range(MAX_REDIRECTS + 1):
            if not self.allow_private:
                ensure_public(url)
            start = time.perf_counter()
            with self.client.stream(method, url) as r:
                ttfb = (time.perf_counter() - start) * 1000
                cookies += r.headers.get_list("set-cookie")
                if r.is_redirect and "location" in r.headers:
                    url = urljoin(url, r.headers["location"])
                    continue
                body = bytearray()
                if method == "GET":
                    for chunk in r.iter_bytes():
                        body += chunk
                        if len(body) >= max_bytes:
                            break
                return Reply(
                    url=url,
                    status=r.status_code,
                    headers={k.lower(): v for k, v in r.headers.items()},
                    cookies=cookies,
                    body=bytes(body[:max_bytes]),
                    encoding=_encoding(r, bytes(body[:2048])),
                    ttfb_ms=ttfb,
                    downloaded=r.num_bytes_downloaded,
                )
        raise AuditError("The site redirects too many times.")

    def try_request(self, url: str, method: str = "GET", max_bytes: int = 200_000) -> Reply | None:
        try:
            return self.request(url, method, max_bytes)
        except (httpx.HTTPError, httpx.InvalidURL, AuditError, ValueError):
            return None


def _encoding(response: httpx.Response, start: bytes) -> str:
    declared = response.charset_encoding
    if not declared and (m := re.search(rb"charset=[\"']?([\w-]+)", start, re.I)):
        declared = m[1].decode("ascii")
    try:
        "".encode(declared or "utf-8")
    except LookupError:
        return "utf-8"
    return declared or "utf-8"


def collect_assets(snapshot: Snapshot) -> list[Asset]:
    seen: dict[str, Asset] = {}
    for tag in snapshot.soup(["img", "script", "link"]):
        if tag.name == "link":
            if "stylesheet" not in [r.lower() for r in tag.get_attribute_list("rel") if r]:
                continue
            kind, ref = "style", tag.get("href")
        else:
            kind, ref = ("image" if tag.name == "img" else "script"), tag.get("src")
        if not ref or ref.startswith("data:"):
            continue
        try:
            url = urljoin(snapshot.url, ref.strip())
            ok = urlsplit(url).scheme in ("http", "https")
        except ValueError:
            continue
        if ok:
            seen.setdefault(url, Asset(url, kind))
    return list(seen.values())


def collect_links(snapshot: Snapshot) -> list[Link]:
    seen: dict[str, Link] = {}
    for a in snapshot.soup("a", href=True):
        try:
            url = urldefrag(urljoin(snapshot.url, a["href"].strip())).url
            parts = urlsplit(url)
        except ValueError:
            continue
        # Links with a query can do things, such as adding to a basket, so they are left alone.
        if parts.scheme in ("http", "https") and not parts.query and url != snapshot.url:
            seen.setdefault(url, Link(url, a.get_text(" ", strip=True)))
    return list(seen.values())


def _check_link(f: Fetcher, link: Link) -> None:
    reply = f.try_request(link.url, "HEAD")
    if reply and reply.status in (404, 410):
        reply = f.try_request(link.url, "GET", 1)  # some servers answer HEAD wrongly, so make sure
    link.status = reply.status if reply else None


def _fetch_page(f: Fetcher, url: str) -> Snapshot | None:
    reply = f.try_request(url, "GET", MAX_HTML)
    if not reply or reply.status != 200 or "html" not in reply.headers.get("content-type", ""):
        return None
    if urlsplit(reply.url).netloc != urlsplit(url).netloc or CHALLENGE.search(reply.text[:20_000]):
        return None
    return Snapshot(url=reply.url, html=reply.text, headers=reply.headers)


def _cert_days_left(host: str, port: int, timeout: float) -> int | None:
    try:
        with (
            socket.create_connection((host, port), timeout=timeout) as raw,
            ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls,
        ):
            expires = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
    except (OSError, ValueError, KeyError):
        return None
    return int((expires - datetime.now(UTC).timestamp()) // 86400)


def _load_page(url: str, timeout: float, allow_private: bool) -> tuple[Reply, str | None]:
    """Fetch the page. Returns it with the certificate problem, if there was one."""
    try:
        with Fetcher(timeout, allow_private) as f:
            return f.request(url), None
    except httpx.ConnectError as exc:
        if "CERTIFICATE_VERIFY_FAILED" in str(exc):
            reason = re.sub(r"\s*\(_ssl.*", "", str(exc).split("verify failed:")[-1]).strip()
            with Fetcher(timeout, allow_private, verify=False) as f:
                return f.request(url), reason or "verification failed"
        if url.startswith("https://"):  # many small sites still only answer on plain http
            with Fetcher(timeout, allow_private) as f:
                return f.request("http://" + url.removeprefix("https://")), None
        raise


def take_snapshot(
    raw_url: str, timeout: float = 15, allow_private: bool = False, pages: int = 1
) -> Snapshot:
    """Collect everything the checks need. ``pages`` is the most pages to read, homepage included."""
    url = normalise_url(raw_url)
    host = urlsplit(url).hostname
    try:
        page, cert_error = _load_page(url, timeout, allow_private)
    except httpx.TimeoutException:
        raise AuditError(f"{host} took longer than {timeout:g} seconds to answer.") from None
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        raise AuditError(f"Could not connect to {host} ({type(exc).__name__}).") from None

    # A bot wall or an error page says nothing about the real site, so never score it.
    if page.status in (401, 403, 429) or CHALLENGE.search(page.text[:20_000]):
        raise AuditError(f"{host} blocks automated visits (HTTP {page.status}). Review it by hand.")
    if page.status >= 400:
        raise AuditError(f"{host} returned an error page (HTTP {page.status}).")
    content_type = page.headers.get("content-type", "text/html")
    if "html" not in content_type:
        raise AuditError(f"That address is not a web page (it is {content_type.split(';')[0]}).")

    snap = Snapshot(
        url=page.url,
        html=page.text,
        status=page.status,
        headers=page.headers,
        cookies=page.cookies,
        ttfb_ms=page.ttfb_ms,
        html_bytes=page.downloaded,
        cert_error=cert_error,
    )
    parts = urlsplit(page.url)
    root = f"{parts.scheme}://{parts.netloc}"

    with Fetcher(timeout, allow_private, verify=cert_error is None) as f, ThreadPoolExecutor(6) as pool:
        robots_job = pool.submit(f.try_request, root + "/robots.txt")
        plain_job = None
        if snap.is_https and parts.port in (None, 443):
            insecure = parts._replace(scheme="http", netloc=parts.hostname).geturl()
            plain_job = pool.submit(f.try_request, insecure)
        assets = collect_assets(snap)
        snap.assets_total = len(assets)
        snap.assets = assets[:MAX_ASSETS]

        def measure(asset: Asset) -> None:
            reply = f.try_request(asset.url, "HEAD")
            if reply and reply.status < 400:
                asset.reachable = True
                length = reply.headers.get("content-length", "")
                asset.size = int(length) if length.isdigit() else None
                asset.cache_control = reply.headers.get("cache-control", "")

        list(pool.map(measure, snap.assets))

        robots = robots_job.result()
        sitemaps = [root + "/sitemap.xml"]
        if robots:
            snap.has_robots = robots.status == 200 and "<html" not in robots.text[:500].lower()
            if snap.has_robots:
                sitemaps = re.findall(r"(?im)^\s*sitemap:\s*(\S+)", robots.text)[:2] + sitemaps
        replies = [f.try_request(u) for u in sitemaps]
        if any(r and r.status == 200 and _is_sitemap(r) for r in replies):
            snap.has_sitemap = True
        elif any(replies):
            snap.has_sitemap = False

        rules = RobotFileParser()
        rules.parse(robots.text.splitlines() if snap.has_robots else [])

        def allowed(link: Link) -> bool:
            return urlsplit(link.url).netloc != parts.netloc or rules.can_fetch("AuditPitch", link.url)

        links = [link for link in collect_links(snap) if allowed(link)]
        snap.links = links[:MAX_LINKS]
        list(pool.map(lambda link: _check_link(f, link), snap.links))

        inner = [
            link for link in links
            if urlsplit(link.url).netloc == parts.netloc
            and not NOT_A_PAGE.search(urlsplit(link.url).path)
            and (link.status or 200) < 400
        ]
        inner.sort(key=lambda link: not KEY_PAGE.search(link.url + " " + link.text))
        wanted = [link.url for link in inner[: max(0, min(pages, MAX_PAGES) - 1)]]
        found = {p.url: p for p in pool.map(lambda url: _fetch_page(f, url), wanted) if p}
        found.pop(snap.url, None)  # a link that led back to the homepage
        snap.pages = list(found.values())

        if plain_job and (plain := plain_job.result()):
            snap.http_redirects = _redirects_to_https(plain)

    if snap.is_https and not cert_error:
        snap.cert_days_left = _cert_days_left(parts.hostname, parts.port or 443, timeout)
    return snap


def _redirects_to_https(plain: Reply) -> bool | None:
    if plain.url.startswith("https://"):
        return True
    return False if plain.status < 400 else None  # an error page isn't a working insecure address


def _is_sitemap(reply: Reply) -> bool:
    # Gzipped sitemaps can't be sniffed as text, so trust the file signature.
    return bool(re.search(r"<(\w+:)?(urlset|sitemapindex)", reply.text)) or reply.body[:2] == b"\x1f\x8b"
