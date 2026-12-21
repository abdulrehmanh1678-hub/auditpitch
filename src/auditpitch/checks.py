"""The audit rules.

Each rule is one small function that reads a Snapshot and returns an Outcome, or ``None`` when
the rule doesn't apply or the answer is unknown. Unknown never counts against a site.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from .model import CATEGORIES, FAIL, PASS, WARN, Audit, Finding, PageAudit, Snapshot


@dataclass
class Outcome:
    status: str
    evidence: str
    title: str | None = None  # replaces the rule's default wording


@dataclass
class Rule:
    id: str
    category: str
    weight: int
    hours: float
    bad: str
    good: str
    impact: str
    fix: str
    needs_content: bool
    run: Callable[[Snapshot], Outcome | None]


RULES: list[Rule] = []


def rule(id, category, *, weight, hours, bad, good, impact, fix, needs_content=False):
    assert category in CATEGORIES

    def register(fn):
        RULES.append(Rule(id, category, weight, hours, bad, good, impact, fix, needs_content, fn))
        return fn

    return register


def _ok(evidence: str) -> Outcome:
    return Outcome(PASS, evidence)


def _clip(text: str, n: int = 90) -> str:
    text = " ".join(text.split())
    return text if len(text) <= n else text[: n - 1].rstrip() + "…"


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _meta(s: Snapshot, name: str) -> str | None:
    tag = s.soup.find("meta", attrs={"name": re.compile(rf"^{re.escape(name)}$", re.I)})
    return (tag.get("content") or "").strip() if tag else None


def _size(n: int) -> str:
    return f"{n / 1_000_000:.1f} MB" if n >= 1_000_000 else f"{max(1, round(n / 1000))} KB"


# ---------------------------------------------------------------- security


@rule(
    "https", "security", weight=10, hours=2,
    bad="The site is not secure", good="The site uses a valid secure connection",
    impact="Browsers show visitors a “Not secure” warning, and many leave before reading anything.",
    fix="Install a free Let's Encrypt certificate and serve every page over HTTPS.",
)
def https(s):
    if s.cert_error:
        return Outcome(
            FAIL, f"The security certificate did not validate: {s.cert_error}.",
            "The security certificate is broken",
        )
    if not s.is_https:
        return Outcome(FAIL, f"The site loads at {s.url} without encryption.")
    return _ok("Pages load over HTTPS.")


@rule(
    "http-redirect", "security", weight=5, hours=0.5,
    bad="The insecure address still works", good="Insecure visits are sent to the secure address",
    impact="Anyone who follows an old http:// link stays on an unencrypted page.",
    fix="Add a permanent (301) redirect from HTTP to HTTPS on the server.",
)
def http_redirect(s):
    if s.http_redirects is None:
        return None
    if s.http_redirects:
        return _ok("http:// redirects to https://.")
    return Outcome(FAIL, "The http:// address opens without switching to https://.")


@rule(
    "cert-expiry", "security", weight=6, hours=0.5,
    bad="The security certificate is about to expire", good="The security certificate is current",
    impact="When it expires, browsers block the site behind a full-page warning.",
    fix="Renew the certificate and turn on automatic renewal.",
)
def cert_expiry(s):
    if s.cert_days_left is None:
        return None
    evidence = f"The certificate expires in {_plural(s.cert_days_left, 'day')}."
    return Outcome(WARN, evidence) if s.cert_days_left < 14 else _ok(evidence)


@rule(
    "hsts", "security", weight=3, hours=0.5,
    bad="Secure connections are not enforced", good="Secure connections are enforced",
    impact="On public Wi-Fi, an attacker can try to downgrade a visitor to an unencrypted connection.",
    fix="Send a Strict-Transport-Security header once HTTPS works everywhere.",
)
def hsts(s):
    if not s.is_https:
        return None
    m = re.search(r"max-age\s*=\s*\"?(\d+)", s.headers.get("strict-transport-security", ""), re.I)
    if m and int(m[1]) > 0:
        return _ok("The Strict-Transport-Security header is set.")
    return Outcome(FAIL, "There is no active Strict-Transport-Security header.")


@rule(
    "csp", "security", weight=3, hours=3,
    bad="No protection against injected scripts", good="A content security policy is in place",
    impact="If a plugin or form is compromised, nothing limits what a malicious script can do.",
    fix="Add a Content-Security-Policy header, in report-only mode first, then enforce it.",
)
def csp(s):
    if "content-security-policy" in s.headers or s.soup.find(
        "meta", attrs={"http-equiv": re.compile("^content-security-policy$", re.I)}
    ):
        return _ok("A Content-Security-Policy is set.")
    return Outcome(FAIL, "There is no Content-Security-Policy header.")


@rule(
    "clickjacking", "security", weight=3, hours=0.5,
    bad="The site can be embedded in a fake page", good="Embedding by other sites is restricted",
    impact="Scammers can place the real site inside their own page and trick people into clicking.",
    fix="Send X-Frame-Options: SAMEORIGIN, or a frame-ancestors policy.",
)
def clickjacking(s):
    if s.headers.get("x-frame-options") or "frame-ancestors" in s.headers.get("content-security-policy", ""):
        return _ok("Framing by other sites is restricted.")
    return Outcome(FAIL, "Neither X-Frame-Options nor frame-ancestors is set.")


@rule(
    "nosniff", "security", weight=2, hours=0.25,
    bad="Browsers may misread uploaded files", good="File types are locked down",
    impact="A disguised file could be run as a script instead of being treated as a download.",
    fix="Send X-Content-Type-Options: nosniff.",
)
def nosniff(s):
    if "nosniff" in s.headers.get("x-content-type-options", "").lower():
        return _ok("X-Content-Type-Options is set to nosniff.")
    return Outcome(FAIL, "The X-Content-Type-Options header is missing.")


@rule(
    "version-leak", "security", weight=2, hours=0.5,
    bad="The site advertises its software versions", good="Software versions are not advertised",
    impact="Automated attacks search for exact versions with known weaknesses.",
    fix="Hide version numbers in the server settings and keep the software updated.",
)
def version_leak(s):
    sources = [s.headers.get("server", ""), s.headers.get("x-powered-by", ""), _meta(s, "generator") or ""]
    leaks = [_clip(v, 50) for v in sources if re.search(r"\d+\.\d+", v)]
    if leaks:
        return Outcome(FAIL, "Visible to anyone: " + ", ".join(dict.fromkeys(leaks)) + ".")
    return _ok("No version numbers were found in the headers or page source.")


@rule(
    "mixed-content", "security", weight=5, hours=1,
    bad="Secure pages load insecure files", good="Every file loads securely",
    impact="Browsers block or flag these files, which can break the layout and remove the padlock.",
    fix="Change the http:// file addresses to https://.",
)
def mixed_content(s):
    if not s.is_https:
        return None
    bad = [a.url for a in s.assets if a.url.startswith("http://")]
    if bad:
        return Outcome(FAIL, f"{_plural(len(bad), 'file')} loaded over http://, for example {_clip(bad[0])}")
    return _ok("No insecure files were found on the page.")


@rule(
    "cookies", "security", weight=3, hours=1,
    bad="Cookies are not fully protected", good="Cookies are sent securely",
    impact="Cookies without the Secure flag can leak over an unencrypted connection.",
    fix="Add the Secure and SameSite attributes to every cookie.",
)
def cookies(s):
    if not s.cookies or not s.is_https:
        return None
    weak = [c.split("=")[0].strip() for c in s.cookies if not re.search(r";\s*secure\b", c, re.I)]
    if weak:
        names = ", ".join(_clip(n, 30) for n in dict.fromkeys(weak))
        return Outcome(FAIL, f"Missing the Secure flag: {names}.")
    return _ok("Every cookie has the Secure flag.")


# ---------------------------------------------------------------- search visibility


@rule(
    "indexable", "seo", weight=10, hours=0.5,
    bad="The page tells Google not to list it", good="Search engines are allowed to list the page",
    impact="The page can't appear in search results, however good it is.",
    fix="Remove the noindex setting.",
)
def indexable(s):
    directives = " ".join(
        [_meta(s, "robots") or "", _meta(s, "googlebot") or "", s.headers.get("x-robots-tag", "")]
    )
    if re.search(r"\b(noindex|none)\b", directives, re.I):
        return Outcome(FAIL, f"Found the instruction “{_clip(directives, 60)}”.")
    return _ok("There is no noindex instruction.")


@rule(
    "title", "seo", weight=6, hours=0.5, needs_content=True,
    bad="The page has no title for search results", good="The page title is a good length",
    impact="The title is the headline people see on Google. It decides whether they click.",
    fix="Write a title of about 30 to 60 characters with the service, the location and the business name.",
)
def title(s):
    text = s.soup.title.get_text(" ", strip=True) if s.soup.title else ""
    if not text:
        return Outcome(FAIL, "The title tag is missing or empty.")
    evidence = f"“{_clip(text)}” ({len(text)} characters)."
    if len(text) < 15:
        return Outcome(WARN, evidence, "The search title is too short to sell the business")
    if len(text) > 70:
        return Outcome(WARN, evidence, "The search title is likely to be cut off")
    return _ok(evidence)


@rule(
    "description", "seo", weight=5, hours=0.5, needs_content=True,
    bad="There is no description for search results", good="A search description is set",
    impact="Google has to pick random text from the page instead of a message that earns the click.",
    fix="Write a meta description of 70 to 160 characters that ends with a reason to visit.",
)
def description(s):
    text = _meta(s, "description")
    if not text:
        return Outcome(FAIL, "The meta description is missing or empty.")
    if len(text) < 50:
        return Outcome(WARN, f"“{text}” ({len(text)} characters).", "The search description is very short")
    return _ok(f"“{_clip(text)}”")


@rule(
    "h1", "seo", weight=4, hours=0.5, needs_content=True,
    bad="The page has no main heading", good="The page has a main heading",
    impact="Visitors and search engines can't tell at a glance what the business offers.",
    fix="Add one clear H1 heading that says what the business does and where.",
)
def h1(s):
    heads = []
    for h in s.soup("h1"):
        text = h.get_text(" ", strip=True) or " ".join(i.get("alt", "") for i in h("img"))
        if text.strip():
            heads.append(text)
    if not heads:
        return Outcome(FAIL, "No H1 heading with text was found.")
    return _ok(f"“{_clip(heads[0])}”")


@rule(
    "canonical", "seo", weight=2, hours=0.5, needs_content=True,
    bad="The preferred page address is not declared", good="The preferred page address is declared",
    impact="Copies of the same page can compete with each other in search results.",
    fix="Add a canonical link tag to every page.",
)
def canonical(s):
    if s.soup.find("link", rel=lambda r: r and r.lower() == "canonical", href=True):
        return _ok("A canonical link is set.")
    return Outcome(FAIL, "There is no canonical link tag.")


@rule(
    "sitemap", "seo", weight=3, hours=0.5,
    bad="No sitemap for search engines", good="A sitemap is available",
    impact="Google can take longer to find new pages, products and offers.",
    fix="Generate a sitemap.xml and submit it in Google Search Console.",
)
def sitemap(s):
    if s.has_sitemap is None:
        return None
    if s.has_sitemap:
        return _ok("A valid sitemap was found.")
    return Outcome(FAIL, "No sitemap at /sitemap.xml, and none listed in robots.txt.")


@rule(
    "structured-data", "seo", weight=3, hours=2, needs_content=True,
    bad="Google isn't given the business details", good="Structured business details are present",
    impact="Hours, prices and ratings can't be shown as rich results.",
    fix="Add schema.org LocalBusiness data in JSON-LD format.",
)
def structured_data(s):
    if s.soup.find("script", type="application/ld+json") or s.soup.find(attrs={"itemtype": True}):
        return _ok("Structured data was found.")
    return Outcome(FAIL, "No schema.org data was found on the page.")


@rule(
    "social-preview", "seo", weight=3, hours=1, needs_content=True,
    bad="Shared links look plain", good="Shared links show a preview",
    impact="Links shared on WhatsApp, Facebook or LinkedIn appear without a proper picture or headline.",
    fix="Add Open Graph title, description and image tags.",
)
def social_preview(s):
    have = {t["property"].lower() for t in s.soup("meta", property=True) if t.get("content")}
    missing = [p for p in ("og:title", "og:image") if p not in have]
    if len(missing) == 2:
        return Outcome(FAIL, "The og:title and og:image tags are missing.")
    if missing:
        return Outcome(WARN, f"The {missing[0]} tag is missing.", "Shared links have an incomplete preview")
    return _ok("The title and image for shared links are set.")


# ---------------------------------------------------------------- speed


@rule(
    "server-response", "speed", weight=7, hours=3,
    bad="The server is very slow to answer", good="The server answers quickly",
    impact="Nothing can appear on screen until the server replies, so every visitor waits.",
    fix="Add page caching or a CDN, and review the hosting plan.",
)
def server_response(s):
    if s.ttfb_ms is None:
        return None
    evidence = f"The first response took {s.ttfb_ms / 1000:.1f} seconds, measured once from our location."
    if s.ttfb_ms > 1800:
        return Outcome(FAIL, evidence)
    if s.ttfb_ms > 800:
        return Outcome(WARN, evidence, "The server is slow to answer")
    return _ok(evidence)


@rule(
    "page-weight", "speed", weight=7, hours=3,
    bad="The page is very heavy", good="The page is a reasonable size",
    impact="On mobile data the page loads slowly and uses up the visitor's allowance.",
    fix="Resize and compress images, and remove unused scripts.",
)
def page_weight(s):
    sized = [a for a in s.assets if a.size is not None]
    if not sized:
        return None
    total = s.html_bytes + sum(a.size for a in sized)
    big = max(sized, key=lambda a: a.size)
    name = unquote(urlsplit(big.url).path.rsplit("/", 1)[-1]) or big.url
    largest = f"{_clip(name, 50)} ({_size(big.size)})"
    evidence = f"At least {_size(total)} to download. The largest file is {largest}."
    if total > 5_000_000:
        return Outcome(FAIL, evidence)
    if total > 2_500_000:
        return Outcome(WARN, evidence, "The page is heavier than it needs to be")
    if len(sized) < s.assets_total / 2:
        return None  # too little was measured to call it light
    return _ok(evidence)


@rule(
    "compression", "speed", weight=4, hours=0.5,
    bad="Text is sent uncompressed", good="Text is compressed",
    impact="Pages are several times larger to download than they need to be.",
    fix="Turn on gzip or Brotli compression on the server.",
)
def compression(s):
    encoding = s.headers.get("content-encoding", "").lower()
    if any(e in encoding for e in ("gzip", "br", "zstd", "deflate")):
        return _ok(f"The page is sent with {encoding} compression.")
    if len(s.html) < 3000:
        return None  # nothing worth compressing
    return Outcome(FAIL, f"{_size(len(s.html))} of HTML was sent without compression.")


@rule(
    "render-blocking", "speed", weight=4, hours=1.5,
    bad="Scripts hold up the first view", good="Scripts don't hold up the first view",
    impact="Visitors look at a blank screen while these scripts download.",
    fix="Add defer or async to scripts in the page head.",
)
def render_blocking(s):
    if not s.soup.head:
        return None
    blocking = [
        t for t in s.soup.head("script", src=True)
        if not (t.has_attr("async") or t.has_attr("defer") or t.get("type") == "module")
    ]
    evidence = f"{_plural(len(blocking), 'blocking script')} in the page head."
    if len(blocking) > 3:
        return Outcome(FAIL, evidence)
    return Outcome(WARN, evidence) if blocking else _ok("There are no blocking scripts in the page head.")


@rule(
    "caching", "speed", weight=3, hours=0.5,
    bad="Returning visitors download everything again", good="Files are kept for returning visitors",
    impact="Second and third page views are slower than they should be.",
    fix="Set long Cache-Control lifetimes on images, scripts and styles.",
)
def caching(s):
    host = urlsplit(s.url).hostname
    own = [a for a in s.assets if a.reachable and urlsplit(a.url).hostname == host]
    if len(own) < 3:
        return None
    uncached = [a for a in own if not re.search(r"max-age=0*[1-9]|immutable", a.cache_control or "")]
    if len(uncached) > len(own) / 2:
        return Outcome(FAIL, f"{len(uncached)} of {len(own)} files have no cache lifetime.")
    return _ok(f"{len(own) - len(uncached)} of {len(own)} files have a cache lifetime.")


@rule(
    "lazy-images", "speed", weight=2, hours=1, needs_content=True,
    bad="All images load at once", good="Images load as they are needed",
    impact="Pictures far down the page compete with the ones the visitor is looking at.",
    fix='Add loading="lazy" to images below the first screen.',
)
def lazy_images(s):
    images = s.soup("img", src=True)
    if len(images) < 8:
        return None
    lazy = [i for i in images if i.get("loading") == "lazy" or i.has_attr("data-src")]
    evidence = f"{len(lazy)} of {len(images)} images load lazily."
    return _ok(evidence) if lazy else Outcome(FAIL, evidence)


# ---------------------------------------------------------------- accessibility


@rule(
    "alt-text", "accessibility", weight=6, hours=1.5, needs_content=True,
    bad="Images have no text description", good="Images have text descriptions",
    impact="Blind visitors can't tell what the images show, and the images can't rank in image search.",
    fix='Describe each meaningful image in its alt text, and use alt="" for decoration.',
)
def alt_text(s):
    images = s.soup("img")
    if not images:
        return None
    missing = [i for i in images if not i.has_attr("alt") and i.get("role") != "presentation"]
    evidence = f"Images without an alt attribute: {len(missing)} of {len(images)}."
    if not missing:
        return _ok("Every image has an alt attribute.")
    if len(missing) / len(images) < 0.2:
        return Outcome(WARN, evidence, "Some images have no text description")
    return Outcome(FAIL, evidence)


@rule(
    "form-labels", "accessibility", weight=5, hours=1, needs_content=True,
    bad="Form fields are not labelled", good="Form fields are labelled",
    impact="People using a screen reader can't tell what to type, so they can't get in touch.",
    fix="Connect a label to every form field.",
)
def form_labels(s):
    skip = {"hidden", "submit", "button", "image", "reset"}
    fields = [f for f in s.soup(["input", "select", "textarea"]) if (f.get("type") or "").lower() not in skip]
    if not fields:
        return None
    targets = {label.get("for") for label in s.soup("label")}
    unlabelled = [
        f for f in fields
        if not (
            (f.get("id") and f["id"] in targets)
            or f.find_parent("label")
            or any(f.get(a) for a in ("aria-label", "aria-labelledby", "title"))
        )
    ]
    if unlabelled:
        return Outcome(FAIL, f"Fields without a label: {len(unlabelled)} of {len(fields)}.")
    return _ok("Every form field has a label.")


@rule(
    "language", "accessibility", weight=3, hours=0.25,
    bad="The page language is not set", good="The page language is set",
    impact="Screen readers may read the page aloud with the wrong pronunciation.",
    fix="Add a lang attribute to the html tag.",
)
def language(s):
    lang = s.soup.html.get("lang") if s.soup.html else None
    return _ok(f"The language is set to “{lang}”.") if lang else Outcome(FAIL, "The html tag has no lang.")


@rule(
    "link-names", "accessibility", weight=4, hours=1, needs_content=True,
    bad="Some links and buttons have no name", good="Links and buttons have names",
    impact="Icon-only links are announced as just “link”, so people can't tell where they go.",
    fix="Add visible text or an aria-label to each one.",
)
def link_names(s):
    def named(tag) -> bool:
        return bool(
            tag.get_text(strip=True)
            or any(tag.get(a) for a in ("aria-label", "aria-labelledby", "title"))
            or any(i.get("alt") or i.get("aria-label") for i in tag(["img", "svg"]))
        )

    controls = [*s.soup("a", href=True), *s.soup("button")]
    controls = [c for c in controls if c.get("aria-hidden") != "true"]
    if not controls:
        return None
    nameless = [c for c in controls if not named(c)]
    if nameless:
        return Outcome(FAIL, f"Links and buttons without a name: {len(nameless)} of {len(controls)}.")
    return _ok(f"All {len(controls)} links and buttons have a name.")


@rule(
    "zoom", "accessibility", weight=3, hours=0.25,
    bad="Zooming is blocked on phones", good="Visitors can zoom in",
    impact="People with weaker eyesight can't enlarge the text.",
    fix="Remove user-scalable=no and maximum-scale from the viewport tag.",
)
def zoom(s):
    viewport = _meta(s, "viewport")
    if not viewport:
        return None
    if re.search(r"user-scalable\s*=\s*(no|0)|maximum-scale\s*=\s*1(\.0*)?\s*(,|;|$)", viewport, re.I):
        return Outcome(FAIL, f"The viewport is set to “{_clip(viewport)}”.")
    return _ok("Pinch-to-zoom is allowed.")


# ---------------------------------------------------------------- conversion


@rule(
    "mobile", "conversion", weight=10, hours=8,
    bad="The site isn't set up for phones", good="The site is set up for phones",
    impact="On a phone, visitors see a tiny desktop page that they have to pinch and drag.",
    fix="Add a viewport tag and make the layout responsive.",
)
def mobile(s):
    if "width" in (_meta(s, "viewport") or "").lower():
        return _ok("A mobile viewport is set.")
    return Outcome(FAIL, "There is no mobile viewport setting.")


# A bare row of digits could be anything, so a number only counts as a phone number when it has an
# international prefix or an area code in brackets, or when a word such as "call" comes just before it.
PHONE = re.compile(
    r"(?:\b(?:call|phone|tel|telephone|mobile|cell|ring|whatsapp|hotline)\b[^\d+(]{0,20}|(?=\+\d|\(0?\d{2,4}\)))"
    r"(?P<number>\+?\(?\d[\d\s().-]{6,17}\d)(?![\w/-])",
    re.I,
)


def _chat_or_call_links(s: Snapshot) -> list[str]:
    return [a["href"] for a in s.soup("a", href=re.compile(r"^tel:|wa\.me/|api\.whatsapp\.com", re.I))]


@rule(
    "tap-to-call", "conversion", weight=6, hours=0.5, needs_content=True,
    bad="The phone number can't be tapped", good="Visitors can call or message in one tap",
    impact="Phone visitors have to copy the number by hand, and some won't bother.",
    fix="Turn the number into a tel: link and add a WhatsApp button.",
)
def tap_to_call(s):
    if _chat_or_call_links(s):
        return _ok("A tap-to-call or WhatsApp link was found.")
    if m := PHONE.search(s.text):
        return Outcome(FAIL, f"“{m['number']}” is shown as plain text.")
    return Outcome(WARN, "No phone or WhatsApp link was found on the page.", "There is no quick way to call")


@rule(
    "contact", "conversion", weight=7, hours=2, needs_content=True,
    bad="There is no obvious way to get in touch", good="Visitors can get in touch",
    impact="Interested people have nowhere to go, so the enquiry is lost.",
    fix="Add a short enquiry form and a contact link in the menu.",
)
def contact(s):
    link = s.soup.find("a", href=re.compile(r"^mailto:|contact|kontakt", re.I))
    if link or s.soup.find("textarea"):
        return _ok("A contact link or form was found.")
    if _chat_or_call_links(s):
        return Outcome(WARN, "Only a phone or WhatsApp link was found.", "There is no form or email option")
    return Outcome(FAIL, "No contact page, email link or enquiry form was found.")


@rule(
    "broken-links", "conversion", weight=5, hours=0.5,
    bad="Some links lead nowhere", good="The links work",
    impact="Visitors who hit an error page often give up, and it makes the business look careless.",
    fix="Correct or remove each broken link.",
)
def broken_links(s):
    known = [link for link in s.links if link.status is not None]
    if not known:
        return None
    broken = [link for link in known if link.status in (404, 410)]
    if broken:
        examples = ", ".join(f"“{_clip(b.text or b.url, 40)}”" for b in broken[:3])
        return Outcome(FAIL, f"Broken links: {len(broken)} of {len(known)} checked, including {examples}.")
    return _ok(f"No broken links among the {len(known)} checked.")


CTA = re.compile(
    r"\b(book|order|buy|shop|reserve|schedule|appointment|quote|get started|sign up|subscribe|"
    r"contact us|call (us|now)|enquire|inquire|start|try|join|donate|add to cart|whatsapp)\b", re.I,
)


@rule(
    "call-to-action", "conversion", weight=6, hours=2, needs_content=True,
    bad="Visitors aren't told what to do next", good="There is a clear next step",
    impact="People who like what they see still leave, because nothing asks them to act.",
    fix="Put one clear button near the top, such as “Book a table” or “Get a quote”.",
)
def call_to_action(s):
    lang = (s.soup.html.get("lang") or "en") if s.soup.html else "en"
    if not lang.lower().startswith("en"):
        return None  # the wording list is English only
    for tag in s.soup(["a", "button", "input"]):
        text = tag.get("value", "") if tag.name == "input" else tag.get_text(" ", strip=True)
        if len(text) < 60 and CTA.search(text):
            return _ok(f"Found “{_clip(text, 50)}”.")
    return Outcome(FAIL, "No button or link with a clear action was found.")


ANALYTICS = re.compile(
    r"googletagmanager|google-analytics|gtag\(|plausible\.io|matomo|fbevents\.js|clarity\.ms|hotjar|"
    r"umami|usefathom|segment\.com|mixpanel|posthog|cloudflareinsights|_vercel/insights", re.I,
)


@rule(
    "analytics", "conversion", weight=4, hours=1,
    bad="Nobody is measuring visitors", good="Visitor analytics are installed",
    impact="There is no way to know which adverts, pages or posts bring in customers.",
    fix="Install a privacy-friendly analytics tool and track enquiries.",
)
def analytics(s):
    if m := ANALYTICS.search(s.html):
        return _ok(f"Found {m[0].rstrip('(')}.")
    return Outcome(WARN, "No common analytics tool was found in the page source.")


@rule(
    "privacy", "conversion", weight=3, hours=1, needs_content=True,
    bad="There is no privacy policy link", good="A privacy policy is linked",
    impact="Careful customers and advertising platforms expect one, and many countries require it.",
    fix="Publish a privacy policy and link to it in the footer.",
)
def privacy(s):
    for a in s.soup("a", href=True):
        if re.search(r"privacy|datenschutz|privacidad", a["href"] + a.get_text(), re.I):
            return _ok("A privacy policy link was found.")
    return Outcome(FAIL, "No link mentioning privacy was found.")


@rule(
    "freshness", "conversion", weight=2, hours=0.25, needs_content=True,
    bad="The site looks abandoned", good="The copyright year is current",
    impact="An old date in the footer makes people wonder if the business is still open.",
    fix="Update the footer year, and have it change automatically.",
)
def freshness(s):
    years = [
        int(y)
        for m in re.finditer(r"(?:©|\(c\)|copyright)(.{0,40})", s.text, re.I)
        for y in re.findall(r"\b(?:19|20)\d\d\b", m[1])
    ]
    if not years:
        return None
    if max(years) < s.fetched_at.year - 1:
        return Outcome(FAIL, f"The footer still says {max(years)}.")
    return _ok(f"The footer says {max(years)}.")


# ---------------------------------------------------------------- running the rules

CATEGORY_WEIGHT = {"security": 25, "seo": 20, "speed": 20, "accessibility": 15, "conversion": 20}
CREDIT = {PASS: 1.0, WARN: 0.5, FAIL: 0.0}


def _site_name(s: Snapshot) -> str:
    tag = s.soup.find("meta", property="og:site_name")
    if tag and (tag.get("content") or "").strip():
        return _clip(tag["content"], 60)
    return (urlsplit(s.url).hostname or s.url).removeprefix("www.")


def _contacts(s: Snapshot) -> tuple[list[str], list[str]]:
    emails, phones = [], []
    for a in s.soup("a", href=True):
        scheme, _, rest = a["href"].strip().partition(":")
        value = unquote(rest.split("?")[0]).strip()
        if scheme.lower() == "mailto" and re.fullmatch(r"[^@\s,]+@[^@\s,]+\.\w+", value):
            emails.append(value.lower())
        elif scheme.lower() == "tel" and re.search(r"\d{5}", re.sub(r"\D", "", value)):
            phones.append(value)
    return list(dict.fromkeys(emails)), list(dict.fromkeys(phones))


# The rules that make sense page by page. The rest describe the server or the site as a whole.
PAGE_RULES = {"indexable", "title", "description", "h1", "alt-text", "form-labels", "link-names", "mobile"}


def _run_rules(s: Snapshot, rules: list[Rule]) -> list[Finding]:
    findings = []
    for r in rules:
        if r.needs_content and s.is_js_shell:
            continue
        out = r.run(s)
        if out is None:
            continue
        wording = r.good if out.status == PASS else (out.title or r.bad)
        findings.append(
            Finding(r.id, r.category, out.status, wording, out.evidence, r.impact, r.fix, r.weight, r.hours)
        )
    return findings


def _audit_pages(s: Snapshot) -> list[PageAudit]:
    def page_title(p: Snapshot) -> str:
        return p.soup.title.get_text(" ", strip=True) if p.soup.title else ""

    titles = {page_title(s)}
    audits = []
    for page in s.pages:
        issues = [f for f in _run_rules(page, [r for r in RULES if r.id in PAGE_RULES]) if f.status != PASS]
        text = page_title(page)
        if text and text in titles and not page.is_js_shell:
            issues.append(
                Finding(
                    "duplicate-title", "seo", WARN, "The title is the same as another page's",
                    f"“{_clip(text)}”", "Google can't tell which page to show.",
                    "Give every page its own title.", 3, 0.25,
                )
            )
        titles.add(text)
        audits.append(PageAudit(page.url, sorted(issues, key=lambda f: -f.weight)))
    return audits


def run_audit(s: Snapshot) -> Audit:
    findings = _run_rules(s, RULES)

    scores: dict[str, int | None] = {}
    for category in CATEGORIES:
        group = [f for f in findings if f.category == category]
        total = sum(f.weight for f in group)
        earned = sum(f.weight * CREDIT[f.status] for f in group)
        scores[category] = round(100 * earned / total) if total else None
    scored = {c: v for c, v in scores.items() if v is not None}
    overall = sum(v * CATEGORY_WEIGHT[c] for c, v in scored.items()) / sum(CATEGORY_WEIGHT[c] for c in scored)

    notes = []
    if s.is_js_shell:
        notes.append(
            "This page is drawn by JavaScript, so its wording, images and forms could not be checked. "
            "Those checks were skipped and don't affect the score."
        )
    if s.assets_total > len(s.assets):
        notes.append(f"Only the first {len(s.assets)} of {s.assets_total} files on the page were measured.")
    emails, phones = _contacts(s)
    return Audit(
        url=s.url,
        audited_at=s.fetched_at,
        findings=findings,
        scores=scores,
        score=round(overall),
        notes=notes,
        emails=emails,
        phones=phones,
        site_name=_site_name(s),
        pages=_audit_pages(s),
    )
