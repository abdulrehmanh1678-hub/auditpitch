"""A fictional bakery website, so people can try the tool without auditing anyone."""

from importlib.resources import files

from .model import Asset, Snapshot


def demo_snapshot() -> Snapshot:
    url = "https://sunrise-bakery.example/"
    html = files("auditpitch").joinpath("demo_site.html").read_text(encoding="utf-8")
    photos = [("hero-bread.jpg", 3_900_000), ("cakes.jpg", 1_450_000), ("shop-front.jpg", 980_000)]
    scripts = [("jquery.js", 288_000), ("slider.js", 96_000)]
    assets = [Asset(f"{url}img/{n}", "image", size, "", True) for n, size in photos]
    assets += [Asset(f"{url}js/{n}", "script", size, "", True) for n, size in scripts]
    return Snapshot(
        url=url,
        html=html,
        headers={"content-type": "text/html", "server": "Apache/2.4.29", "content-encoding": "gzip"},
        ttfb_ms=1340,
        html_bytes=len(html),
        assets=assets,
        assets_total=len(assets),
        http_redirects=False,
        has_robots=True,
        has_sitemap=False,
        cert_days_left=71,
    )
