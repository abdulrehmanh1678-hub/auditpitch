"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .batch import audit_leads, read_leads, slug, write_results
from .checks import RULES, run_audit
from .fetch import MAX_PAGES, take_snapshot
from .model import CATEGORIES, Audit, AuditError
from .pitch import Profile, build_email, build_quote, opportunity
from .progress import build_update_email, compare, latest, load, save
from .report import render_progress, render_report, verdict, write_pdf

PROFILE = Path("auditpitch.toml")
TEMPLATE = """\
# These details appear on your reports and in your emails.
name = "Your Name"
business = ""
email = ""
website = ""
color = "#0f4c5c"   # your brand color
currency = "USD"
rate = 25           # your hourly rate, used for quotes

# Optional: your own time estimates. Run "auditpitch rules" to see every check and its default.
[hours]
# mobile = 12
"""


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = _parser().parse_args(argv)
    try:
        return args.run(args)
    except AuditError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="auditpitch", description="Website audits that help you win clients.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(required=True, metavar="command")

    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--profile", type=Path, help="your details (default: auditpitch.toml, if present)")
    shared.add_argument("-o", "--out", type=Path, default=Path("reports"), help="output folder")
    shared.add_argument("--no-quote", action="store_true", help="leave prices out of the report")

    network = argparse.ArgumentParser(add_help=False)
    network.add_argument("--timeout", type=_positive, default=15, help="seconds to wait for each request")
    network.add_argument("--allow-private", action="store_true", help="allow localhost and private addresses")

    a = sub.add_parser("audit", parents=[shared, network], help="audit one website")
    a.add_argument("url")
    a.add_argument("--pdf", action="store_true", help="also save a PDF (needs Chrome or Edge)")
    a.add_argument("--json", action="store_true", help="print the result as JSON and write no files")
    a.add_argument(
        "--pages", type=int, choices=range(1, MAX_PAGES + 1), default=1, metavar=f"1-{MAX_PAGES}",
        help="how many pages to check, homepage included (default: 1)",
    )
    a.set_defaults(run=_audit)

    t = sub.add_parser("track", parents=[shared, network], help="audit again and report what changed")
    t.add_argument("url")
    t.add_argument("--pdf", action="store_true", help="also save a PDF (needs Chrome or Edge)")
    t.set_defaults(run=_track)

    c = sub.add_parser("compare", parents=[shared], help="compare two saved audits of the same site")
    c.add_argument("before", type=Path, help="the older .json file")
    c.add_argument("after", type=Path, help="the newer .json file")
    c.add_argument("--pdf", action="store_true", help="also save a PDF (needs Chrome or Edge)")
    c.set_defaults(run=_compare)

    sub.add_parser("rules", help="list every check").set_defaults(run=_rules)

    b = sub.add_parser("batch", parents=[shared, network], help="audit a list of leads and rank them")
    b.add_argument("file", type=Path, help="CSV with a url column, or a text file with one address per line")
    b.add_argument("--workers", type=int, choices=range(1, 9), default=4, metavar="1-8")
    b.set_defaults(run=_batch)

    d = sub.add_parser("demo", parents=[shared], help="make a sample report without using the network")
    d.add_argument("--pdf", action="store_true", help="also save a PDF (needs Chrome or Edge)")
    d.set_defaults(run=_demo)

    s = sub.add_parser("serve", help="open the web app on this computer")
    s.add_argument("--port", type=int, default=5000)
    s.add_argument("--profile", type=Path)
    s.set_defaults(run=_serve)

    sub.add_parser("init", help="create auditpitch.toml with your details").set_defaults(run=_init)
    return p


def _positive(text: str) -> float:
    value = float(text)
    if not 0 < value <= 120:
        raise argparse.ArgumentTypeError("must be between 0 and 120")
    return value


def _profile(args) -> Profile:
    if args.profile:
        return Profile.load(args.profile)
    return Profile.load(PROFILE) if PROFILE.is_file() else Profile()


def _audit(args) -> int:
    profile = _profile(args)
    audit = run_audit(take_snapshot(args.url, args.timeout, args.allow_private, args.pages))
    if args.json:
        print(json.dumps(audit.to_dict(), indent=2, ensure_ascii=False))
        return 0
    _save(audit, profile, args)
    return 0


def _track(args) -> int:
    profile = _profile(args)
    audit = run_audit(take_snapshot(args.url, args.timeout, args.allow_private))
    folder = args.out / "history" / slug(audit.url)
    previous = latest(folder)
    save(audit, folder)
    if previous is None:
        _print_summary(audit, profile)
        print(f"\nSaved as the starting point in {folder}. Run this again later to see what changed.")
        return 0
    return _report_progress(previous, audit, profile, args)


def _compare(args) -> int:
    return _report_progress(load(args.before), load(args.after), _profile(args), args)


def _report_progress(before: Audit, after: Audit, profile: Profile, args) -> int:
    p = compare(before, after)
    print(f"\n{after.site_name}: {before.score} to {after.score} out of 100")
    for label, group in (("Fixed", p.fixed), ("New", p.new), ("Still open", p.still_open)):
        print(f"\n{label}: {len(group)}")
        for f in group:
            print(f"  {f.title}")
    email = build_update_email(p, profile)
    base = args.out / f"{slug(after.url)}.progress"
    _write(base, render_progress(p, profile), f"Subject: {email.subject}\n\n{email.body}", args.pdf)
    return 0


def _rules(_args) -> int:
    for category, label in CATEGORIES.items():
        print(f"\n{label}")
        for r in RULES:
            if r.category == category:
                print(f"  {r.id:<18}{r.hours:>5g} h  {r.good}")
    return 0


def _demo(args) -> int:
    from .demo import demo_snapshot

    _save(run_audit(demo_snapshot()), _profile(args), args)
    return 0


def _save(audit: Audit, profile: Profile, args) -> None:
    _print_summary(audit, profile)
    email = build_email(audit, profile)
    html = render_report(audit, profile, not args.no_quote)
    _write(args.out / slug(audit.url), html, f"Subject: {email.subject}\n\n{email.body}", args.pdf)


def _write(base: Path, html: str, email: str, pdf: bool) -> None:
    base.parent.mkdir(parents=True, exist_ok=True)
    files = [Path(f"{base}.html"), Path(f"{base}.email.txt")]
    files[0].write_text(html, encoding="utf-8")
    files[1].write_text(email, encoding="utf-8")
    if pdf:
        files.append(Path(f"{base}.pdf"))
        write_pdf(html, files[-1])
    print("\nSaved")
    for f in files:
        print(f"  {f}")


def _print_summary(audit: Audit, profile: Profile) -> None:
    print(f"\n{audit.site_name}  {audit.url}")
    print(f"Score {audit.score}/100: {verdict(audit.score)}\n")
    for key, label in CATEGORIES.items():
        value = audit.scores[key]
        bar = "not checked" if value is None else f"{'█' * round(value / 5):░<20} {value:>3}"
        print(f"  {label:<33}{bar}")
    if audit.issues:
        print("\nTop issues")
        for f in audit.issues[:5]:
            print(f"  [{f.severity}] {f.title}\n      {f.evidence}")
        q = build_quote(audit, profile)
        print(f"\nFixing all {len(audit.issues)} issues: about {q.total_hours:g} hours, {q.total_price}")
    for page in audit.pages:
        print(f"\n{page.url}: {len(page.issues)} to improve")
        for f in page.issues:
            print(f"  {f.title}")
    for note in audit.notes:
        print(f"\nNote: {note}")


def _batch(args) -> int:
    profile, leads = _profile(args), read_leads(args.file)
    print(f"Auditing {len(leads)} websites…")
    done = 0

    def show(r) -> None:
        nonlocal done
        done += 1
        detail = f"score {r.audit.score}" if r.audit else r.error
        print(f"  [{done}/{len(leads)}] {r.lead.url}: {detail}", flush=True)

    results = audit_leads(
        leads, lambda u: run_audit(take_snapshot(u, args.timeout, args.allow_private)), args.workers, show
    )
    table = write_results(results, args.out, profile, not args.no_quote)
    good = [r for r in results if r.audit]
    if good:
        print("\nBest leads")
        for r in good[:5]:
            print(f"  {opportunity(r.audit):>3}  {r.audit.site_name}: {r.audit.count('critical')} critical, "
                  f"{r.audit.count('important')} important")
    print(f"\nSaved {table}, with a report and an email draft for {len(good)} of {len(results)} websites.")
    return 0 if good else 1


def _serve(args) -> int:
    from .web import create_app

    app = create_app(_profile(args))
    print(f"AuditPitch is running at http://127.0.0.1:{args.port} (press Ctrl+C to stop)")
    app.run(host="127.0.0.1", port=args.port, threaded=True)
    return 0


def _init(_args) -> int:
    if PROFILE.exists():
        raise AuditError(f"{PROFILE} already exists, so it was left alone.")
    PROFILE.write_text(TEMPLATE, encoding="utf-8")
    print(f"Created {PROFILE}. Add your details, then run: auditpitch audit example.com")
    return 0
