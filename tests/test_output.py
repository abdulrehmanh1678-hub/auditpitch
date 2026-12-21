import csv
import json

import pytest

from auditpitch import cli
from auditpitch.batch import audit_leads, read_leads, safe_cell, slug, write_results
from auditpitch.checks import run_audit
from auditpitch.demo import demo_snapshot
from auditpitch.model import AuditError, Snapshot
from auditpitch.pitch import Profile, build_email, build_quote, opportunity
from auditpitch.report import render_report

ATTACK = "<script>alert(1)</script>"


@pytest.fixture
def demo():
    return run_audit(demo_snapshot())


def test_quote_adds_up(demo):
    quote = build_quote(demo, Profile(rate=40, currency="PKR"))
    essentials, complete = quote.packages
    assert essentials.hours < complete.hours == quote.total_hours
    assert complete.price == f"PKR {complete.hours * 40:,.0f}"
    assert sum(quote.by_category.values()) == pytest.approx(sum(f.hours for f in demo.issues))


def test_perfect_site_gets_no_quote_and_an_honest_email(demo):
    demo.findings = demo.passed
    assert build_quote(demo, Profile()).packages == []
    assert "passed every check" in build_email(demo, Profile()).body
    assert "Nothing to fix" in render_report(demo, Profile())


def test_email_names_the_worst_issue_first(demo):
    body = build_email(demo, Profile(name="Sam")).body
    assert f"1. {demo.issues[0].title}" in body
    assert "Sam" in body and "{" not in body


def test_opportunity_is_bounded_and_rewards_reachable_leads(demo):
    with_contact = opportunity(demo)
    demo.emails, demo.phones = [], []
    assert 0 <= opportunity(demo) < with_contact <= 100


def test_report_escapes_text_from_the_audited_site():
    html = f'<title>&lt;script&gt;alert(1)&lt;/script&gt; padding text</title><h1 title="x">&lt;script&gt;alert(1)&lt;/script&gt;</h1>{"word " * 60}'
    audit = run_audit(Snapshot("https://evil.example/", html))
    assert any(ATTACK in f.evidence for f in audit.findings)
    audit.issues[0].evidence = ATTACK
    audit.site_name = ATTACK
    assert "<script" not in render_report(audit, Profile(name=ATTACK))


def test_report_can_hide_prices(demo):
    assert "What it would cost" in render_report(demo, Profile())
    assert "What it would cost" not in render_report(demo, Profile(), show_quote=False)


@pytest.mark.parametrize("bad", [{"color": "red;}"}, {"rate": -1}, {"rate": "abc"}, {"rate": "nan"}])
def test_profile_rejects_bad_values(bad):
    with pytest.raises(AuditError):
        Profile(**bad)


def test_profile_text_color_is_readable():
    assert Profile(color="#ffee00").on_color == "#111111"
    assert Profile(color="#0f4c5c").on_color == "#ffffff"


def test_profile_website_cannot_be_a_script():
    assert Profile(website="javascript:alert(1)").website.startswith("https://")


def test_profile_file(tmp_path):
    path = tmp_path / "p.toml"
    path.write_text('name = "Sam"\nrate = 30\n', encoding="utf-8")
    assert Profile.load(path).rate == 30
    path.write_text('nmae = "Sam"', encoding="utf-8")
    with pytest.raises(AuditError, match="nmae"):
        Profile.load(path)


@pytest.mark.parametrize(
    ("text", "urls"),
    [
        ("Name,Website\nA,a.com\nB,\nC,https://c.com\n", ["a.com", "https://c.com"]),
        ("a.com\nb.com\nA.com/\n\n", ["a.com", "b.com"]),
        ("\ufeffurl\na.com\n", ["a.com"]),
    ],
)
def test_read_leads(tmp_path, text, urls):
    path = tmp_path / "leads.csv"
    path.write_text(text, encoding="utf-8")
    assert [lead.url for lead in read_leads(path)] == urls


def test_read_leads_explains_a_missing_column(tmp_path):
    path = tmp_path / "leads.csv"
    path.write_text("name,city\nA,B\n", encoding="utf-8")
    with pytest.raises(AuditError, match="'url'"):
        read_leads(path)


def test_batch_survives_failures_and_ranks(tmp_path, page):
    def fake(url):
        if url == "down.com":
            raise AuditError("down")
        if url == "odd.com":
            raise RuntimeError("bug")
        if url == "bad.com":
            return run_audit(demo_snapshot())
        return run_audit(page('<a href="tel:123456">Book now</a>', url="https://good.com/"))

    path = tmp_path / "l.csv"
    path.write_text("name,url\n=cmd(),good.com\nBad,bad.com\n,down.com\n,odd.com\n", encoding="utf-8")
    results = audit_leads(read_leads(path), fake)
    assert [r.lead.url for r in results] == ["bad.com", "good.com", "down.com", "odd.com"]
    table = write_results(results, tmp_path / "out", Profile())
    rows = list(csv.DictReader(table.open(encoding="utf-8-sig")))
    assert rows[0]["rank"] == "1" and rows[1]["business"] == "'=cmd()"
    assert rows[2]["error"] == "down" and "RuntimeError" in rows[3]["error"]
    assert (tmp_path / "out" / rows[0]["report"]).is_file()


def test_safe_cell():
    assert safe_cell("+1 555") == "'+1 555"
    assert safe_cell("plain") == "plain"


@pytest.mark.parametrize("url", ["https://a.com/../../etc", "https://a.com/\\..\\x", "https://a.com/?q=/../"])
def test_slug_is_a_safe_file_name(url):
    assert "/" not in slug(url) and "\\" not in slug(url) and not slug(url).startswith(".")


def test_cli_demo(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["demo"]) == 0
    assert "Sunrise Bakery" in capsys.readouterr().out
    assert len(list((tmp_path / "reports").iterdir())) == 2


def test_cli_json(server, capsys):
    server.routes["/"] = (200, {"Content-Type": "text/html"}, b"<h1>Hello</h1>")
    assert cli.main(["audit", server.url, "--allow-private", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["url"].startswith(server.url)


def test_cli_reports_errors_without_a_traceback(capsys):
    assert cli.main(["audit", "http://127.0.0.1"]) == 1
    assert "private network" in capsys.readouterr().err


def test_cli_init_never_overwrites(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["init"]) == 0
    assert Profile.load(tmp_path / "auditpitch.toml").rate == 25
    assert cli.main(["init"]) == 1
