import json
from datetime import timedelta

import pytest

from auditpitch import cli
from auditpitch.checks import run_audit
from auditpitch.demo import demo_snapshot
from auditpitch.model import Audit, AuditError, Snapshot
from auditpitch.pitch import Profile, build_quote
from auditpitch.progress import build_update_email, compare, latest, load, save
from auditpitch.report import render_progress

HTML = {"Content-Type": "text/html"}


@pytest.fixture
def before():
    return run_audit(demo_snapshot())


@pytest.fixture
def after(before):
    snap = demo_snapshot()
    snap.html = snap.html.replace("<title>Home</title>", "<title>Sunrise Bakery, sourdough and cakes</title>")
    snap.headers["x-frame-options"] = "DENY"
    del snap.headers["content-encoding"]
    snap.html += "<!--" + "x" * 5000 + "-->"
    snap.fetched_at = before.audited_at + timedelta(days=30)
    return run_audit(snap)


def ids(findings):
    return {f.id for f in findings}


def test_compare(before, after):
    p = compare(before, after)
    assert ids(p.fixed) == {"title", "clickjacking"}
    assert ids(p.new) == {"compression"}
    assert ids(p.new) | ids(p.still_open) == ids(after.issues)


def test_order_of_arguments_does_not_matter(before, after):
    assert ids(compare(after, before).fixed) == ids(compare(before, after).fixed)


def test_a_check_that_ran_once_is_neither_fixed_nor_new(before, after):
    before.findings = [f for f in before.findings if f.id not in ("title", "compression")]
    p = compare(before, after)
    assert "title" not in ids(p.fixed)
    assert "compression" not in ids(p.new) and "compression" in ids(p.still_open)


def test_different_sites_are_refused(before):
    other = run_audit(Snapshot("https://other.example/", "<p>hi</p>"))
    with pytest.raises(AuditError, match="different sites"):
        compare(before, other)


def test_saved_audit_round_trips(before, tmp_path):
    save(before, tmp_path)
    again = latest(tmp_path)
    assert again.to_dict() == before.to_dict()
    assert latest(tmp_path / "nothing") is None


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"url": 1}', "null"])
def test_bad_files_are_explained(tmp_path, text):
    path = tmp_path / "x.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(AuditError):
        load(path)


def test_tampered_file_cannot_inject_html(before, after):
    data = before.to_dict()
    data["site_name"] = data["findings"][0]["evidence"] = "<script>x</script>"
    after.site_name = "<script>x</script>"
    assert "<script" not in render_progress(compare(Audit.from_dict(data), after), Profile())


def test_update_email(before, after):
    before.score, after.score = 36, 52
    body = build_update_email(compare(before, after), Profile(name="Sam")).body
    assert "from 36 to 52" in body
    assert "Fixed since last time:\n- " in body and "Sam" in body


def test_update_email_does_not_invent_progress(before):
    body = build_update_email(compare(before, before), Profile()).body
    assert "unchanged" in body and "Fixed" not in body and "New" not in body


def test_track_command(server, tmp_path, capsys):
    server.routes["/"] = (200, HTML, b"<h1>Shop</h1><p>We sell shoes.</p>")
    command = ["track", server.url, "--allow-private", "-o", str(tmp_path)]
    assert cli.main(command) == 0
    assert "starting point" in capsys.readouterr().out
    server.routes["/"] = (200, HTML, b"<html lang=en><p>We sell shoes.</p>")
    assert cli.main(command) == 0
    out = capsys.readouterr().out
    assert "Fixed: 1\n  The page language is set" in out
    assert "New: 1\n  The page has no main heading" in out
    assert len(list(tmp_path.glob("*.progress.html"))) == 1
    files = sorted(map(str, tmp_path.glob("history/*/*.json")))
    assert len(files) == 2
    assert cli.main(["compare", *files, "-o", str(tmp_path / "c")]) == 0


def test_rules_command_lists_ids_accepted_by_the_profile(capsys):
    assert cli.main(["rules"]) == 0
    listed = [line.split()[0] for line in capsys.readouterr().out.splitlines() if " h  " in line]
    assert len(listed) > 30
    Profile(hours=dict.fromkeys(listed, 1))


def test_custom_hours_change_the_quote(before):
    default = build_quote(before, Profile()).total_hours
    assert build_quote(before, Profile(hours={"mobile": 18})).total_hours == default + 10


@pytest.mark.parametrize("hours", [{"nope": 1}, {"mobile": -1}, {"mobile": "2"}, {"mobile": True}, 5])
def test_bad_hours_are_refused(hours):
    with pytest.raises(AuditError):
        Profile(hours=hours)


def test_json_output_can_be_compared(server, tmp_path, capsys):
    server.routes["/"] = (200, HTML, b"<h1>Shop</h1>")
    cli.main(["audit", server.url, "--allow-private", "--json"])
    assert Audit.from_dict(json.loads(capsys.readouterr().out)).findings
