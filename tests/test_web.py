import pytest

from auditpitch.demo import demo_snapshot
from auditpitch.model import AuditError
from auditpitch.web import create_app


def fake_snapshot(url):
    if "down" in url:
        raise AuditError("Could not connect.")
    return demo_snapshot()


@pytest.fixture
def client():
    return create_app(snapshot=fake_snapshot).test_client()


def test_audit_flow(client):
    reply = client.post("/audit", data={"url": "x.com", "name": "Sam", "rate": "50", "currency": "EUR"})
    assert reply.status_code == 303
    page = client.get(reply.location)
    assert page.status_code == 200 and "EUR" in page.text and "Sam" in page.text
    assert "What it would cost" in client.get(reply.location + "/report").text
    assert "What it would cost" not in client.get(reply.location + "/report?noquote=1").text


@pytest.mark.parametrize("data", [{"url": "down.com"}, {"url": "x.com", "rate": "lots"}])
def test_errors_are_shown_and_input_is_kept(client, data):
    reply = client.post("/audit", data=data)
    assert reply.status_code == 422 and 'role="alert"' in reply.text and data["url"] in reply.text


def test_demo(client):
    assert client.get("/").status_code == 200
    assert "Sunrise Bakery" in client.post("/demo", follow_redirects=True).text


def test_unknown_result(client):
    assert client.get("/result/nope").status_code == 404


def test_other_origins_and_hosts_are_refused(client):
    assert client.post("/demo", headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post("/demo", headers={"Origin": "http://localhost"}).status_code == 303
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400
