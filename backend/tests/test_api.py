"""HTTP surface: POST /alert, GET /health, GET /events, GET /events/{id}.

End-to-end through FastAPI against the fake target, so these cover the
integration criteria: the target receives the canonical body with the right auth
header, the 202 comes back even when the target is down, and the audit endpoints
never expose a credential.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging

import httpx

from app.db import DELIVERED, FAILED, SKIPPED, SUPPRESSED

from .conftest import (
    BEARER_PATH,
    BEARER_TARGET,
    BEARER_TOKEN,
    HMAC_PATH,
    HMAC_SECRET,
    HMAC_SECRET_ENV,
    HMAC_TARGET,
    KUMA_DOWN,
    TEST_EVENT,
)


# --- health ------------------------------------------------------------------
def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200

    body = response.json()
    assert body["status"] == "ok"
    assert body["db"] is True
    assert body["targets"] == 2


# --- POST /alert -------------------------------------------------------------
def test_alert_returns_202_and_persists(client):
    response = client.post("/alert", json=TEST_EVENT, params={"source": "test"})
    assert response.status_code == 202

    ack = response.json()
    assert ack["accepted"] is True
    assert ack["name"] == "smoke"
    assert ack["status"] == "down"
    assert ack["targets"] == [HMAC_TARGET, BEARER_TARGET]

    stored = client.get(f"/events/{ack['event_id']}").json()
    assert stored["source"] == "test"
    assert stored["name"] == "smoke"
    assert stored["raw_body"] == TEST_EVENT


def test_alert_forwards_the_canonical_body_with_correct_auth(client, recorder):
    ack = client.post("/alert", json=KUMA_DOWN).json()

    signed_body = recorder.body_for_path(HMAC_PATH)
    payload = json.loads(signed_body)
    assert payload == {
        "source": "uptime-kuma",
        "name": "hermes",
        "status": "down",
        "severity": "critical",
        "message": KUMA_DOWN["msg"],
        "time": "2024-05-05T10:00:00+00:00",
        "event_id": ack["event_id"],
    }

    expected = hmac.new(HMAC_SECRET.encode(), signed_body, hashlib.sha256).hexdigest()
    assert recorder.for_path(HMAC_PATH)[0].headers["X-Webhook-Signature"] == f"sha256={expected}"
    assert recorder.for_path(BEARER_PATH)[0].headers["Authorization"] == f"Bearer {BEARER_TOKEN}"


def test_alert_sniffs_the_source_when_it_is_not_declared(client):
    ack = client.post("/alert", json=KUMA_DOWN).json()
    assert ack["source"] == "uptime-kuma"


def test_alert_rejects_a_source_that_is_not_accepted(client, recorder):
    response = client.post("/alert", json=TEST_EVENT, params={"source": "nagios"})

    assert response.status_code == 400
    assert "not accepted" in response.json()["detail"]
    assert recorder.requests == []
    assert client.get("/events").json()["count"] == 0


def test_alert_rejects_an_empty_body(client):
    assert client.post("/alert", content=b"").status_code == 400


def test_alert_accepts_a_non_json_body_for_the_audit_trail(client):
    response = client.post("/alert", content=b"plain text alarm", params={"source": "test"})
    assert response.status_code == 202
    assert client.get(f"/events/{response.json()['event_id']}").json()["raw_body"] == (
        "plain text alarm"
    )


def test_alert_acks_fast_even_when_the_target_is_down(client, recorder):
    """The 202 is about durability, not about the target being reachable."""
    # One outcome per configured attempt: 3 for the hmac target, 2 for bearer.
    recorder.program(HMAC_PATH, *[httpx.ConnectError("refused")] * 3)
    recorder.program(BEARER_PATH, *[httpx.ConnectError("refused")] * 2)

    response = client.post("/alert", json=TEST_EVENT, params={"source": "test"})
    assert response.status_code == 202

    detail = client.get(f"/events/{response.json()['event_id']}").json()
    assert {d["status"] for d in detail["deliveries"]} == {FAILED}
    assert all("ConnectError" in d["last_error"] for d in detail["deliveries"])


def test_delivery_state_is_reflected_in_events_detail(client, recorder):
    recorder.program(HMAC_PATH, 500, 200)
    ack = client.post("/alert", json=TEST_EVENT, params={"source": "test"}).json()

    deliveries = {
        d["target_id"]: d for d in client.get(f"/events/{ack['event_id']}").json()["deliveries"]
    }
    assert deliveries[HMAC_TARGET]["status"] == DELIVERED
    assert deliveries[HMAC_TARGET]["attempts"] == 2
    assert deliveries[BEARER_TARGET]["status"] == DELIVERED
    assert deliveries[BEARER_TARGET]["attempts"] == 1


def test_duplicate_within_the_window_is_suppressed(client, recorder, clock):
    first = client.post("/alert", json=TEST_EVENT, params={"source": "test"}).json()
    clock.advance(30)
    second = client.post("/alert", json=TEST_EVENT, params={"source": "test"}).json()

    assert first["targets"] and not first["suppressed"]
    assert second["targets"] == []
    assert set(second["suppressed"]) == {HMAC_TARGET, BEARER_TARGET}
    assert len(recorder.requests) == 2  # one per target, from the first alert only

    detail = client.get(f"/events/{second['event_id']}").json()
    assert detail["suppressed"] is True
    assert {d["status"] for d in detail["deliveries"]} == {SUPPRESSED}


# --- GET /events -------------------------------------------------------------
def test_events_is_empty_then_lists_newest_first(client, clock):
    assert client.get("/events").json() == {"count": 0, "events": []}

    client.post("/alert", json=TEST_EVENT, params={"source": "test"})
    clock.advance(1000)
    client.post("/alert", json=KUMA_DOWN)

    body = client.get("/events").json()
    assert body["count"] == 2
    assert [e["source"] for e in body["events"]] == ["uptime-kuma", "test"]


def test_events_filters_and_limit_validation(client, clock):
    client.post("/alert", json=TEST_EVENT, params={"source": "test"})
    clock.advance(1000)
    client.post("/alert", json=KUMA_DOWN)

    assert client.get("/events", params={"source": "uptime-kuma"}).json()["count"] == 1
    assert client.get("/events", params={"status": "down"}).json()["count"] == 2
    assert client.get("/events", params={"status": "up"}).json()["count"] == 0
    assert client.get("/events", params={"limit": 1}).json()["count"] == 1

    assert client.get("/events", params={"limit": 0}).status_code == 422
    assert client.get("/events", params={"limit": 10_000}).status_code == 422


def test_unknown_event_id_is_404(client):
    assert client.get("/events/9999").status_code == 404


# --- no secrets anywhere -----------------------------------------------------
def test_no_secret_is_stored_in_the_database(client, tmp_path, recorder):
    # Drive the failure path too: `last_error` is the column most likely to
    # capture something it shouldn't, and it is only written when a send fails.
    recorder.program(HMAC_PATH, 500, 500, 500)

    response = client.post(
        "/alert",
        json=TEST_EVENT,
        params={"source": "test"},
        headers={
            "Authorization": f"Bearer {BEARER_TOKEN}",
            "X-Webhook-Signature": "sha256=deadbeef",
        },
    )
    assert response.status_code == 202
    assert client.get("/events").json()["count"] == 1

    deliveries = client.get(f"/events/{response.json()['event_id']}").json()["deliveries"]
    stored_errors = [d["last_error"] for d in deliveries if d["last_error"]]
    assert stored_errors, "expected a failed delivery to have written last_error"

    # The bytes on disk, not just the API view. WAL mode means a just-written
    # row may still live in the sidecar, so both files are scanned.
    raw = b"".join(
        path.read_bytes() for path in tmp_path.glob("events.db*") if path.is_file()
    )
    # Guard against a vacuous pass: prove the row really is in these bytes
    # before concluding that the credentials are not.
    assert b"smoke" in raw and b"manual smoke test" in raw
    assert b"HTTP 500" in raw  # the delivery error really is on disk too
    for secret in (HMAC_SECRET.encode(), BEARER_TOKEN.encode()):
        assert secret not in raw


def test_no_secret_is_exposed_by_the_api(client):
    ack = client.post(
        "/alert",
        json=TEST_EVENT,
        params={"source": "test"},
        headers={"Authorization": f"Bearer {BEARER_TOKEN}"},
    ).json()

    for payload in (client.get("/events").text, client.get(f"/events/{ack['event_id']}").text):
        assert HMAC_SECRET not in payload
        assert BEARER_TOKEN not in payload
    detail = client.get(f"/events/{ack['event_id']}").json()
    assert detail["raw_headers"]["authorization"] == "[redacted]"


# --- running with no secret at all -------------------------------------------
def test_service_runs_and_persists_with_no_secrets_in_the_environment(
    no_secret_client, recorder
):
    response = no_secret_client.post("/alert", json=TEST_EVENT, params={"source": "test"})
    assert response.status_code == 202

    ack = response.json()
    assert ack["targets"] == []  # nothing deliverable...
    assert recorder.requests == []  # ...so nothing was sent unsigned

    detail = no_secret_client.get(f"/events/{ack['event_id']}").json()
    assert {d["status"] for d in detail["deliveries"]} == {SKIPPED}
    assert any(HMAC_SECRET_ENV in d["last_error"] for d in detail["deliveries"])


def test_health_is_ok_without_secrets(no_secret_client):
    assert no_secret_client.get("/health").json()["status"] == "ok"

def test_no_secret_is_written_to_the_logs(client, caplog, recorder):
    """Acceptance criterion: nothing secret in the logs.

    Captures every record emitted during a full accept -> sign -> forward -> retry
    cycle, including the failure paths, which are the ones most likely to dump a
    request or a header by accident.
    """
    recorder.program(HMAC_PATH, 500, 401)  # exercise the retry and failure logs

    with caplog.at_level(logging.DEBUG):
        client.post(
            "/alert",
            json=TEST_EVENT,
            params={"source": "test"},
            headers={"Authorization": f"Bearer {BEARER_TOKEN}"},
        )
        client.get("/events")
        client.get("/health")

    logged = "\n".join(
        [record.getMessage() for record in caplog.records] + [caplog.text]
    )
    assert logged.strip(), "expected the app to log something during this flow"
    assert HMAC_SECRET not in logged
    assert BEARER_TOKEN not in logged
    # The env var *names* are fine — that is how an operator debugs a missing
    # secret without ever seeing its value.
    assert HMAC_SECRET_ENV in logged or "hermes-test" in logged


# --- #1: /health must not lie about a dead database ---------------------------
def test_health_reports_503_when_the_database_is_unreadable(client, monkeypatch):
    from app.db import db as live_db

    monkeypatch.setattr(
        live_db, "check", lambda: "OperationalError: unable to open database file"
    )
    response = client.get("/health")

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "degraded"
    assert body["db"] is False
    assert "unable to open database file" in body["db_error"]


def test_health_probe_catches_a_corrupt_database(tmp_path):
    """A real probe, not a cached 'it opened once'."""
    from app.db import Database

    broken = tmp_path / "not-a-database.db"
    broken.write_bytes(b"this is definitely not sqlite" * 64)
    database = Database(broken)

    assert database.check() is not None
    assert database.healthy() is False


def test_health_ok_path_reports_no_error(client):
    body = client.get("/health").json()
    assert (body["status"], body["db"], body["db_error"]) == ("ok", True, None)


# --- #4: oversized bodies are refused before they are buffered ----------------
def test_oversized_body_is_rejected_with_413(client):
    from app.routes.alert import MAX_BODY_BYTES

    oversized = b'{"name":"x","message":"' + b"A" * (MAX_BODY_BYTES + 1024) + b'"}'
    response = client.post("/alert", content=oversized, params={"source": "test"})

    assert response.status_code == 413
    assert client.get("/events").json()["count"] == 0


def test_declared_content_length_is_rejected_without_reading_the_body(client):
    """A lying Content-Length is refused on the header alone — nothing is read."""
    from app.routes.alert import MAX_BODY_BYTES

    response = client.post(
        "/alert",
        content=b'{"name":"x"}',
        params={"source": "test"},
        headers={"Content-Length": str(MAX_BODY_BYTES + 1)},
    )
    assert response.status_code == 413


def test_a_body_just_under_the_cap_is_accepted(client):
    from app.routes.alert import MAX_BODY_BYTES

    filler = "A" * (MAX_BODY_BYTES - 512)
    response = client.post(
        "/alert", json={"name": "big", "status": "down", "message": filler}, params={"source": "test"}
    )
    assert response.status_code == 202


# --- audit payload truncation -------------------------------------------------
def test_large_raw_body_is_truncated_in_the_audit_row(truncating_client):
    """WEBHOOK_MAX_BODY_BYTES caps what the audit trail keeps, without
    rejecting the event or changing what was forwarded."""
    message = "B" * 4000
    ack = truncating_client.post(
        "/alert", json={"name": "chatty", "status": "down", "message": message}, params={"source": "test"}
    ).json()

    stored = truncating_client.get(f"/events/{ack['event_id']}").json()
    assert isinstance(stored["raw_body"], str)  # no longer valid JSON, kept as text
    assert stored["raw_body"].endswith("[truncated]")
    assert len(stored["raw_body"]) < len(message)
    # The event itself is untouched: only the audit copy of the body is capped.
    assert stored["name"] == "chatty"
    assert stored["message"] == message

