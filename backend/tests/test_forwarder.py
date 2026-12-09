"""Signing, retry, dedup and the durable queue.

These drive :class:`app.forwarder.Forwarder` directly (no FastAPI) against an
``httpx.MockTransport``, with the clock and the sleep faked so the real backoff
schedule is asserted without waiting for it.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac

import httpx
import pytest

from app.config import ConfigError
from app.db import DELIVERED, FAILED, PENDING, SKIPPED, SUPPRESSED
from app.forwarder import build_headers, encode_body, sign_body
from app.normalize import normalize

from .conftest import (
    BEARER_PATH,
    BEARER_TARGET,
    BEARER_TOKEN,
    BEARER_TOKEN_ENV,
    CONFIG_YAML,
    HMAC_PATH,
    HMAC_SECRET,
    HMAC_SECRET_ENV,
    HMAC_TARGET,
    PLAIN_PATH,
    PLAIN_TARGET,
    TEST_EVENT,
)

NO_AUTH_CONFIG = f"""
targets:
  - id: {PLAIN_TARGET}
    url: http://plain.invalid{PLAIN_PATH}
    auth: none
    retry:
      attempts: 2
      backoff: [1, 2]
    dedup_window_s: 0
"""


def run(coro):
    return asyncio.run(coro)


def an_event(**overrides):
    body = dict(TEST_EVENT)
    body.update(overrides)
    return normalize(body, source="test")


def deliver(forwarder, event):
    """accept() then dispatch(), i.e. what POST /alert does either side of 202."""
    acceptance = forwarder.accept(event)
    results = run(forwarder.dispatch(acceptance, event))
    return acceptance, {r.target_id: r for r in results}


# --- signing -----------------------------------------------------------------
def test_hmac_signature_matches_an_independent_computation(secrets, make_forwarder, recorder):
    forwarder = make_forwarder()
    acceptance, results = deliver(forwarder, an_event())

    request = recorder.for_path(HMAC_PATH)[0]
    body = recorder.body_for_path(HMAC_PATH)
    expected = hmac.new(HMAC_SECRET.encode(), body, hashlib.sha256).hexdigest()

    assert request.headers["X-Webhook-Signature"] == f"sha256={expected}"
    assert results[HMAC_TARGET].status == DELIVERED
    # ...and the signed bytes really are the canonical event.
    assert b'"source":"test"' in body
    assert f'"event_id":{acceptance.event_id}'.encode() in body


def test_sign_body_is_stable_and_secret_dependent():
    body = encode_body({"b": 2, "a": 1})
    assert body == b'{"a":1,"b":2}'
    assert sign_body("k", body) == sign_body("k", body)
    assert sign_body("k", body) != sign_body("k2", body)


def test_hmac_header_and_prefix_are_configurable(monkeypatch):
    from app.config import Target

    monkeypatch.setenv(HMAC_SECRET_ENV, HMAC_SECRET)
    target = Target(
        {
            "id": "t",
            "url": "http://x.invalid/h",
            "auth": "hmac",
            "hmac": {"secret_env": HMAC_SECRET_ENV, "header": "X-Hub-Signature-256", "prefix": ""},
        }
    )
    headers = build_headers(target, b"{}")
    assert set(headers["X-Hub-Signature-256"]) <= set("0123456789abcdef")


def test_bearer_target_gets_the_token(secrets, make_forwarder, recorder):
    forwarder = make_forwarder()
    _, results = deliver(forwarder, an_event())

    request = recorder.for_path(BEARER_PATH)[0]
    assert request.headers["Authorization"] == f"Bearer {BEARER_TOKEN}"
    assert "X-Webhook-Signature" not in request.headers
    assert results[BEARER_TARGET].status == DELIVERED


def test_auth_none_sends_no_credential(make_forwarder, recorder):
    forwarder = make_forwarder(NO_AUTH_CONFIG, db_name="plain.db")
    _, results = deliver(forwarder, an_event())

    request = recorder.for_path(PLAIN_PATH)[0]
    assert "Authorization" not in request.headers
    assert "X-Webhook-Signature" not in request.headers
    assert results[PLAIN_TARGET].status == DELIVERED


def test_build_headers_refuses_to_send_unsigned(monkeypatch):
    from app.config import Config, parse_yaml

    monkeypatch.delenv(HMAC_SECRET_ENV, raising=False)
    target = Config(parse_yaml(CONFIG_YAML)).target(HMAC_TARGET)
    with pytest.raises(ConfigError, match="is not set"):
        build_headers(target, b"{}")


# --- fan-out -----------------------------------------------------------------
def test_every_target_receives_the_same_canonical_body(secrets, make_forwarder, recorder):
    forwarder = make_forwarder()
    deliver(forwarder, an_event())

    assert recorder.body_for_path(HMAC_PATH) == recorder.body_for_path(BEARER_PATH)
    assert len(recorder.requests) == 2


def test_one_failing_target_does_not_stop_the_others(secrets, make_forwarder, recorder):
    recorder.program(HMAC_PATH, 500, 500, 500)
    forwarder = make_forwarder()
    _, results = deliver(forwarder, an_event())

    assert results[HMAC_TARGET].status == FAILED
    assert results[BEARER_TARGET].status == DELIVERED


# --- retry -------------------------------------------------------------------
def test_5xx_then_200_is_retried_with_the_configured_backoff(
    secrets, make_forwarder, recorder, sleeper
):
    recorder.program(HMAC_PATH, 503, 502, 200)
    forwarder = make_forwarder()
    _, results = deliver(forwarder, an_event())

    result = results[HMAC_TARGET]
    assert result.status == DELIVERED
    assert result.attempts == 3
    assert result.status_code == 200
    # config: backoff [1, 5, 30] — waited after attempts 1 and 2, not after 3.
    assert result.delays == [1.0, 5.0]
    assert 1.0 in sleeper.delays and 5.0 in sleeper.delays

    delivery = forwarder.db.deliveries_for(1)[0]
    assert (delivery["status"], delivery["attempts"]) == (DELIVERED, 3)
    # The 503 that preceded the success must not linger in the audit row.
    assert delivery["last_error"] is None
    assert delivery["last_status_code"] == 200


def test_connection_errors_are_retried(secrets, make_forwarder, recorder):
    recorder.program(HMAC_PATH, httpx.ConnectError("refused"), 200)
    forwarder = make_forwarder()
    _, results = deliver(forwarder, an_event())

    assert results[HMAC_TARGET].status == DELIVERED
    assert results[HMAC_TARGET].attempts == 2


def test_attempts_are_capped_and_the_row_ends_failed(secrets, make_forwarder, recorder):
    recorder.program(HMAC_PATH, 500, 500, 500, 200)  # the 200 is never reached
    forwarder = make_forwarder()
    acceptance, results = deliver(forwarder, an_event())

    assert results[HMAC_TARGET].status == FAILED
    assert results[HMAC_TARGET].attempts == 3  # config: attempts: 3
    assert len(recorder.for_path(HMAC_PATH)) == 3

    delivery = next(
        d for d in forwarder.db.deliveries_for(acceptance.event_id) if d["target_id"] == HMAC_TARGET
    )
    assert delivery["status"] == FAILED
    assert delivery["last_status_code"] == 500


def test_4xx_is_terminal_and_not_retried(secrets, make_forwarder, recorder):
    recorder.program(HMAC_PATH, 401, 200)
    forwarder = make_forwarder()
    _, results = deliver(forwarder, an_event())

    assert results[HMAC_TARGET].status == FAILED
    assert results[HMAC_TARGET].attempts == 1
    assert len(recorder.for_path(HMAC_PATH)) == 1


def test_429_is_retried_even_though_it_is_4xx(secrets, make_forwarder, recorder):
    recorder.program(HMAC_PATH, 429, 200)
    forwarder = make_forwarder()
    _, results = deliver(forwarder, an_event())
    assert results[HMAC_TARGET].status == DELIVERED


# --- dedup -------------------------------------------------------------------
def test_identical_event_inside_the_window_is_suppressed(secrets, make_forwarder, recorder, clock):
    forwarder = make_forwarder()

    first, _ = deliver(forwarder, an_event())
    clock.advance(60)  # still inside dedup_window_s: 600
    second, results = deliver(forwarder, an_event())

    assert [d.target.id for d in first.queued] == [HMAC_TARGET, BEARER_TARGET]
    assert second.queued == [] and results == {}
    assert {d.target.id for d in second.suppressed} == {HMAC_TARGET, BEARER_TARGET}
    # Exactly one request per target reached the wire.
    assert len(recorder.requests) == 2

    # The duplicate is still persisted — audit records what arrived.
    assert forwarder.db.count_events() == 2
    assert forwarder.db.get_event(second.event_id)["suppressed"] is True
    assert forwarder.db.deliveries_for(second.event_id)[0]["status"] == SUPPRESSED


def test_the_window_expires(secrets, make_forwarder, recorder, clock):
    forwarder = make_forwarder()
    deliver(forwarder, an_event())
    clock.advance(601)
    _, results = deliver(forwarder, an_event())

    assert results[HMAC_TARGET].status == DELIVERED
    assert len(recorder.for_path(HMAC_PATH)) == 2


def test_a_different_status_is_not_a_duplicate(secrets, make_forwarder, recorder, clock):
    forwarder = make_forwarder()
    deliver(forwarder, an_event(status="down"))
    clock.advance(1)
    _, results = deliver(forwarder, an_event(status="up"))

    assert results[HMAC_TARGET].status == DELIVERED
    assert len(recorder.for_path(HMAC_PATH)) == 2


def test_suppression_does_not_extend_its_own_window(secrets, make_forwarder, recorder, clock):
    """A quiet window is measured from the last *forwarded* event, not the last
    duplicate — otherwise a chatty sender would silence itself forever."""
    forwarder = make_forwarder()
    deliver(forwarder, an_event())  # t=0, forwarded
    clock.advance(500)
    deliver(forwarder, an_event())  # t=500, suppressed
    clock.advance(200)  # t=700: 700s since the forward, 200s since the duplicate
    _, results = deliver(forwarder, an_event())

    assert results[HMAC_TARGET].status == DELIVERED


def test_a_skipped_delivery_does_not_open_the_quiet_window(
    monkeypatch, make_forwarder, recorder, clock
):
    """A missing secret must not silence the alerts behind it.

    The hmac target is skipped (no secret), so nothing reached it — the next
    identical alert has to be offered to it again, not suppressed as a duplicate.
    """
    monkeypatch.delenv(HMAC_SECRET_ENV, raising=False)
    monkeypatch.setenv(BEARER_TOKEN_ENV, BEARER_TOKEN)
    forwarder = make_forwarder()

    first, _ = deliver(forwarder, an_event())
    assert [d.target.id for d in first.skipped] == [HMAC_TARGET]

    clock.advance(1)  # well inside dedup_window_s: 600
    second, _ = deliver(forwarder, an_event())

    assert [d.target.id for d in second.skipped] == [HMAC_TARGET]
    # The hmac target never received anything, so it must not be suppressed.
    # The bearer target *did* deliver, so suppressing it is correct.
    assert [d.target.id for d in second.suppressed] == [BEARER_TARGET]

    # ...and once the secret appears, the very next alert goes out.
    monkeypatch.setenv(HMAC_SECRET_ENV, HMAC_SECRET)
    clock.advance(1)
    _, results = deliver(forwarder, an_event())
    assert results[HMAC_TARGET].status == DELIVERED


def test_a_failed_delivery_does_not_open_the_quiet_window(
    secrets, make_forwarder, recorder, clock
):
    """Exhausted retries mean the target never got it; don't suppress the retry
    the sender makes a minute later."""
    recorder.program(HMAC_PATH, 500, 500, 500)
    forwarder = make_forwarder()
    _, results = deliver(forwarder, an_event())
    assert results[HMAC_TARGET].status == FAILED

    clock.advance(60)
    recorder.program(HMAC_PATH, 200)
    second, results = deliver(forwarder, an_event())

    assert [d.target.id for d in second.suppressed] == [BEARER_TARGET]  # that one did deliver
    assert results[HMAC_TARGET].status == DELIVERED
    assert len(recorder.for_path(HMAC_PATH)) == 4


def test_an_in_flight_delivery_still_opens_the_window(secrets, make_forwarder, clock):
    """A `pending` row counts: an alert being retried right now is not a reason
    to queue a second copy of itself."""
    forwarder = make_forwarder()
    forwarder.accept(an_event())  # accepted, not yet dispatched -> pending

    clock.advance(1)
    second = forwarder.accept(an_event())
    assert {d.target.id for d in second.suppressed} == {HMAC_TARGET, BEARER_TARGET}


def test_dedup_window_zero_disables_suppression(make_forwarder, recorder):
    forwarder = make_forwarder(NO_AUTH_CONFIG, db_name="plain.db")
    deliver(forwarder, an_event())
    deliver(forwarder, an_event())
    assert len(recorder.for_path(PLAIN_PATH)) == 2


# --- missing secrets ---------------------------------------------------------
def test_a_target_with_no_secret_is_skipped_never_sent_unsigned(
    monkeypatch, make_forwarder, recorder
):
    monkeypatch.delenv(HMAC_SECRET_ENV, raising=False)
    monkeypatch.setenv(BEARER_TOKEN_ENV, BEARER_TOKEN)
    forwarder = make_forwarder()

    acceptance, results = deliver(forwarder, an_event())

    assert [d.target.id for d in acceptance.skipped] == [HMAC_TARGET]
    assert recorder.for_path(HMAC_PATH) == []
    assert results[BEARER_TARGET].status == DELIVERED

    delivery = next(
        d for d in forwarder.db.deliveries_for(acceptance.event_id) if d["target_id"] == HMAC_TARGET
    )
    assert delivery["status"] == SKIPPED
    assert HMAC_SECRET_ENV in delivery["last_error"]


# --- durability --------------------------------------------------------------
def test_pending_rows_survive_and_are_drained(secrets, make_forwarder, recorder):
    """A crash between accept() and dispatch() leaves `pending` rows; startup
    picks them up."""
    forwarder = make_forwarder()
    acceptance = forwarder.accept(an_event())  # no dispatch: simulate the crash

    assert [row["status"] for row in forwarder.db.deliveries_for(acceptance.event_id)] == [
        PENDING,
        PENDING,
    ]
    assert recorder.requests == []

    results = run(forwarder.drain_pending())

    assert {r.target_id for r in results} == {HMAC_TARGET, BEARER_TARGET}
    assert all(r.status == DELIVERED for r in results)
    assert {row["status"] for row in forwarder.db.deliveries_for(acceptance.event_id)} == {
        DELIVERED
    }
    assert forwarder.db.pending_deliveries() == []


def test_drain_is_a_no_op_on_an_empty_queue(secrets, make_forwarder, recorder):
    forwarder = make_forwarder()
    assert run(forwarder.drain_pending()) == []
    assert recorder.requests == []


def test_a_queued_row_for_a_removed_target_is_dropped(secrets, make_forwarder, recorder):
    forwarder = make_forwarder()
    acceptance = forwarder.accept(an_event())
    forwarder.config.targets = [t for t in forwarder.config.targets if t.id != HMAC_TARGET]

    run(forwarder.drain_pending())

    delivery = next(
        d for d in forwarder.db.deliveries_for(acceptance.event_id) if d["target_id"] == HMAC_TARGET
    )
    assert delivery["status"] == SKIPPED
    assert "unknown target id" in delivery["last_error"]


# --- hmac.version v2 (Hermes >= 1.0.0) ----------------------------------------
V2_PATH = "/webhooks/homelab-alert-v2"
V2_TARGET = "hermes-v2-test"
V2_CONFIG = f"""
targets:
  - id: {V2_TARGET}
    url: http://hermes.invalid{V2_PATH}
    auth: hmac
    hmac:
      secret_env: {HMAC_SECRET_ENV}
      version: v2
    retry:
      attempts: 2
      backoff: [1, 2]
    dedup_window_s: 0
"""


def _v2_target(monkeypatch, **hmac_extra):
    from app.config import Target

    monkeypatch.setenv(HMAC_SECRET_ENV, HMAC_SECRET)
    return Target(
        {
            "id": "t",
            "url": "http://x.invalid/h",
            "auth": "hmac",
            "hmac": {"secret_env": HMAC_SECRET_ENV, "version": "v2", **hmac_extra},
        }
    )


def _hermes_v2_expected(secret: str, timestamp: str, body: bytes) -> str:
    """The spec, written out by hand: hex HMAC-SHA256 over b"<ts>." + body."""
    return hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


def test_v2_signature_matches_an_independent_computation(secrets, make_forwarder, recorder):
    import time

    forwarder = make_forwarder(V2_CONFIG, db_name="v2.db")
    before = int(time.time())
    _, results = deliver(forwarder, an_event())
    after = int(time.time())

    request = recorder.for_path(V2_PATH)[0]
    body = recorder.body_for_path(V2_PATH)
    raw_ts = request.headers["X-Webhook-Timestamp"]
    signature = request.headers["X-Webhook-Signature-V2"]

    # Timestamp: a plain integer of epoch seconds, taken from the real clock
    # (not the forwarder's fake one) and well inside Hermes' 300 s window.
    assert raw_ts.isdigit()
    assert before <= int(raw_ts) <= after
    assert abs(int(raw_ts) - time.time()) < 300

    # Signature: bare lowercase hex over "<ts>.<body>", no "sha256=" prefix.
    assert signature == _hermes_v2_expected(HMAC_SECRET, raw_ts, body)
    assert not signature.startswith("sha256=")
    assert len(signature) == 64 and set(signature) <= set("0123456789abcdef")
    # A v1 header alongside would be rejected by Hermes >= 1.0.0.
    assert "X-Webhook-Signature" not in request.headers
    assert results[V2_TARGET].status == DELIVERED


def test_v2_signature_covers_the_timestamp(monkeypatch):
    target = _v2_target(monkeypatch)
    body = b'{"a":1}'

    headers = build_headers(target, body, now=lambda: 1_700_000_000.9)
    assert headers["X-Webhook-Timestamp"] == "1700000000"  # truncated to whole seconds
    assert headers["X-Webhook-Signature-V2"] == _hermes_v2_expected(HMAC_SECRET, "1700000000", body)
    # Same body, different second -> different signature: no replay across time.
    later = build_headers(target, body, now=lambda: 1_700_000_001.0)
    assert later["X-Webhook-Signature-V2"] != headers["X-Webhook-Signature-V2"]
    assert later["X-Webhook-Signature-V2"] == _hermes_v2_expected(HMAC_SECRET, "1700000001", body)


def test_v2_header_name_is_overridable_but_timestamp_header_is_fixed(monkeypatch):
    target = _v2_target(monkeypatch, header="X-Custom-Sig")
    headers = build_headers(target, b"{}", now=lambda: 1_700_000_000)
    assert headers["X-Custom-Sig"] == _hermes_v2_expected(HMAC_SECRET, "1700000000", b"{}")
    assert headers["X-Webhook-Timestamp"] == "1700000000"
    assert "X-Webhook-Signature-V2" not in headers


def test_v2_retry_is_signed_afresh(secrets, make_forwarder, recorder):
    """Each attempt gets a new timestamp and a signature over that timestamp.

    The signing clock only moves when the forwarder sleeps between attempts,
    so a forwarder that built the headers once before the retry loop would
    send the first timestamp twice and fail here.
    """
    forwarder = make_forwarder(V2_CONFIG, db_name="v2-retry.db")
    signing_now = [1_700_000_000.0]
    slept: list[float] = []

    async def sleep_and_advance(seconds: float) -> None:
        slept.append(seconds)
        signing_now[0] += seconds

    forwarder.signing_clock = lambda: signing_now[0]
    forwarder.sleep = sleep_and_advance
    recorder.program(V2_PATH, 503)
    _, results = deliver(forwarder, an_event())

    first, second = recorder.for_path(V2_PATH)
    body = recorder.body_for_path(V2_PATH)
    ts1 = int(first.headers["X-Webhook-Timestamp"])
    ts2 = int(second.headers["X-Webhook-Timestamp"])

    assert slept == [1]  # V2_CONFIG backoff[0]
    assert ts1 == 1_700_000_000
    assert ts2 > ts1
    assert ts2 == 1_700_000_001
    assert first.headers["X-Webhook-Signature-V2"] == _hermes_v2_expected(
        HMAC_SECRET, str(ts1), body
    )
    assert second.headers["X-Webhook-Signature-V2"] == _hermes_v2_expected(
        HMAC_SECRET, str(ts2), body
    )
    assert second.headers["X-Webhook-Signature-V2"] != first.headers["X-Webhook-Signature-V2"]
    assert results[V2_TARGET].status == DELIVERED
    assert results[V2_TARGET].attempts == 2


def test_v2_refuses_to_send_unsigned(monkeypatch):
    target = _v2_target(monkeypatch)
    monkeypatch.delenv(HMAC_SECRET_ENV)
    with pytest.raises(ConfigError, match="is not set"):
        build_headers(target, b"{}")


# --- v1 must not move ----------------------------------------------------------
def test_v1_output_is_pinned_to_a_known_digest(monkeypatch):
    """Golden value captured from the pre-v2 code; v1 targets depend on it."""
    from app.config import Target

    monkeypatch.setenv("GOLDEN_SECRET_ENV", "not-a-real-secret")
    body = encode_body({"b": 2, "a": "x", "n": [1, 2]})
    assert body == b'{"a":"x","b":2,"n":[1,2]}'
    golden = "f428b1ade45ccbe42fb9be5216aa0f4eb57cbc492f0f4fc2775186a126b920c2"

    for hmac_block in ({"secret_env": "GOLDEN_SECRET_ENV"},
                       {"secret_env": "GOLDEN_SECRET_ENV", "version": "v1"}):
        target = Target(
            {"id": "t", "url": "http://x.invalid/h", "auth": "hmac", "hmac": hmac_block}
        )
        assert build_headers(target, body) == {
            "Content-Type": "application/json",
            "User-Agent": "hl-webhook-services",
            "X-Webhook-Signature": f"sha256={golden}",
        }
    # And the golden value really is HMAC-SHA256 over the body alone.
    assert hmac.new(b"not-a-real-secret", body, hashlib.sha256).hexdigest() == golden


def test_v1_target_sends_no_v2_headers(secrets, make_forwarder, recorder):
    forwarder = make_forwarder()
    deliver(forwarder, an_event())

    request = recorder.for_path(HMAC_PATH)[0]
    assert request.headers["X-Webhook-Signature"].startswith("sha256=")
    assert "X-Webhook-Signature-V2" not in request.headers
    assert "X-Webhook-Timestamp" not in request.headers
