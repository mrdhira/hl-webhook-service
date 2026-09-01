"""Normalization: every sender's raw body maps onto one canonical event."""

from __future__ import annotations

import pytest

from app.normalize import REDACTED, detect_source, normalize, normalize_status, redact_headers

from .conftest import BESZEL_DOWN, KUMA_DOWN, KUMA_UP, TEST_EVENT


def test_uptime_kuma_down_maps_to_the_canonical_shape():
    event = normalize(KUMA_DOWN, source="uptime-kuma")

    assert event.source == "uptime-kuma"
    assert event.name == "hermes"
    assert event.status == "down"
    assert event.severity == "critical"
    assert "ECONNREFUSED" in event.message
    # Kuma's "2024-05-05 10:00:00" is naive; treated as UTC, not dropped.
    assert event.time == "2024-05-05T10:00:00+00:00"


def test_uptime_kuma_up_is_info():
    event = normalize(KUMA_UP, source="uptime-kuma")
    assert (event.status, event.severity) == ("up", "info")


def test_uptime_kuma_falls_back_to_hostname_when_unnamed():
    event = normalize(
        {"monitor": {"hostname": "192.168.3.15"}, "heartbeat": {"status": 0}},
        source="uptime-kuma",
    )
    assert event.name == "192.168.3.15"


def test_beszel_status_is_inferred_from_its_prose():
    event = normalize(BESZEL_DOWN, source="beszel")

    assert event.source == "beszel"
    assert event.name == "Status: nas is down"
    assert event.status == "down"
    assert event.severity == "critical"
    assert event.message == "nas has been offline for 2 minutes"


def test_beszel_named_system_wins_over_the_title():
    event = normalize(
        {"system": "nas", "title": "Status: nas is up", "message": "back online"},
        source="beszel",
    )
    assert (event.name, event.status, event.severity) == ("nas", "up", "info")


def test_test_source_takes_the_canonical_fields_verbatim():
    event = normalize(TEST_EVENT, source="test")
    assert (event.name, event.status) == ("smoke", "down")
    # A stated severity overrides the one implied by the status.
    assert event.severity == "warning"


def test_unknown_fields_still_produce_a_usable_event():
    event = normalize({"whatever": 1}, source="test")
    assert (event.name, event.status, event.severity) == ("unknown", "unknown", "warning")
    assert event.message == "unknown is unknown"


def test_non_dict_body_becomes_a_message():
    event = normalize("service exploded", source="test")
    assert event.message == "service exploded"
    assert event.name == "unknown"


def test_missing_or_bad_timestamp_falls_back_to_now():
    event = normalize({"name": "x", "status": "up", "time": "not a date"}, source="test")
    assert event.time.endswith("+00:00")


@pytest.mark.parametrize(
    "raw, expected",
    [
        (0, "down"),
        (1, "up"),
        (2, "unknown"),
        ("UP", "up"),
        ("offline", "down"),
        ("resolved", "up"),
        (True, "up"),
        (False, "down"),
        ("weird", "unknown"),
        (None, "unknown"),
    ],
)
def test_status_normalization(raw, expected):
    assert normalize_status(raw) == expected


# --- source detection --------------------------------------------------------
def test_source_is_sniffed_from_the_body_when_not_declared():
    assert detect_source(KUMA_DOWN) == "uptime-kuma"
    assert detect_source(BESZEL_DOWN) == "beszel"
    assert detect_source(TEST_EVENT) == "test"


def test_header_declares_the_source():
    assert detect_source({}, {"X-Webhook-Source": "beszel"}) == "beszel"
    assert detect_source({}, {"user-agent": "Uptime-Kuma/1.23"}) == "uptime-kuma"


def test_explicit_source_beats_the_sniffer():
    assert normalize(KUMA_DOWN, source="test").source == "test"


# --- audit trail -------------------------------------------------------------
def test_headers_with_credentials_are_redacted():
    redacted = redact_headers(
        {
            "Authorization": "Bearer super-secret",
            "X-Webhook-Signature": "sha256=deadbeef",
            "X-Api-Key": "abc123",
            "Cookie": "session=xyz",
            "User-Agent": "Uptime-Kuma",
            "content-type": "application/json",
        }
    )
    assert redacted["Authorization"] == REDACTED
    assert redacted["X-Webhook-Signature"] == REDACTED
    assert redacted["X-Api-Key"] == REDACTED
    assert redacted["Cookie"] == REDACTED
    # Non-credential headers are kept verbatim — that's the point of the audit.
    assert redacted["User-Agent"] == "Uptime-Kuma"
    assert redacted["content-type"] == "application/json"


def test_normalize_redacts_the_headers_it_stores():
    event = normalize(TEST_EVENT, source="test", headers={"authorization": "Bearer nope"})
    assert event.raw_headers == {"authorization": REDACTED}
    assert "nope" not in repr(event.raw_headers)


# --- canonical helpers -------------------------------------------------------
def test_dedup_key_is_source_name_status():
    assert normalize(TEST_EVENT, source="test").dedup_key() == "test|smoke|down"


def test_forward_payload_omits_the_audit_fields():
    event = normalize(TEST_EVENT, source="test", headers={"authorization": "Bearer nope"})
    payload = event.forward_payload(event_id=42)

    assert set(payload) == {
        "source",
        "name",
        "status",
        "message",
        "severity",
        "time",
        "event_id",
    }
    assert payload["event_id"] == 42
    assert "raw_headers" not in payload and "raw_body" not in payload
