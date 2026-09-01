"""Per-sender normalizers: raw webhook body -> :class:`CanonicalEvent`.

Uptime Kuma and Beszel each POST their own shape and neither can be configured
to send ours, so the mapping lives here. Adding a sender means adding one
``_from_*`` function and one entry in :data:`NORMALIZERS` — nothing else in the
app knows a sender's field names.

Headers are captured for the audit trail with credential-bearing ones redacted
(:func:`redact_headers`): the inbound request may legitimately carry an
``Authorization`` header and it must never reach the database or the log.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable

from .config import SEVERITIES
from .schemas import CanonicalEvent

# Header names whose *values* are never stored. Matched case-insensitively, and
# by substring so "x-hub-signature-256" and "x-webhook-signature" both hit.
SECRET_HEADER_MARKERS: tuple[str, ...] = (
    "authorization",
    "cookie",
    "signature",
    "secret",
    "token",
    "api-key",
    "apikey",
    "password",
)
REDACTED = "[redacted]"

# Words that mean "the thing is broken", used when a sender only gives us prose.
_DOWN_WORDS = ("down", "offline", "fail", "error", "critical", "unreachable", "restart")
_UP_WORDS = ("up", "online", "recovered", "resolved", "ok", "healthy")


def utc_now_iso() -> str:
    """ISO-8601 in UTC, second resolution, with an explicit ``+00:00``."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def redact_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """Copy of ``headers`` with every credential-bearing value replaced.

    Keys are kept so the audit trail still shows *that* a signature arrived.
    """
    if not headers:
        return {}
    redacted: dict[str, str] = {}
    for key, value in headers.items():
        lowered = str(key).lower()
        if any(marker in lowered for marker in SECRET_HEADER_MARKERS):
            redacted[str(key)] = REDACTED
        else:
            redacted[str(key)] = str(value)
    return redacted


def _clean(value: Any, default: str = "") -> str:
    if value is None:
        return default
    text = str(value).strip()
    return text or default


def _iso(value: Any) -> str:
    """Best-effort ISO-8601. Unparseable timestamps fall back to 'now'.

    Uptime Kuma sends ``"2024-05-05 10:00:00"`` (space separated, no zone);
    treat a naive timestamp as UTC rather than dropping it.
    """
    text = _clean(value)
    if not text:
        return utc_now_iso()
    candidate = text.replace("Z", "+00:00")
    if " " in candidate and "T" not in candidate:
        candidate = candidate.replace(" ", "T", 1)
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return utc_now_iso()
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def _status_from_text(*texts: Any) -> str:
    """Infer up/down from prose, for senders that ship no status field."""
    blob = " ".join(_clean(t) for t in texts).lower()
    for word in _DOWN_WORDS:
        if word in blob:
            return "down"
    for word in _UP_WORDS:
        if word in blob:
            return "up"
    return "unknown"


def severity_for(status: str, override: Any = None) -> str:
    """Severity implied by a status, unless the sender stated one."""
    stated = _clean(override).lower()
    if stated in SEVERITIES:
        return stated
    if status == "down":
        return "critical"
    if status == "up":
        return "info"
    return "warning"


def normalize_status(value: Any) -> str:
    """Map a sender's status token onto ``up`` | ``down`` | ``unknown``."""
    if isinstance(value, bool):
        return "up" if value else "down"
    if isinstance(value, int):
        # Uptime Kuma: 0 = DOWN, 1 = UP, 2 = PENDING, 3 = MAINTENANCE.
        return {0: "down", 1: "up", 2: "unknown", 3: "unknown"}.get(value, "unknown")
    text = _clean(value).lower()
    if text in ("up", "online", "ok", "healthy", "resolved", "recovered", "1", "true"):
        return "up"
    if text in ("down", "offline", "fail", "failed", "error", "critical", "0", "false"):
        return "down"
    return "unknown"


# --- per-sender mappings ----------------------------------------------------
def _from_uptime_kuma(body: dict[str, Any]) -> tuple[str, str, str, str | None, Any]:
    """Kuma posts ``{heartbeat: {...}, monitor: {...}, msg: "..."}``."""
    monitor = body.get("monitor") if isinstance(body.get("monitor"), dict) else {}
    heartbeat = body.get("heartbeat") if isinstance(body.get("heartbeat"), dict) else {}

    name = _clean(monitor.get("name")) or _clean(monitor.get("hostname")) or _clean(
        monitor.get("url")
    ) or "unknown"
    if "status" in heartbeat:
        status = normalize_status(heartbeat.get("status"))
    else:
        status = _status_from_text(body.get("msg"), heartbeat.get("msg"))
    message = _clean(body.get("msg")) or _clean(heartbeat.get("msg")) or f"{name} is {status}"
    return name, status, message, _clean(heartbeat.get("time")) or None, None


def _from_beszel(body: dict[str, Any]) -> tuple[str, str, str, str | None, Any]:
    """Beszel posts a shoutrrr-style ``{title, message}`` (plus optional extras).

    There is no status field, so it is inferred from the title/message text —
    Beszel titles read like "Status: my-host is down".
    """
    name = (
        _clean(body.get("system"))
        or _clean(body.get("host"))
        or _clean(body.get("name"))
        or _clean(body.get("title"))
        or "unknown"
    )
    status = (
        normalize_status(body.get("status"))
        if body.get("status") is not None
        else _status_from_text(body.get("title"), body.get("message"))
    )
    message = _clean(body.get("message")) or _clean(body.get("title")) or f"{name} is {status}"
    return name, status, message, _clean(body.get("time")) or None, body.get("severity")


def _from_test(body: dict[str, Any]) -> tuple[str, str, str, str | None, Any]:
    """The canonical shape itself — used by tests and by ``curl`` smoke checks."""
    name = _clean(body.get("name")) or _clean(body.get("service")) or "unknown"
    status = normalize_status(body.get("status"))
    message = _clean(body.get("message")) or f"{name} is {status}"
    return name, status, message, _clean(body.get("time")) or None, body.get("severity")


NORMALIZERS: dict[str, Callable[[dict[str, Any]], tuple[str, str, str, str | None, Any]]] = {
    "uptime-kuma": _from_uptime_kuma,
    "beszel": _from_beszel,
    "test": _from_test,
}


def detect_source(body: Any, headers: dict[str, str] | None = None) -> str:
    """Guess the sender when the caller did not declare one.

    Uptime Kuma is unambiguous (it always sends ``heartbeat`` + ``monitor``);
    everything else falls back to ``test``, which reads the canonical shape and
    so also copes with a hand-rolled sender.
    """
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    declared = _clean(lowered.get("x-webhook-source")).lower()
    if declared in NORMALIZERS:
        return declared

    if isinstance(body, dict):
        if "heartbeat" in body or "monitor" in body:
            return "uptime-kuma"
        if "title" in body and "message" in body and "status" not in body:
            return "beszel"
    agent = lowered.get("user-agent", "").lower()
    if "uptime-kuma" in agent:
        return "uptime-kuma"
    if "beszel" in agent:
        return "beszel"
    return "test"


def normalize(
    body: Any,
    source: str | None = None,
    headers: dict[str, str] | None = None,
) -> CanonicalEvent:
    """Map any sender's raw body onto the canonical event.

    ``source`` comes from ``?source=`` or ``X-Webhook-Source``; when absent it
    is sniffed from the body. An unknown source is not an error here — the route
    decides whether it is allowed — it just gets the permissive ``test`` mapping.
    """
    resolved = _clean(source).lower() or detect_source(body, headers)
    payload = body if isinstance(body, dict) else {"message": _clean(body)}

    mapper = NORMALIZERS.get(resolved, _from_test)
    name, status, message, when, severity_override = mapper(payload)

    return CanonicalEvent(
        source=resolved,
        name=name,
        status=status,
        message=message,
        severity=severity_for(status, severity_override),
        time=_iso(when),
        raw_headers=redact_headers(headers),
        raw_body=body,
    )
