"""Test fixtures.

Everything here is offline and secret-free: targets point at ``.invalid`` hosts
served by an ``httpx.MockTransport``, the credentials are obvious test strings
injected through ``monkeypatch.setenv``, and every test gets a throwaway SQLite
file. A developer box with a real ``config.yaml`` or a real ``events.db`` is
never touched.

The retry loop is exercised for real — only the clock and the sleep are faked,
so a 300-second backoff costs nothing and is still asserted on.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

# backend/ on the path so `import app` works without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

HMAC_TARGET = "hermes-test"
BEARER_TARGET = "openclaw-test"
PLAIN_TARGET = "plain-test"

HMAC_SECRET_ENV = "TEST_WEBHOOK_HMAC_SECRET"
HMAC_SECRET = "test-hmac-secret-not-a-real-one"
BEARER_TOKEN_ENV = "TEST_WEBHOOK_BEARER_TOKEN"
BEARER_TOKEN = "test-bearer-token-not-a-real-one"

HMAC_PATH = "/webhooks/homelab-alert"
BEARER_PATH = "/openclaw"
PLAIN_PATH = "/plain"

SECRET_ENV_VARS = {HMAC_SECRET_ENV: HMAC_SECRET, BEARER_TOKEN_ENV: BEARER_TOKEN}

CONFIG_YAML = f"""
routes:
  /alert:
    accept: [uptime-kuma, beszel, test]
    transform: auto

targets:
  - id: {HMAC_TARGET}
    url: http://hermes.invalid{HMAC_PATH}
    method: POST
    auth: hmac
    hmac:
      secret_env: {HMAC_SECRET_ENV}
      header: X-Webhook-Signature
    retry:
      attempts: 3
      backoff: [1, 5, 30]
    dedup_window_s: 600

  - id: {BEARER_TARGET}
    url: http://openclaw.invalid{BEARER_PATH}
    auth: bearer
    bearer_token_env: {BEARER_TOKEN_ENV}
    retry:
      attempts: 2
      backoff: [1, 2]
    dedup_window_s: 600

receiver:
  port: 8092
  allowed_sources_global: [uptime-kuma, beszel, test]
  log_level: WARNING
"""


class Clock:
    """A hand-cranked wall clock, so the dedup window can be stepped over."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class Recorder:
    """A fake target: records every request and replays a scripted response.

    ``script`` maps a URL path to a queue of outcomes, each either an ``int``
    status code or an exception instance to raise (for connection failures).
    Once a path's queue is empty it falls back to ``default_status``.
    """

    def __init__(self, default_status: int = 200) -> None:
        self.default_status = default_status
        self.script: dict[str, list[Any]] = {}
        self.requests: list[httpx.Request] = []
        self.bodies: list[bytes] = []

    def program(self, path: str, *outcomes: Any) -> None:
        self.script.setdefault(path, []).extend(outcomes)

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = request.read()
        self.requests.append(request)
        self.bodies.append(body)
        queue = self.script.get(request.url.path)
        outcome = queue.pop(0) if queue else self.default_status
        if isinstance(outcome, BaseException):
            raise outcome
        return httpx.Response(int(outcome), json={"ok": True})

    # -- assertions helpers --------------------------------------------------
    def for_path(self, path: str) -> list[httpx.Request]:
        return [r for r in self.requests if r.url.path == path]

    def body_for_path(self, path: str) -> bytes:
        for request, body in zip(self.requests, self.bodies):
            if request.url.path == path:
                return body
        raise AssertionError(f"no request was made to {path}")


class Sleeper:
    """Records the backoff delays instead of waiting them out."""

    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.delays.append(seconds)


@pytest.fixture
def recorder() -> Recorder:
    return Recorder()


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def sleeper() -> Sleeper:
    return Sleeper()


def write_config(tmp_path: Path, text: str = CONFIG_YAML) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def mock_client_factory(recorder: Recorder):
    return lambda: httpx.AsyncClient(transport=httpx.MockTransport(recorder.handler))


@pytest.fixture
def make_forwarder(tmp_path, recorder, clock, sleeper):
    """Build a :class:`Forwarder` over a throwaway DB and the fake target.

    Used by the unit tests that drive the retry/dedup logic directly, without
    going through FastAPI.
    """

    def _make(config_text: str = CONFIG_YAML, db_name: str = "events.db"):
        from app.config import Config, load_config_file
        from app.db import Database
        from app.forwarder import Forwarder

        config_path = tmp_path / f"{db_name}.config.yaml"
        config_path.write_text(config_text, encoding="utf-8")
        config = Config(load_config_file(config_path), source=str(config_path))

        database = Database(tmp_path / db_name)
        database.connect()
        return Forwarder(
            config,
            database,
            client_factory=mock_client_factory(recorder),
            sleep=sleeper,
            clock=clock,
        )

    return _make


@pytest.fixture
def secrets(monkeypatch):
    """Inject the fake target credentials into the environment."""
    for name, value in SECRET_ENV_VARS.items():
        monkeypatch.setenv(name, value)
    return dict(SECRET_ENV_VARS)


def _rebind_singletons(monkeypatch, recorder, clock, sleeper):
    """Point the app's module-level singletons at this test's throwaway state.

    ``config``, ``db`` and ``forwarder`` are built once at import time, and the
    routes hold references to those objects. Re-importing the package per test
    would give each test its own *classes* too, so an exception raised by one
    copy would not match ``except``/``pytest.raises`` against another. Mutating
    the singletons in place keeps exactly one version of ``app`` loaded for the
    whole session, which is both faster and less surprising.
    """
    import app.config as config_mod
    import app.db as db_mod
    import app.forwarder as forwarder_mod

    settings = config_mod.Settings()
    monkeypatch.setattr(config_mod, "settings", settings)

    db_mod.db.close()
    monkeypatch.setattr(db_mod.db, "path", settings.db_path)

    forwarder = forwarder_mod.forwarder
    monkeypatch.setattr(forwarder, "config", settings.config)
    monkeypatch.setattr(forwarder, "max_body_bytes", settings.max_body_bytes)
    # Swap the three injected hooks: the real retry loop runs, but against the
    # fake target, with no wall clock and no sleeping.
    monkeypatch.setattr(forwarder, "client_factory", mock_client_factory(recorder))
    monkeypatch.setattr(forwarder, "sleep", sleeper)
    monkeypatch.setattr(forwarder, "clock", clock)
    return forwarder


@pytest.fixture
def client(tmp_path, monkeypatch, recorder, clock, sleeper, secrets):
    """TestClient wired to a temp DB, a temp config and the fake target."""
    monkeypatch.setenv("WEBHOOK_DB_PATH", str(tmp_path / "events.db"))
    monkeypatch.setenv("WEBHOOK_CONFIG", str(write_config(tmp_path)))
    monkeypatch.setenv("WEBHOOK_LOG_LEVEL", "WARNING")

    import app.db as db_mod

    forwarder = _rebind_singletons(monkeypatch, recorder, clock, sleeper)

    from fastapi.testclient import TestClient

    from app.main import create_app

    with TestClient(create_app()) as test_client:
        test_client.forwarder = forwarder
        yield test_client
    db_mod.db.close()


@pytest.fixture
def no_secret_client(tmp_path, monkeypatch, recorder, clock, sleeper):
    """`client`, but with neither credential in the environment.

    Proves the acceptance criterion that the suite (and the service) run with no
    secret at all: events are still accepted and persisted, deliveries are
    marked ``skipped`` rather than sent unsigned.
    """
    for name in SECRET_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("WEBHOOK_DB_PATH", str(tmp_path / "events.db"))
    monkeypatch.setenv("WEBHOOK_CONFIG", str(write_config(tmp_path)))
    monkeypatch.setenv("WEBHOOK_LOG_LEVEL", "WARNING")

    import app.db as db_mod

    _rebind_singletons(monkeypatch, recorder, clock, sleeper)

    from fastapi.testclient import TestClient

    from app.main import create_app

    with TestClient(create_app()) as test_client:
        yield test_client
    db_mod.db.close()


@pytest.fixture
def truncating_client(tmp_path, monkeypatch, recorder, clock, sleeper, secrets):
    """`client` with a tiny WEBHOOK_MAX_BODY_BYTES, to exercise audit truncation."""
    monkeypatch.setenv("WEBHOOK_DB_PATH", str(tmp_path / "events.db"))
    monkeypatch.setenv("WEBHOOK_CONFIG", str(write_config(tmp_path)))
    monkeypatch.setenv("WEBHOOK_LOG_LEVEL", "WARNING")
    monkeypatch.setenv("WEBHOOK_MAX_BODY_BYTES", "512")

    import app.db as db_mod

    _rebind_singletons(monkeypatch, recorder, clock, sleeper)

    from fastapi.testclient import TestClient

    from app.main import create_app

    with TestClient(create_app()) as test_client:
        yield test_client
    db_mod.db.close()


# --- sample payloads --------------------------------------------------------
KUMA_DOWN = {
    "heartbeat": {"status": 0, "msg": "connect ECONNREFUSED", "time": "2024-05-05 10:00:00"},
    "monitor": {"name": "hermes", "hostname": "192.168.3.15"},
    "msg": "[hermes] [🔴 Down] connect ECONNREFUSED",
}

KUMA_UP = {
    "heartbeat": {"status": 1, "msg": "200 - OK", "time": "2024-05-05 10:05:00"},
    "monitor": {"name": "hermes", "hostname": "192.168.3.15"},
    "msg": "[hermes] [✅ Up] 200 - OK",
}

BESZEL_DOWN = {
    "title": "Status: nas is down",
    "message": "nas has been offline for 2 minutes",
}

TEST_EVENT = {
    "name": "smoke",
    "status": "down",
    "message": "manual smoke test",
    "severity": "warning",
}
