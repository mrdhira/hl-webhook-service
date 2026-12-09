# hl-webhook-services — backend

FastAPI receiver: normalize inbound webhooks, sign them per target, forward with retry.
Python 3.12, single uvicorn worker, SQLite for the audit log and the retry queue.

## Modules

| Module          | Responsibility                                                             |
| --------------- | -------------------------------------------------------------------------- |
| `config.py`     | `WEBHOOK_*` env + `config.yaml`. Stdlib only — importable without FastAPI.  |
| `normalize.py`  | Per-sender raw body → `CanonicalEvent`; redacts credential headers.         |
| `db.py`         | `sqlite3` (WAL, thread-safe): `events` + `deliveries`.                       |
| `forwarder.py`  | Dedup, HMAC/bearer signing, retry with backoff, concurrent fan-out.         |
| `schemas.py`    | Pydantic models: the canonical event and every API response.                |
| `routes/`       | `alert.py` · `events.py` · `health.py`.                                     |
| `main.py`       | Lifespan (connect DB, log config, drain the queue) + uvicorn runner.        |

## Configuration

Precedence is **env > `receiver:` block in config.yaml > built-in default**.

| Variable                 | Default             | Meaning                                     |
| ------------------------ | ------------------- | ------------------------------------------- |
| `WEBHOOK_HOST`           | `0.0.0.0`           | Bind address                                |
| `WEBHOOK_PORT`           | `8092`              | Bind port                                   |
| `WEBHOOK_DB_PATH`        | `/data/db/events.db`| SQLite file (WAL sidecars sit next to it)   |
| `WEBHOOK_CONFIG`         | `<repo>/config.yaml`| Routes + targets file                       |
| `WEBHOOK_LOG_LEVEL`      | `INFO`              | Root log level                              |
| `WEBHOOK_HTTP_TIMEOUT_S` | `10`                | Default `timeout_s` for a target that sets none  |
| `WEBHOOK_DEDUP_WINDOW_S` | `600`               | Default `dedup_window_s` for a target that sets none |
| `WEBHOOK_MAX_BODY_BYTES` | `65536`             | Cap on the audit copy of a body (0 = off)   |

Target credentials are named in `config.yaml` (`secret_env`, `bearer_token_env`) and read
from the environment at send time — see `backend/.env.example` for the variable names.

### The config file parser

`config.py` is stdlib-only by design (tests and scripts import it without FastAPI), so it
parses the documented subset of YAML itself: nested maps, lists of maps, scalars, inline
`[a, b]` lists, `#` comments and quoted strings. Anything outside that subset — tabs, inline
maps, anchors, multi-line scalars — raises `ConfigError` rather than being mis-read. A
`.json` config file is also accepted and parsed with `json`.

## Delivery lifecycle

A `deliveries` row moves through exactly one of these:

| Status      | Meaning                                                                  |
| ----------- | ------------------------------------------------------------------------ |
| `pending`   | Queued (or mid-retry). Re-delivered at startup after a crash.            |
| `delivered` | Target answered < 400.                                                   |
| `failed`    | Attempts exhausted, or a terminal 4xx.                                   |
| `suppressed`| Duplicate inside the target's `dedup_window_s`; never sent.              |
| `skipped`   | The target's secret env var is unset. Never sent unsigned.               |

Only `delivered` and (in-flight) `pending` rows open a target's quiet window. Suppressed rows
are excluded so a chatty sender cannot silence itself off its own duplicates; `skipped` and
`failed` rows are excluded so an undeliverable target never suppresses the alerts behind it —
one missing secret must not turn into an hour of dropped pages.

## Tests

```bash
python3.12 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

- `test_config.py` — YAML subset, target validation, unknown target id, missing `secret_env`,
  backoff clamping, env precedence, no secret in any dump.
- `test_normalize.py` — Uptime Kuma / Beszel / test mappings, status + severity, timestamps,
  source sniffing, header redaction.
- `test_forwarder.py` — HMAC v1 and v2 against independently computed digests, bearer, `none`, retry
  and backoff, terminal 4xx, dedup, skipped-without-secret, crash recovery.
- `test_api.py` — `/health`, `/alert` (202, persistence, ack-fast while the target is down),
  `/events`, `/events/{id}`, and that no credential reaches the DB file or the API.

Everything is offline: no network, no secrets, a throwaway SQLite file per test, and a fake
clock + fake sleep so the real backoff schedule is asserted in milliseconds.
