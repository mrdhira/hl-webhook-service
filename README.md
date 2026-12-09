# hl-webhook-services

**Status: build (not deployed).** A generic inbound webhook receiver for the homelab. It
accepts unsigned webhook POSTs from monitoring tools (Uptime Kuma, Beszel — and any future
sender), normalizes them, and forwards them to one or more configured targets, signing each
with that target's required auth.

Hermes webhook subscriptions reject unsigned POSTs (HMAC required) and Uptime Kuma / Beszel
can't compute signatures, so a small signer in the middle is the clean bridge. The service is
deliberately **target-agnostic**: it can forward to Hermes today and OpenClaw / Rin, a Slack
bot, or anything else later. The receiving side stays dumb; the receiver owns auth.

See [REQUIREMENTS.md](REQUIREMENTS.md) for the full spec and the deployment blueprint.

## Stack

- **Backend:** Python 3.12 + FastAPI + uvicorn + httpx. No frontend.
- **Config:** `config.yaml` (routes, targets, retry, dedup) + `WEBHOOK_*` env vars.
- **Persistence:** SQLite (stdlib `sqlite3`, WAL) — audit log + durable retry queue.
- **Deploy:** ONE Docker container behind Caddy at `webhook-api.service.home.arpa`.

## Layout

```
backend/
  app/
    config.py       env + config.yaml, stdlib only (no FastAPI/pydantic import)
    normalize.py    per-sender raw body -> canonical event; header redaction
    db.py           thread-safe sqlite3: `events` + `deliveries`
    forwarder.py    signing (hmac/bearer/none), dedup, retry, fan-out
    schemas.py      pydantic models (canonical event + API responses)
    routes/         alert · events · health
    main.py         app wiring + uvicorn runner
  tests/            pytest — offline, no secret, throwaway SQLite
config.example.yaml routes + targets template (names secrets, never holds them)
secrets.env.example the 0600 env file compose reads
Dockerfile          single container, python:3.12-slim, non-root uid 1000
docker-compose.yml  bound to the docker gateway, proxy network, healthcheck
```

## HTTP surface

| Method | Path            | Purpose                                                        |
| ------ | --------------- | -------------------------------------------------------------- |
| `POST` | `/alert`        | Accept → normalize → persist → `202` → forward to all targets   |
| `GET`  | `/health`       | `{"status":"ok","db":true,...}`; `503` + `degraded` if the DB is unreadable |
| `GET`  | `/events?limit=N` | Recent events (audit / reverse diagnostics), no secrets        |
| `GET`  | `/events/{id}`  | One event + its per-target delivery status                       |

`POST /alert` accepts `?source=uptime-kuma|beszel|test`, or an `X-Webhook-Source` header;
with neither, the sender is sniffed from the body shape.

### Canonical event

Every sender is mapped to one shape, so every target sees the same fields:

```json
{
  "source": "uptime-kuma",
  "name": "hermes",
  "status": "down",
  "message": "[hermes] [Down] connect ECONNREFUSED",
  "severity": "critical",
  "time": "2026-09-01T12:00:00+00:00",
  "event_id": 1
}
```

`raw_headers` and `raw_body` are kept for the audit trail (`GET /events/{id}`) but are **not**
forwarded to targets. Inbound credential headers are redacted before anything is stored.

## Behaviour

- **Ack fast.** The event and one `pending` delivery row per target are committed *before* the
  `202`. A target that is down or slow never delays the sender.
- **Retry.** Per-target attempts and backoff come from config (`retry.attempts`,
  `retry.backoff`). 5xx / 408 / 429 / network errors are retried; other 4xx are terminal.
- **Durable.** Rows left `pending` by a crash are re-delivered on the next startup.
- **Dedup.** Identical `source+name+status` inside a target's `dedup_window_s` is suppressed;
  the duplicate is still persisted (and flagged) so the audit trail stays complete. The window
  is opened only by a delivery that actually reached the target (`delivered`, or `pending`
  while in flight) — a `skipped` (no secret) or `failed` (retries exhausted) delivery never
  silences the alerts behind it.
- **Fan-out.** Targets are delivered concurrently; one failing target can't stop the others.

## Secrets

Secrets are named in config and read from the environment, never stored in `config.yaml`,
never written to SQLite, never logged:

```yaml
auth: hmac
hmac:
  secret_env: WEBHOOK_HERMES_SECRET     # a *name*, not a value
  version: v2                           # required for Hermes >= 1.0.0; default is v1
```

The receiver refuses a config that inlines `hmac.secret`, `bearer_token` or `token`. A target
whose env var is unset is marked `skipped` — it is never sent unsigned. HMAC is computed over
the exact bytes sent (compact, key-sorted JSON), so a receiver can recompute it verbatim.

### HMAC signature versions

`hmac.version` selects the scheme; it defaults to `v1`, so existing configs are unchanged.

| version | headers sent | signed message |
|---------|--------------|----------------|
| `v1` (default) | `X-Webhook-Signature: sha256=<hex>` (`header` and `prefix` configurable) | body |
| `v2` | `X-Webhook-Signature-V2: <hex>` (bare, no prefix) and `X-Webhook-Timestamp: <unix-seconds>` | `<unix-seconds>` + `.` + body |

**Hermes >= 1.0.0 needs `version: v2`.** It rejects the v1 body-only signature with `401`, even
from loopback. With v2:

- `header` may rename the signature header (default `X-Webhook-Signature-V2`), but naming the
  v1 header `X-Webhook-Signature` (any case) under v2 is a config error; the timestamp
  header is always `X-Webhook-Timestamp`.
- Setting `prefix` is a config error — the v2 signature is bare hex.
- Unknown `version` values are a config error.
- The timestamp is integer epoch seconds, taken from the wall clock on every attempt (so a
  retry is signed afresh). Hermes rejects a timestamp more than 300 s off its own clock, so
  keep both hosts' clocks NTP-synced.

Verifying a v2 request (Python):

```python
expected = hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
ok = hmac.compare_digest(expected, sig) and abs(time.time() - int(ts)) <= 300
```

## Run it locally

```bash
cd backend
python3.12 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
cp ../config.example.yaml ../config.yaml     # edit targets
export WEBHOOK_CONFIG=$PWD/../config.yaml WEBHOOK_DB_PATH=$PWD/../storage/db/events.db
export WEBHOOK_HERMES_SECRET=...             # never in a file that git can see
.venv/bin/python -m app.main                 # http://0.0.0.0:8092
```

```bash
curl -s localhost:8092/health
curl -s -X POST 'localhost:8092/alert?source=test' -H 'Content-Type: application/json' \
  -d '{"name":"smoke","status":"down","message":"hello"}'
curl -s 'localhost:8092/events?limit=5'
```

## Tests

```bash
cd backend && .venv/bin/python -m pytest
```

Offline and secret-free: targets are `.invalid` hosts served by an `httpx.MockTransport`, the
clock and the backoff sleep are faked (so the real retry schedule is asserted without waiting
out 300 s), and every test gets a throwaway SQLite file.

## Docker

```bash
cp secrets.env.example secrets.env && chmod 600 secrets.env   # fill it in
cp config.example.yaml config.yaml                            # edit targets

# ./storage/db is committed (empty) so the bind mount already exists and is
# owned by you. If your uid is not 1000, build the image for your uid:
APP_UID=$(id -u) APP_GID=$(id -g) docker compose build
docker compose up -d
docker compose ps          # healthcheck should go healthy within ~10s
```

If the container exits with `database directory /data/db is not writable by
uid 1000`, the bind-mount source is owned by someone else — `chown -R $(id -u):$(id -g)
storage/db` on the host, or rebuild with the `APP_UID`/`APP_GID` args above.

The container runs as uid 1000, with `no-new-privileges`, a `mem_limit`, and a
`GET /health` healthcheck. The port is bound to the docker gateway (`172.18.0.1:8092:8092`),
so only Caddy on the `proxy` network can reach it — never the raw LAN.

## Not done here (deliberately)

Deployment onto the box (compose file placement, Caddy block, AdGuard rewrite) and wiring the
actual senders (Uptime Kuma / Beszel) are documented in REQUIREMENTS.md but not applied.
