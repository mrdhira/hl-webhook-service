# hl-webhook-services

**Status: build.** A generic inbound webhook receiver for the homelab. It accepts
unsigned webhook POSTs from monitoring tools (Uptime Kuma, Beszel — and any future
sender), normalizes them, and **forwards them to one or more configured targets**,
signing each with that target's required auth (HMAC-SHA256 header, bearer token, etc.).

> **Why a receiver at all:** Hermes webhook subscriptions reject unsigned POSTs (HMAC
> required), and Uptime Kuma / Beszel can't compute signatures. So a small signer in the
> middle is the clean bridge. This service is deliberately **target-agnostic** so it can
> later forward to **OpenClaw / Rin**, a Slack/webhook bot, or anything else — not just
> Hermes. The receiving side stays dumb; the receiver owns auth.

## Purpose (the "what" and "why")

- Normalize alerts from any sender into one canonical shape.
- Sign + forward to N configured targets, each with its own auth scheme.
- Durable queue + retry (crash-safe) so a failing target doesn't lose events.
- One place to log, audit, dedup, and inspect every inbound event.

## Scope

**In scope:**
- FastAPI receiver (Python 3.12), single uvicorn worker.
- Config via `config.yaml` (routes, targets, thresholds).
- Durable state via SQLite (`events.db`) — retry queue + audit log.
- HMAC-SHA256 signing + generic bearer support (target-driven).
- Retry with exponential backoff; dedup/quiet window.
- Health endpoint; graceful shutdown.
- Tests (pytest) — offline, no secret required.
- Docker support (single container) + compose. **Not deployed to the box** — build + test only for now.

**Out of scope (now):**
- Any UI / frontend.
- Actually wiring Uptime Kuma / Beszel to it (that's a separate wiring task).
- Deploying onto the homelab (Caddy block, AdGuard rewrite) — documented, not applied.
- Registering it as a running service.

## Architecture

```
Uptime Kuma ──┐                w/ provider-specific raw body
Beszel ───────┤
future sender ┘
     │  POST (unsigned, own format)
     ▼
  webhook-api.service.home.arpa   (this service)
     ── receive → normalize → [sign] → forward
     │                                   │
     ▼                                   ▼
  SQLite events.db                 target(s): Hermes webhook
  (durable retry + audit)          (HMAC required), OpenClaw (later), etc.
```

## Canonical normalized event

Every sender's payload is mapped to one shape so all targets see the same fields:

```yaml
source: uptime-kuma | beszel | test | ...
name: <service/host/id>
status: up | down | ...        # normalized per sender
message: <human-readable>
severity: info | warning | critical
time: ISO-8601
raw_headers: {...}             # optional, audit only
raw_body: {...}                # optional, audit only
```

## Config (`config.yaml`)

```yaml
# routes: which inbound paths exist; each maps to an (optional) per-route transform
routes:
  /alert:
    accept: [uptime-kuma, beszel, test]   # sources allowed on this path
    transform: auto                        # auto = per-source normalizer

# targets: where normalized events are forwarded
targets:
  - id: hermes-homelab-alert
    url: http://192.168.3.15:8644/webhooks/homelab-alert
    method: POST
    auth: hmac                              # hmac | bearer | none
    hmac:
      secret_env: WEBHOOK_HERMES_SECRET     # read from env, NEVER from config
      header: X-Webhook-Signature           # "sha256=<hex>"
    retry:
      attempts: 5
      backoff: [1, 5, 30, 300, 300]         # seconds
    dedup_window_s: 600
  - id: openclaw-later                       # example future target
    url: http://example.invalid/webhook
    auth: bearer
    bearer_token_env: OPENCLAW_TOKEN

# receiver-level
receiver:
  host: 0.0.0.0
  port: 8092
  db_path: /data/db/events.db
  allowed_sources_global: [uptime-kuma, beszel, test]
  log_level: INFO
```

**Secrets rule:** secrets are read from environment variables (`*_ENV`), never stored in
config.yaml, never logged. The HMAC secret and bearer tokens are injected via `0600` env
file → container env. Default to `HMAC-SHA256`.

## HTTP surface

- `POST /alert` — accept an event, normalize, persist, forward to all targets; `202` once
  accepted (ack fast, don't block on target latency).
- `GET /health` — `{"status":"ok","db":true}` plain check for compose healthcheck.
- `GET /events?limit=N` — recent events (audit/reverse-diagnostics), no secrets.
- `GET /events/{id}` — one event + its per-target delivery status.

## Forwarding & reliability

- **Ack fast:** respond `202` to the sender immediately after persisting to SQLite.
- **Retry:** per-target attempt with exponential backoff; events persisted first so a
  restart doesn't lose in-flight events. Max attempts from config.
- **Dedup/quiet:** suppress identical `source+name+status` within `dedup_window_s`.
- **Non-blocking:** targets are fanned out; one slow target doesn't stall the others.

## Standard (mirror `hl-stt-services`)

- **Backend:** `backend/` — `app/` package (config, db, schemas, routes, main), `tests/`.
- **Config:** `backend/app/config.py` — env-driven, dependency-free (stdlib only) so tests
  and scripts import it without FastAPI.
- **DB:** stdlib `sqlite3`, thread-safe helper, WAL mode.
- **Schemas:** pydantic response models.
- **Tests:** pytest, offline, use a throwaway SQLite file + no secrets.
- **.env.example** (not `.env`), `requirements.txt`, `requirements-dev.txt`.
- **Deploy:** single container (Dockerfile, compose) serving only the API. `python:3.12-slim`,
  non-root uid 1000, `no-new-privileges`, healthcheck `GET /health`, bind to docker gateway
  (e.g. `172.18.0.1:8092:8092`) so only Caddy can reach it on the LAN.
- **Repo hygiene:** `.gitignore` mirrors STT (secrets, `*.db`, `__pycache__`, `.env`, host
  volumes, `.herdr/`). Never commit secrets or the DB.

## Deployment blueprint (document, do NOT apply)

1. `~/docker/webhook/compose.yaml` — project `webhook`, container `webhook-api`, on `proxy`.
2. Caddy: `webhook-api.service.home.arpa` → `webhook-api:8092` (TLS internal).
3. AdGuard/dns: `address=/webhook-api.service.home.arpa/192.168.3.15`.
4. Secrets in a `0600` env file mounted to the container (never in compose).
5. Wire senders (Uptime Kuma / Beszel webhook notification → receiver `POST /alert`).

## Definition of Done / acceptance criteria

- [ ] `POST /alert` with a test payload returns `202` and the event is in SQLite.
- [ ] A configured HMAC target receives a correctly signed request (verify signature).
- [ ] A configured bearer target receives the token.
- [ ] Retry: a target that first returns 5xx is retried per backoff and eventually acked.
- [ ] Dedup: identical repeat within window is suppressed.
- [ ] `GET /health` ok; `GET /events` lists events without leaking secrets.
- [ ] `pytest` passes (offline, no secret).
- [ ] Docker build succeeds; container responds to `/health` and `/alert`.
- [ ] Config reads secrets from env, never from YAML; nothing secret in logs.

## Validation / testing plan (how we prove it)

**Unit (pytest, offline):**
- normalize: each sender's raw body → canonical event (fields present, correct mapping).
- signing: hmac produces `sha256=<hex>` matching an independently-computed HMAC; bearer sets
  the header.
- retry: mock target returns 5xx then 200 → retried with backoff, marked delivered.
- dedup: two identical within window → only one forwarded.
- config: unknown target id / missing secret_env → clear config error.
- db: event persisted, delivered/attempts tracked, no secret in stored row.

**Integration (throwaway app + fake target via `httpx`/`TestClient`):**
- full `POST /alert` → target fake server receives canonical body + correct auth header.
- `202` returned even if target is down (ack-fast path).
- `GET /events/{id}` reflects delivery state.

**Runtime (local, no deploy):**
- `docker build` succeeds; `docker compose up` starts; `curl /health` = `{"status":"ok"}`.
- `curl -X POST /alert` with test body → `202`; `docker compose logs` shows normalized event
  and forward result; nothing secret in logs.

**Manual E2E (later, wiring step — deferred):**
- Uptime Kuma / Beszel → receiver → Hermes subscription fires → agent run. (Out of scope now;
  the receiver is the only signer, so Hermes side is unchanged.)

## Team

- **Dita (orchestrator / requirements):** this spec, plan, the split of work, validation of
  the result against the acceptance criteria above.
- **Claude Code (implementer):** writes the backend, tests, Dockerfile, compose, config
  example, README, .gitignore — everything in scope.
- **Claude Code (separate review agent):** reviews the diff; Dita does not self-review.
