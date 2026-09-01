"""SQLite persistence for events and per-target deliveries (stdlib ``sqlite3``).

Two tables: ``events`` is the audit log (one row per accepted webhook) and
``deliveries`` is the durable retry queue (one row per event × target). The
event is committed *before* the 202 goes back to the sender, so a crash between
accept and forward loses nothing — ``pending_deliveries`` picks the work back up
at startup.

The connection is shared across threads: SQLite is opened with
``check_same_thread=False`` and every statement is serialised behind a
:class:`threading.Lock`, which is plenty for a single-container receiver.

**Nothing secret is written here.** Rows carry a ``target_id``, never a
credential; ``raw_headers`` arrives already redacted from
:func:`app.normalize.redact_headers`.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable

from .config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL    NOT NULL,
    source      TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    status      TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    message     TEXT,
    event_time  TEXT,
    dedup_key   TEXT,
    suppressed  INTEGER NOT NULL DEFAULT 0,
    raw_headers TEXT,
    raw_body    TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts    ON events (ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_dedup ON events (dedup_key, ts DESC);

CREATE TABLE IF NOT EXISTS deliveries (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id         INTEGER NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    target_id        TEXT    NOT NULL,
    status           TEXT    NOT NULL,
    attempts         INTEGER NOT NULL DEFAULT 0,
    last_status_code INTEGER,
    last_error       TEXT,
    created_ts       REAL    NOT NULL,
    updated_ts       REAL    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deliveries_event  ON deliveries (event_id);
CREATE INDEX IF NOT EXISTS idx_deliveries_status ON deliveries (status, id);
CREATE INDEX IF NOT EXISTS idx_deliveries_target ON deliveries (target_id, id DESC);
"""

# Delivery lifecycle. `pending` rows are the retry queue; the other three are
# terminal.
PENDING = "pending"
DELIVERED = "delivered"
FAILED = "failed"
SUPPRESSED = "suppressed"
SKIPPED = "skipped"

# Statuses that open a target's quiet window. A `skipped` (no secret) or
# `failed` (attempts exhausted) row means the target never actually got the
# alert, so it must NOT silence the alerts that follow — that would turn one
# missing secret into an hour of dropped pages. `pending` counts because the
# delivery is genuinely in flight; if it later fails, the row leaves this set
# and the window closes again.
WINDOW_OPENING_STATUSES: tuple[str, ...] = (DELIVERED, PENDING)

_EVENT_COLUMNS = (
    "ts",
    "source",
    "name",
    "status",
    "severity",
    "message",
    "event_time",
    "dedup_key",
    "suppressed",
    "raw_headers",
    "raw_body",
)


def _dump(value: Any, max_bytes: int = 0) -> str | None:
    """JSON-encode an audit payload, truncating if it is absurdly large."""
    if value is None:
        return None
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):  # pragma: no cover - default=str covers ~everything
        text = json.dumps(str(value))
    if max_bytes and len(text) > max_bytes:
        return text[:max_bytes] + "…[truncated]"
    return text


def _load(text: str | None) -> Any:
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # A truncated payload is still worth showing as-is.
        return text


class DatabaseUnwritable(RuntimeError):
    """The database directory or file cannot be written by this process."""


class Database:
    """Thread-safe wrapper around a single SQLite connection."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None

    # -- lifecycle ----------------------------------------------------------
    def connect(self) -> sqlite3.Connection:
        with self._lock:
            if self._conn is None:
                if self.path.parent and str(self.path) != ":memory:":
                    self.path.parent.mkdir(parents=True, exist_ok=True)
                conn = sqlite3.connect(str(self.path), check_same_thread=False)
                conn.row_factory = sqlite3.Row
                # WAL keeps readers (GET /events) from blocking the writer.
                if str(self.path) != ":memory:":
                    conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
                conn.execute("PRAGMA foreign_keys=ON")
                conn.executescript(SCHEMA)
                conn.commit()
                self._conn = conn
            return self._conn

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def check(self) -> str | None:
        """Probe the database; return an error message, or ``None`` when healthy.

        This really opens the file and reads from both tables — an unreadable,
        unwritable or corrupt database has to fail the probe, because ``/health``
        is what the compose healthcheck (and a human at 3am) trusts.
        """
        try:
            conn = self.connect()
            with self._lock:
                conn.execute("SELECT 1 FROM events LIMIT 1").fetchone()
                conn.execute("SELECT 1 FROM deliveries LIMIT 1").fetchone()
                integrity = conn.execute("PRAGMA quick_check(1)").fetchone()
        except (sqlite3.Error, OSError) as exc:
            return f"{type(exc).__name__}: {exc}"
        verdict = "" if integrity is None else str(integrity[0]).lower()
        if verdict != "ok":
            return f"integrity check failed: {verdict}"
        return None

    def healthy(self) -> bool:
        """True when :meth:`check` finds nothing wrong."""
        return self.check() is None

    def ensure_writable(self) -> None:
        """Create the database directory and prove we can write to it.

        A bind-mounted ``/data/db`` that Docker created as root is the classic
        first-run failure: SQLite would raise "unable to open database file" on
        the first insert, well after startup looked fine. Failing here instead,
        with the uid in the message, turns a crash-loop into one readable line.
        """
        if str(self.path) == ":memory:":
            return
        directory = self.path.parent
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise DatabaseUnwritable(
                f"cannot create the database directory {directory}: {exc}"
            ) from exc
        if not os.access(directory, os.W_OK | os.X_OK):
            raise DatabaseUnwritable(
                f"database directory {directory} is not writable by uid {os.getuid()}. "
                f"On the host: chown -R {os.getuid()}:{os.getgid()} the bind-mounted "
                "directory (or rebuild with --build-arg APP_UID=$(id -u))."
            )
        if self.path.exists() and not os.access(self.path, os.W_OK):
            raise DatabaseUnwritable(
                f"database file {self.path} is not writable by uid {os.getuid()}"
            )

    # -- writes -------------------------------------------------------------
    def insert_event(
        self,
        *,
        source: str,
        name: str,
        status: str,
        severity: str,
        message: str | None = None,
        event_time: str | None = None,
        dedup_key: str | None = None,
        suppressed: bool = False,
        raw_headers: dict[str, str] | None = None,
        raw_body: Any | None = None,
        max_body_bytes: int = 0,
        ts: float | None = None,
    ) -> int:
        """Insert one accepted event and return its rowid."""
        values: tuple[Any, ...] = (
            time.time() if ts is None else ts,
            source,
            name,
            status,
            severity,
            message,
            event_time,
            dedup_key,
            1 if suppressed else 0,
            _dump(raw_headers),
            _dump(raw_body, max_body_bytes),
        )
        placeholders = ", ".join("?" * len(_EVENT_COLUMNS))
        sql = f"INSERT INTO events ({', '.join(_EVENT_COLUMNS)}) VALUES ({placeholders})"
        conn = self.connect()
        with self._lock:
            cur = conn.execute(sql, values)
            conn.commit()
            return int(cur.lastrowid or 0)

    def insert_delivery(
        self, event_id: int, target_id: str, status: str = PENDING, ts: float | None = None
    ) -> int:
        now = time.time() if ts is None else ts
        conn = self.connect()
        with self._lock:
            cur = conn.execute(
                "INSERT INTO deliveries (event_id, target_id, status, attempts, "
                "created_ts, updated_ts) VALUES (?, ?, ?, 0, ?, ?)",
                (int(event_id), target_id, status, now, now),
            )
            conn.commit()
            return int(cur.lastrowid or 0)

    def update_delivery(
        self,
        delivery_id: int,
        *,
        status: str | None = None,
        attempts: int | None = None,
        last_status_code: int | None = None,
        last_error: str | None = None,
        clear_error: bool = False,
    ) -> None:
        """Record the outcome of one attempt.

        ``last_error`` is a message, never a response body, so a target that
        echoes credentials cannot leak them into the audit log. ``clear_error``
        drops a previous attempt's error once the delivery finally succeeds —
        otherwise a delivered row would still show the failure that preceded it.
        """
        sets: list[str] = ["updated_ts = ?"]
        params: list[Any] = [time.time()]
        for column, value in (
            ("status", status),
            ("attempts", attempts),
            ("last_status_code", last_status_code),
            ("last_error", last_error),
        ):
            if value is not None:
                sets.append(f"{column} = ?")
                params.append(value)
        if clear_error and last_error is None:
            sets.append("last_error = NULL")
        params.append(int(delivery_id))
        conn = self.connect()
        with self._lock:
            conn.execute(f"UPDATE deliveries SET {', '.join(sets)} WHERE id = ?", params)
            conn.commit()

    def mark_event_suppressed(self, event_id: int, suppressed: bool = True) -> None:
        conn = self.connect()
        with self._lock:
            conn.execute(
                "UPDATE events SET suppressed = ? WHERE id = ?",
                (1 if suppressed else 0, int(event_id)),
            )
            conn.commit()

    # -- reads --------------------------------------------------------------
    def recent_events(
        self, limit: int = 50, source: str | None = None, status: str | None = None
    ) -> list[dict[str, Any]]:
        sql = (
            "SELECT id, ts, source, name, status, severity, message, event_time, "
            "dedup_key, suppressed FROM events"
        )
        clauses: list[str] = []
        params: list[Any] = []
        if source:
            clauses.append("source = ?")
            params.append(source)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY ts DESC, id DESC LIMIT ?"
        params.append(int(limit))

        conn = self.connect()
        with self._lock:
            rows: Iterable[sqlite3.Row] = conn.execute(sql, params).fetchall()
        return [self._event_row(r) for r in rows]

    def get_event(self, event_id: int) -> dict[str, Any] | None:
        conn = self.connect()
        with self._lock:
            row = conn.execute(
                "SELECT * FROM events WHERE id = ?", (int(event_id),)
            ).fetchone()
        if row is None:
            return None
        event = self._event_row(row)
        event["raw_headers"] = _load(row["raw_headers"])
        event["raw_body"] = _load(row["raw_body"])
        event["deliveries"] = self.deliveries_for(event_id)
        return event

    def deliveries_for(self, event_id: int) -> list[dict[str, Any]]:
        conn = self.connect()
        with self._lock:
            rows = conn.execute(
                "SELECT id, event_id, target_id, status, attempts, last_status_code, "
                "last_error, created_ts, updated_ts FROM deliveries "
                "WHERE event_id = ? ORDER BY id",
                (int(event_id),),
            ).fetchall()
        return [dict(r) for r in rows]

    def pending_deliveries(self, limit: int = 500) -> list[dict[str, Any]]:
        """Queue left over from a crash or a restart, oldest first."""
        conn = self.connect()
        with self._lock:
            rows = conn.execute(
                "SELECT d.id, d.event_id, d.target_id, d.attempts, e.source, e.name, "
                "e.status, e.severity, e.message, e.event_time "
                "FROM deliveries d JOIN events e ON e.id = d.event_id "
                "WHERE d.status = ? ORDER BY d.id LIMIT ?",
                (PENDING, int(limit)),
            ).fetchall()
        return [dict(r) for r in rows]

    def last_delivered_ts(self, dedup_key: str, target_id: str) -> float | None:
        """Timestamp of the last event with ``dedup_key`` this target really got.

        Only :data:`WINDOW_OPENING_STATUSES` count. Suppressed rows are excluded
        so a window cannot extend itself off its own duplicates; skipped and
        failed rows are excluded so an undeliverable target never silences the
        alerts behind it.
        """
        placeholders = ", ".join("?" * len(WINDOW_OPENING_STATUSES))
        conn = self.connect()
        with self._lock:
            row = conn.execute(
                "SELECT MAX(e.ts) AS ts FROM events e "
                "JOIN deliveries d ON d.event_id = e.id "
                f"WHERE e.dedup_key = ? AND d.target_id = ? AND d.status IN ({placeholders})",
                (dedup_key, target_id, *WINDOW_OPENING_STATUSES),
            ).fetchone()
        return None if row is None or row["ts"] is None else float(row["ts"])

    def count_events(self) -> int:
        conn = self.connect()
        with self._lock:
            return int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    @staticmethod
    def _event_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "ts": float(row["ts"]),
            "source": row["source"],
            "name": row["name"],
            "status": row["status"],
            "severity": row["severity"],
            "message": row["message"],
            "event_time": row["event_time"],
            "dedup_key": row["dedup_key"],
            "suppressed": bool(row["suppressed"]),
        }


# Process-wide instance used by the routes.
db = Database(settings.db_path)
