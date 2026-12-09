"""Runtime configuration: env for the receiver, a config file for routes/targets.

Deliberately dependency-free (stdlib only) so config can be imported by scripts
and tests without pulling in FastAPI, pydantic or PyYAML. That last one is why
:func:`parse_yaml` exists: the documented ``config.yaml`` is a small, flat
subset of YAML (nested maps, lists of maps, scalars, inline ``[a, b]`` lists,
``#`` comments) and parsing exactly that subset is cheaper than taking a
dependency. Anything outside the subset raises :class:`ConfigError` rather than
being silently mis-parsed. A ``.json`` config file is loaded with ``json``.

**Secrets never live here.** A target names an *environment variable*
(``secret_env`` / ``bearer_token_env``); the value is read from the process
environment at send time by :meth:`Target.resolve_secret` and is never stored on
the object, written to the database, or logged.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

# --- vocabulary used everywhere else in the app -----------------------------
AUTH_SCHEMES: tuple[str, ...] = ("hmac", "bearer", "none")
SEVERITIES: tuple[str, ...] = ("info", "warning", "critical")
KNOWN_SOURCES: tuple[str, ...] = ("uptime-kuma", "beszel", "test")

DEFAULT_HMAC_HEADER = "X-Webhook-Signature"
DEFAULT_HMAC_PREFIX = "sha256="
# Signature schemes for ``auth: hmac``. v1 signs the body alone; v2 is the
# Hermes >= 1.0.0 scheme: HMAC-SHA256 over "<unix-seconds>.<body>", bare hex,
# with the signed timestamp sent alongside in its own header.
HMAC_VERSIONS: tuple[str, ...] = ("v1", "v2")
DEFAULT_HMAC_VERSION = "v1"
DEFAULT_HMAC_V2_HEADER = "X-Webhook-Signature-V2"
HMAC_V2_TIMESTAMP_HEADER = "X-Webhook-Timestamp"
DEFAULT_ATTEMPTS = 5
DEFAULT_BACKOFF: tuple[float, ...] = (1.0, 5.0, 30.0, 300.0, 300.0)
DEFAULT_DEDUP_WINDOW_S = 600
DEFAULT_TIMEOUT_S = 10.0


class ConfigError(ValueError):
    """Raised for a malformed config file or a target that cannot be used.

    Deliberately loud: a receiver that silently drops a mis-typed target would
    lose alerts, which is the one thing this service exists to prevent.
    """


def _number(value: Any, where: str, cast: Any, default: Any) -> Any:
    """Parse a numeric config value, naming the offending key when it is junk.

    ``dedup_window_s: soon`` would otherwise surface as a bare
    ``invalid literal for int()`` with no hint about which target it came from.
    """
    if value is None:
        return default
    if isinstance(value, bool):
        raise ConfigError(f"{where} must be a number, got {value!r}")
    try:
        return cast(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{where} must be a number, got {value!r}") from exc


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _float_env(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


# --- minimal YAML subset ----------------------------------------------------
def _parse_scalar(token: str) -> Any:
    """A YAML scalar restricted to what config.yaml actually contains."""
    text = token.strip()
    if not text:
        return None
    if text[0] in "\"'" and text[-1] == text[0] and len(text) >= 2:
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    if text.startswith("{"):
        raise ConfigError(f"inline maps are not supported in config: {token!r}")
    lowered = text.lower()
    if lowered in ("true", "yes", "on"):
        return True
    if lowered in ("false", "no", "off"):
        return False
    if lowered in ("null", "none", "~"):
        return None
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


def _strip_comment(line: str) -> str:
    """Drop a trailing ``#`` comment, honouring quotes and bare URLs (``#`` in
    a URL fragment would otherwise truncate it)."""
    quote: str | None = None
    for i, char in enumerate(line):
        if quote is not None:
            if char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
        elif char == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


def parse_yaml(text: str) -> Any:
    """Parse the documented ``config.yaml`` subset into plain Python objects.

    Supported: nested mappings, sequences of scalars (``- a``) and of mappings
    (``- key: value``), inline ``[a, b]`` sequences, ``#`` comments, quoted
    strings. Tabs, anchors, multi-line scalars and inline maps are rejected.
    """
    lines: list[tuple[int, str]] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if "\t" in raw.split("#", 1)[0]:
            raise ConfigError(f"line {lineno}: tabs are not valid YAML indentation")
        body = _strip_comment(raw).rstrip()
        if not body.strip() or body.strip() == "---":
            continue
        lines.append((len(body) - len(body.lstrip(" ")), body.strip()))

    value, index = _parse_block(lines, 0, 0)
    if index != len(lines):
        raise ConfigError(f"could not parse config at: {lines[index][1]!r}")
    return value


def _parse_block(lines: list[tuple[int, str]], index: int, indent: int) -> tuple[Any, int]:
    if index >= len(lines):
        return None, index
    if lines[index][1].startswith("- "):
        return _parse_sequence(lines, index, indent)
    return _parse_mapping(lines, index, indent)


def _parse_sequence(
    lines: list[tuple[int, str]], index: int, indent: int
) -> tuple[list[Any], int]:
    items: list[Any] = []
    while index < len(lines):
        item_indent, body = lines[index]
        if item_indent < indent or not body.startswith("- "):
            break
        entry = body[2:].strip()
        index += 1
        if ":" in entry and not entry.startswith(("\"", "'", "[")):
            # "- id: x" opens a mapping whose remaining keys are indented to the
            # column the first key started at.
            child_indent = item_indent + 2
            head, tail = entry.split(":", 1)
            mapping: dict[str, Any] = {}
            if tail.strip():
                mapping[head.strip()] = _parse_scalar(tail)
            else:
                nested, index = _parse_block(lines, index, child_indent + 1)
                mapping[head.strip()] = nested
            rest, index = _parse_mapping(lines, index, child_indent)
            mapping.update(rest)
            items.append(mapping)
        else:
            items.append(_parse_scalar(entry))
    return items, index


def _parse_mapping(
    lines: list[tuple[int, str]], index: int, indent: int
) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    while index < len(lines):
        item_indent, body = lines[index]
        if item_indent < indent or body.startswith("- "):
            break
        if ":" not in body:
            raise ConfigError(f"expected 'key: value' in config, got {body!r}")
        key, tail = body.split(":", 1)
        key = key.strip()
        index += 1
        if tail.strip():
            mapping[key] = _parse_scalar(tail)
            continue
        # Empty value: either a nested block or an explicit null.
        if index < len(lines) and lines[index][0] > item_indent:
            mapping[key], index = _parse_block(lines, index, lines[index][0])
        else:
            mapping[key] = None
    return mapping, index


def load_config_file(path: str | Path) -> dict[str, Any]:
    """Read ``path`` as JSON (``.json``) or the YAML subset, always a mapping."""
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config file {file_path}: {exc}") from exc

    if file_path.suffix.lower() == ".json":
        try:
            document = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"invalid JSON in {file_path}: {exc}") from exc
    else:
        document = parse_yaml(text)

    if document is None:
        return {}
    if not isinstance(document, dict):
        raise ConfigError(f"config file {file_path} must contain a mapping at the top level")
    return document


# --- config objects ---------------------------------------------------------
class Defaults:
    """Receiver-level fallbacks that a target inherits when it sets none itself.

    Same precedence as everything else: ``WEBHOOK_*`` env > the ``receiver:``
    block > the built-in constant. Resolved once per :class:`Config` so a target
    and :class:`Settings` can never disagree about what the default is.
    """

    def __init__(self, receiver: dict[str, Any] | None = None) -> None:
        receiver = receiver or {}
        self.dedup_window_s: int = _int_env(
            "WEBHOOK_DEDUP_WINDOW_S",
            _number(
                receiver.get("dedup_window_s"),
                "receiver.dedup_window_s",
                int,
                DEFAULT_DEDUP_WINDOW_S,
            ),
        )
        self.timeout_s: float = _float_env(
            "WEBHOOK_HTTP_TIMEOUT_S",
            _number(receiver.get("timeout_s"), "receiver.timeout_s", float, DEFAULT_TIMEOUT_S),
        )


class Retry:
    """Per-target attempt budget and backoff schedule, both from config."""

    def __init__(self, attempts: int = DEFAULT_ATTEMPTS, backoff: list[float] | None = None):
        if attempts < 1:
            raise ConfigError(f"retry.attempts must be >= 1, got {attempts}")
        self.attempts = int(attempts)
        schedule = list(DEFAULT_BACKOFF) if backoff is None else list(backoff)
        for value in schedule:
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
                raise ConfigError(f"retry.backoff must be non-negative numbers, got {schedule!r}")
        self.backoff: list[float] = [float(v) for v in schedule] or [0.0]

    def delay_for(self, attempt: int) -> float:
        """Seconds to wait after failed ``attempt`` (1-based).

        The schedule is clamped at its last entry, so a config with fewer
        backoff entries than attempts repeats the final delay rather than
        crashing mid-retry.
        """
        if attempt < 1:
            return 0.0
        return self.backoff[min(attempt, len(self.backoff)) - 1]

    def as_dict(self) -> dict[str, Any]:
        return {"attempts": self.attempts, "backoff": list(self.backoff)}


class Target:
    """One forwarding destination and the auth it demands.

    ``auth`` selects the scheme; the credential itself is only ever named here
    (``secret_env`` / ``bearer_token_env``) and read from the environment by
    :meth:`resolve_secret`.
    """

    def __init__(self, raw: dict[str, Any], defaults: Defaults | None = None) -> None:
        if not isinstance(raw, dict):
            raise ConfigError(f"each entry of targets: must be a mapping, got {raw!r}")
        defaults = Defaults() if defaults is None else defaults

        target_id = str(raw.get("id") or "").strip()
        if not target_id:
            raise ConfigError("target is missing an 'id'")
        self.id = target_id

        url = str(raw.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            raise ConfigError(f"target '{self.id}': url must be http(s), got {url!r}")
        self.url = url

        self.method = str(raw.get("method") or "POST").strip().upper()
        if self.method not in ("POST", "PUT", "PATCH"):
            raise ConfigError(f"target '{self.id}': unsupported method {self.method!r}")

        self.auth = str(raw.get("auth") or "none").strip().lower()
        if self.auth not in AUTH_SCHEMES:
            raise ConfigError(
                f"target '{self.id}': unknown auth {self.auth!r}; "
                f"expected one of {list(AUTH_SCHEMES)}"
            )

        hmac_block = raw.get("hmac") or {}
        if not isinstance(hmac_block, dict):
            raise ConfigError(f"target '{self.id}': hmac: must be a mapping")
        self.secret_env: str | None = None
        version = str(hmac_block.get("version") or DEFAULT_HMAC_VERSION).strip().lower()
        if version not in HMAC_VERSIONS:
            raise ConfigError(
                f"target '{self.id}': unknown hmac.version {hmac_block.get('version')!r}; "
                f"expected one of {list(HMAC_VERSIONS)}"
            )
        self.hmac_version = version
        # Only meaningful for v2; fixed by the Hermes spec, not configurable.
        self.hmac_timestamp_header: str | None = None
        if version == "v2":
            # v2 signatures are bare hex. Refuse a prefix instead of silently
            # dropping it, so a half-migrated v1 block fails loudly.
            if hmac_block.get("prefix") not in (None, ""):
                raise ConfigError(
                    f"target '{self.id}': hmac.prefix is not allowed with hmac.version v2 "
                    "(the v2 signature is bare hex); remove it"
                )
            self.hmac_header = str(hmac_block.get("header") or DEFAULT_HMAC_V2_HEADER)
            # The realistic migration mistake: adding `version: v2` to a block
            # that still names the v1 header. Hermes would answer 401, so fail here.
            if self.hmac_header.strip().lower() == DEFAULT_HMAC_HEADER.lower():
                raise ConfigError(
                    f"target '{self.id}': hmac.header {self.hmac_header!r} is the v1 header "
                    f"and cannot carry a v2 signature; remove it to use "
                    f"{DEFAULT_HMAC_V2_HEADER} or name a different header"
                )
            self.hmac_prefix = ""
            self.hmac_timestamp_header = HMAC_V2_TIMESTAMP_HEADER
        else:
            self.hmac_header = str(hmac_block.get("header") or DEFAULT_HMAC_HEADER)
            self.hmac_prefix = str(hmac_block.get("prefix", DEFAULT_HMAC_PREFIX))
        if self.auth == "hmac":
            secret_env = str(hmac_block.get("secret_env") or "").strip()
            if not secret_env:
                raise ConfigError(
                    f"target '{self.id}': auth is 'hmac' but hmac.secret_env is not set — "
                    "the secret must be named as an environment variable, never inlined"
                )
            self.secret_env = secret_env
            if "secret" in hmac_block:
                raise ConfigError(
                    f"target '{self.id}': hmac.secret is not allowed in config; "
                    "use hmac.secret_env and inject the value through the environment"
                )

        self.bearer_token_env: str | None = None
        if self.auth == "bearer":
            token_env = str(raw.get("bearer_token_env") or "").strip()
            if not token_env:
                raise ConfigError(
                    f"target '{self.id}': auth is 'bearer' but bearer_token_env is not set"
                )
            self.bearer_token_env = token_env
        if "bearer_token" in raw or "token" in raw:
            raise ConfigError(
                f"target '{self.id}': inline tokens are not allowed in config; "
                "use bearer_token_env"
            )

        headers = raw.get("headers") or {}
        if not isinstance(headers, dict):
            raise ConfigError(f"target '{self.id}': headers: must be a mapping")
        self.headers: dict[str, str] = {str(k): str(v) for k, v in headers.items()}

        retry_block = raw.get("retry") or {}
        if not isinstance(retry_block, dict):
            raise ConfigError(f"target '{self.id}': retry: must be a mapping")
        backoff = retry_block.get("backoff")
        if backoff is not None and not isinstance(backoff, list):
            raise ConfigError(f"target '{self.id}': retry.backoff must be a list of seconds")
        attempts = _number(
            retry_block.get("attempts"), f"target '{self.id}': retry.attempts", int, DEFAULT_ATTEMPTS
        )
        try:
            self.retry = Retry(attempts=attempts, backoff=backoff)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"target '{self.id}': {exc}") from exc

        # Unset per-target knobs fall back to the receiver-level defaults, which
        # is what WEBHOOK_DEDUP_WINDOW_S / WEBHOOK_HTTP_TIMEOUT_S are for.
        self.dedup_window_s: int = _number(
            raw.get("dedup_window_s"),
            f"target '{self.id}': dedup_window_s",
            int,
            defaults.dedup_window_s,
        )
        if self.dedup_window_s < 0:
            raise ConfigError(f"target '{self.id}': dedup_window_s must be >= 0")

        self.timeout_s: float = _number(
            raw.get("timeout_s"), f"target '{self.id}': timeout_s", float, defaults.timeout_s
        )
        if self.timeout_s <= 0:
            raise ConfigError(f"target '{self.id}': timeout_s must be > 0")

        self.enabled = bool(raw.get("enabled", True))

    # -- secrets ------------------------------------------------------------
    @property
    def secret_env_var(self) -> str | None:
        """Name of the env var holding this target's credential, if any."""
        return self.secret_env if self.auth == "hmac" else self.bearer_token_env

    def resolve_secret(self) -> str:
        """Credential for this target, straight from the environment.

        Raises :class:`ConfigError` when the named variable is missing or empty,
        so a mis-wired secret fails as a config problem at send time instead of
        silently forwarding an unsigned request.
        """
        if self.auth == "none":
            return ""
        env_var = self.secret_env_var
        assert env_var is not None  # guaranteed by __init__ for hmac/bearer
        value = os.environ.get(env_var, "")
        if not value:
            raise ConfigError(
                f"target '{self.id}': environment variable {env_var} is not set "
                f"(required by auth '{self.auth}')"
            )
        return value

    def has_secret(self) -> bool:
        """True when this target could be delivered to right now."""
        try:
            self.resolve_secret()
        except ConfigError:
            return False
        return True

    def as_dict(self) -> dict[str, Any]:
        """Safe, secret-free description — this is what /events may expose."""
        return {
            "id": self.id,
            "url": self.url,
            "method": self.method,
            "auth": self.auth,
            "secret_env": self.secret_env_var,
            "retry": self.retry.as_dict(),
            "dedup_window_s": self.dedup_window_s,
            "enabled": self.enabled,
        }

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Target {self.id} {self.auth} {self.url}>"


class Route:
    """One inbound path and the sources it accepts."""

    def __init__(self, path: str, raw: dict[str, Any] | None) -> None:
        self.path = path if path.startswith("/") else f"/{path}"
        raw = raw or {}
        if not isinstance(raw, dict):
            raise ConfigError(f"route '{self.path}': must be a mapping")
        accept = raw.get("accept")
        if accept is None:
            self.accept: list[str] = list(KNOWN_SOURCES)
        elif isinstance(accept, list):
            self.accept = [str(item).strip().lower() for item in accept]
        else:
            raise ConfigError(f"route '{self.path}': accept must be a list of sources")
        self.transform = str(raw.get("transform") or "auto").strip().lower()
        if self.transform != "auto":
            raise ConfigError(
                f"route '{self.path}': transform {self.transform!r} is not implemented; "
                "only 'auto' (per-source normalizer) is supported"
            )


class Config:
    """Parsed ``config.yaml``: routes, targets, and receiver-level defaults."""

    def __init__(self, document: dict[str, Any] | None = None, source: str | None = None) -> None:
        document = document or {}
        if not isinstance(document, dict):
            raise ConfigError("config must be a mapping at the top level")
        self.source = source

        receiver = document.get("receiver") or {}
        if not isinstance(receiver, dict):
            raise ConfigError("receiver: must be a mapping")
        self.receiver: dict[str, Any] = receiver
        self.defaults = Defaults(receiver)

        routes_block = document.get("routes")
        if routes_block is None:
            routes_block = {"/alert": {"accept": list(KNOWN_SOURCES), "transform": "auto"}}
        if not isinstance(routes_block, dict):
            raise ConfigError("routes: must be a mapping of path -> settings")
        self.routes: dict[str, Route] = {}
        for path, raw in routes_block.items():
            route = Route(str(path), raw)
            self.routes[route.path] = route

        targets_block = document.get("targets") or []
        if not isinstance(targets_block, list):
            raise ConfigError("targets: must be a list")
        self.targets: list[Target] = []
        seen: set[str] = set()
        for raw in targets_block:
            target = Target(raw, self.defaults)
            if target.id in seen:
                raise ConfigError(f"duplicate target id {target.id!r}")
            seen.add(target.id)
            self.targets.append(target)

        allowed = receiver.get("allowed_sources_global")
        if allowed is None:
            self.allowed_sources_global: list[str] = list(KNOWN_SOURCES)
        elif isinstance(allowed, list):
            self.allowed_sources_global = [str(item).strip().lower() for item in allowed]
        else:
            raise ConfigError("receiver.allowed_sources_global must be a list")

    # -- lookups ------------------------------------------------------------
    def target(self, target_id: str) -> Target:
        for target in self.targets:
            if target.id == target_id:
                return target
        known = [t.id for t in self.targets]
        raise ConfigError(f"unknown target id {target_id!r}; configured targets are {known}")

    def enabled_targets(self) -> list[Target]:
        return [t for t in self.targets if t.enabled]

    def route(self, path: str) -> Route | None:
        return self.routes.get(path)

    def accepts(self, path: str, source: str) -> bool:
        """Whether ``source`` may post to ``path`` (route list ∩ global list)."""
        if source not in self.allowed_sources_global:
            return False
        route = self.route(path)
        return True if route is None else source in route.accept

    def missing_secret_envs(self) -> dict[str, str]:
        """``{target_id: env_var}`` for every target whose secret is unset.

        Reported at startup as a warning, not a crash: the receiver must still
        boot (and keep persisting events) when one target's secret is missing.
        """
        missing: dict[str, str] = {}
        for target in self.enabled_targets():
            env_var = target.secret_env_var
            if env_var and not os.environ.get(env_var):
                missing[target.id] = env_var
        return missing

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "routes": {path: route.accept for path, route in self.routes.items()},
            "targets": [t.as_dict() for t in self.targets],
            "allowed_sources_global": list(self.allowed_sources_global),
        }


def default_config_path() -> Path:
    """``WEBHOOK_CONFIG`` if set, else ``<repo>/config.yaml``.

    The repo-root default matches the image layout too
    (``/app/backend/app/config.py`` -> ``/app/config.yaml``).
    """
    override = os.environ.get("WEBHOOK_CONFIG", "").strip()
    if override:
        return Path(override).expanduser()
    return Path(__file__).resolve().parents[2] / "config.yaml"


def load_config(path: str | Path | None = None) -> Config:
    """Load the config file, or fall back to a target-less default.

    A missing file is not an error: the receiver still accepts and persists
    events, it just has nowhere to forward them yet. A file that *exists* but is
    malformed is fatal — that is a deployment mistake worth failing on.
    """
    config_path = Path(path) if path is not None else default_config_path()
    if not config_path.is_file():
        return Config({}, source=None)
    return Config(load_config_file(config_path), source=str(config_path))


class Settings:
    """Snapshot of the environment.

    Instantiated once as :data:`settings`. Tests that need a different database
    or config file build their own instance. Precedence is env > ``receiver:``
    block in the config file > built-in default, so a container can override a
    baked-in config without editing it.
    """

    def __init__(self, config: Config | None = None) -> None:
        self.config: Config = load_config() if config is None else config
        receiver = self.config.receiver

        self.host: str = os.environ.get("WEBHOOK_HOST") or str(
            receiver.get("host") or "0.0.0.0"
        )
        self.port: int = _int_env("WEBHOOK_PORT", int(receiver.get("port") or 8092))
        self.db_path: Path = Path(
            os.environ.get("WEBHOOK_DB_PATH")
            or receiver.get("db_path")
            or "/data/db/events.db"
        ).expanduser()
        self.log_level: str = (
            os.environ.get("WEBHOOK_LOG_LEVEL") or str(receiver.get("log_level") or "INFO")
        ).upper()

        # Fan-out knobs. Per-target values in config.yaml win over these; a
        # target that sets neither has already inherited them via Config.defaults.
        self.http_timeout_s: float = self.config.defaults.timeout_s
        self.dedup_window_s: int = self.config.defaults.dedup_window_s
        # Audit retention for GET /events. 0 keeps raw bodies forever.
        self.max_body_bytes: int = _int_env("WEBHOOK_MAX_BODY_BYTES", 65_536)

    @property
    def config_path(self) -> str | None:
        return self.config.source


settings = Settings()
