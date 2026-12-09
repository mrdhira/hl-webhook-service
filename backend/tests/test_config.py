"""Config parsing and validation.

The acceptance criterion here is "config reads secrets from env, never from
YAML" plus "unknown target id / missing secret_env → clear config error".
"""

from __future__ import annotations

import pytest

from app.config import (
    DEFAULT_BACKOFF,
    Config,
    ConfigError,
    Retry,
    Settings,
    Target,
    load_config,
    load_config_file,
    parse_yaml,
)

from .conftest import CONFIG_YAML, HMAC_SECRET, HMAC_SECRET_ENV, HMAC_TARGET, write_config


# --- the YAML subset ---------------------------------------------------------
def test_parse_yaml_handles_the_documented_shape():
    document = parse_yaml(CONFIG_YAML)

    assert set(document) == {"routes", "targets", "receiver"}
    assert document["routes"]["/alert"]["accept"] == ["uptime-kuma", "beszel", "test"]
    assert [t["id"] for t in document["targets"]] == ["hermes-test", "openclaw-test"]
    assert document["targets"][0]["hmac"]["secret_env"] == HMAC_SECRET_ENV
    assert document["targets"][0]["retry"]["backoff"] == [1, 5, 30]
    assert document["receiver"]["port"] == 8092


def test_parse_yaml_scalars_and_comments():
    document = parse_yaml(
        """
        # a leading comment
        enabled: true          # trailing comment
        disabled: false
        empty:
        count: 7
        ratio: 1.5
        quoted: "a: b # c"
        listed: [a, 2, true]
        nested:
          deeper:
            key: value
        """
    )
    assert document == {
        "enabled": True,
        "disabled": False,
        "empty": None,
        "count": 7,
        "ratio": 1.5,
        "quoted": "a: b # c",
        "listed": ["a", 2, True],
        "nested": {"deeper": {"key": "value"}},
    }


def test_parse_yaml_keeps_hash_inside_a_url():
    assert parse_yaml("url: http://host/path#frag")["url"] == "http://host/path#frag"


def test_parse_yaml_rejects_tabs():
    with pytest.raises(ConfigError, match="tabs"):
        parse_yaml("routes:\n\t/alert: x")


def test_config_file_may_be_json(tmp_path):
    path = tmp_path / "config.json"
    path.write_text('{"targets": [], "receiver": {"port": 9000}}')
    assert load_config_file(path)["receiver"]["port"] == 9000


def test_missing_config_file_is_not_fatal(tmp_path):
    """A receiver with nowhere to forward still boots and still persists."""
    config = load_config(tmp_path / "nope.yaml")
    assert config.targets == []
    assert config.source is None
    assert "/alert" in config.routes


# --- targets -----------------------------------------------------------------
def test_target_defaults():
    target = Target({"id": "t", "url": "http://x.invalid/hook"})
    assert target.method == "POST"
    assert target.auth == "none"
    assert target.retry.attempts == 5
    assert target.retry.backoff == list(DEFAULT_BACKOFF)
    assert target.dedup_window_s == 600
    assert target.secret_env_var is None


@pytest.mark.parametrize(
    "raw, match",
    [
        ({"url": "http://x.invalid/h"}, "missing an 'id'"),
        ({"id": "t"}, "url must be http"),
        ({"id": "t", "url": "ftp://x/h"}, "url must be http"),
        ({"id": "t", "url": "http://x.invalid/h", "auth": "mtls"}, "unknown auth"),
        ({"id": "t", "url": "http://x.invalid/h", "method": "DELETE"}, "unsupported method"),
        ({"id": "t", "url": "http://x.invalid/h", "auth": "hmac"}, "hmac.secret_env is not set"),
        (
            {"id": "t", "url": "http://x.invalid/h", "auth": "bearer"},
            "bearer_token_env is not set",
        ),
        (
            {
                "id": "t",
                "url": "http://x.invalid/h",
                "auth": "hmac",
                "hmac": {"secret_env": "E", "secret": "hunter2"},
            },
            "hmac.secret is not allowed in config",
        ),
        (
            {"id": "t", "url": "http://x.invalid/h", "bearer_token": "hunter2"},
            "inline tokens are not allowed",
        ),
        (
            {
                "id": "t",
                "url": "http://x.invalid/h",
                "retry": {"attempts": 2, "backoff": "soon"},
            },
            "retry.backoff must be a list",
        ),
        (
            {"id": "t", "url": "http://x.invalid/h", "retry": {"attempts": 0}},
            "attempts must be >= 1",
        ),
    ],
)
def test_target_config_errors_are_clear(raw, match):
    with pytest.raises(ConfigError, match=match):
        Target(raw)


# --- hmac.version ----------------------------------------------------------------
def _hmac_target(**hmac_block):
    return Target(
        {
            "id": "t",
            "url": "http://x.invalid/h",
            "auth": "hmac",
            "hmac": {"secret_env": "E", **hmac_block},
        }
    )


def test_hmac_version_defaults_to_v1_with_todays_header_and_prefix():
    target = _hmac_target()
    assert target.hmac_version == "v1"
    assert target.hmac_header == "X-Webhook-Signature"
    assert target.hmac_prefix == "sha256="
    assert target.hmac_timestamp_header is None


def test_explicit_v1_is_the_same_as_the_default():
    explicit, default = _hmac_target(version="v1"), _hmac_target()
    assert (explicit.hmac_version, explicit.hmac_header, explicit.hmac_prefix) == (
        default.hmac_version,
        default.hmac_header,
        default.hmac_prefix,
    )


def test_hmac_v2_defaults():
    target = _hmac_target(version="v2")
    assert target.hmac_version == "v2"
    assert target.hmac_header == "X-Webhook-Signature-V2"
    assert target.hmac_prefix == ""
    assert target.hmac_timestamp_header == "X-Webhook-Timestamp"


@pytest.mark.parametrize(
    "header", ["X-Webhook-Signature", "x-webhook-signature", "X-WEBHOOK-SIGNATURE", " X-Webhook-Signature "]
)
def test_hmac_v2_on_the_v1_header_is_rejected(header):
    with pytest.raises(ConfigError, match="is the v1 header and cannot carry a v2 signature"):
        _hmac_target(version="v2", header=header)


def test_hmac_v2_with_the_v2_header_named_explicitly_is_accepted():
    target = _hmac_target(version="v2", header="X-Webhook-Signature-V2")
    assert target.hmac_header == "X-Webhook-Signature-V2"
    assert target.hmac_timestamp_header == "X-Webhook-Timestamp"


def test_v1_may_still_name_the_v1_header_explicitly():
    target = _hmac_target(version="v1", header="X-Webhook-Signature")
    assert target.hmac_header == "X-Webhook-Signature"


def test_hmac_v2_header_may_be_overridden():
    target = _hmac_target(version="v2", header="X-Other")
    assert target.hmac_header == "X-Other"
    assert target.hmac_timestamp_header == "X-Webhook-Timestamp"


@pytest.mark.parametrize("version", ["v3", "2", "V2.1", "sha256"])
def test_unknown_hmac_version_is_rejected(version):
    with pytest.raises(ConfigError, match="unknown hmac.version"):
        _hmac_target(version=version)


@pytest.mark.parametrize("prefix", ["sha256=", "v2="])
def test_hmac_v2_with_a_prefix_is_rejected(prefix):
    with pytest.raises(ConfigError, match="hmac.prefix is not allowed with hmac.version v2"):
        _hmac_target(version="v2", prefix=prefix)


def test_hmac_v2_parsed_from_yaml():
    document = parse_yaml(
        """
targets:
  - id: h
    url: http://hermes.invalid/hook
    auth: hmac
    hmac:
      secret_env: SOME_ENV
      version: v2
"""
    )
    target = Config(document).target("h")
    assert target.hmac_version == "v2"
    assert target.hmac_header == "X-Webhook-Signature-V2"


def test_duplicate_target_ids_are_rejected():
    raw = {"id": "same", "url": "http://x.invalid/h"}
    with pytest.raises(ConfigError, match="duplicate target id"):
        Config({"targets": [raw, dict(raw)]})


def test_unknown_target_id_raises_a_clear_config_error():
    config = Config(parse_yaml(CONFIG_YAML))
    with pytest.raises(ConfigError, match="unknown target id 'nope'"):
        config.target("nope")
    # ...and the message names the ids that do exist.
    with pytest.raises(ConfigError, match=HMAC_TARGET):
        config.target("nope")


def test_unsupported_transform_is_rejected():
    with pytest.raises(ConfigError, match="is not implemented"):
        Config({"routes": {"/alert": {"transform": "jq"}}})


# --- secrets -----------------------------------------------------------------
def test_secret_comes_from_the_environment(monkeypatch):
    config = Config(parse_yaml(CONFIG_YAML))
    target = config.target(HMAC_TARGET)

    monkeypatch.setenv(HMAC_SECRET_ENV, HMAC_SECRET)
    assert target.resolve_secret() == HMAC_SECRET
    assert target.has_secret() is True

    # The value is never cached on the object — only the variable *name* is.
    assert HMAC_SECRET not in repr(target.__dict__)
    assert target.secret_env == HMAC_SECRET_ENV


def test_missing_secret_env_is_a_clear_config_error(monkeypatch):
    config = Config(parse_yaml(CONFIG_YAML))
    target = config.target(HMAC_TARGET)
    monkeypatch.delenv(HMAC_SECRET_ENV, raising=False)

    with pytest.raises(ConfigError, match=f"{HMAC_SECRET_ENV} is not set"):
        target.resolve_secret()
    assert target.has_secret() is False
    assert config.missing_secret_envs()[HMAC_TARGET] == HMAC_SECRET_ENV


def test_as_dict_never_leaks_a_secret(monkeypatch):
    monkeypatch.setenv(HMAC_SECRET_ENV, HMAC_SECRET)
    config = Config(parse_yaml(CONFIG_YAML))
    dumped = repr(config.as_dict())
    assert HMAC_SECRET not in dumped
    assert HMAC_SECRET_ENV in dumped  # the *name* is fine to show


# --- retry schedule ----------------------------------------------------------
def test_backoff_is_clamped_at_its_last_entry():
    retry = Retry(attempts=5, backoff=[1, 5])
    assert [retry.delay_for(n) for n in range(1, 6)] == [1.0, 5.0, 5.0, 5.0, 5.0]


def test_backoff_rejects_negative_and_non_numeric():
    with pytest.raises(ConfigError, match="non-negative numbers"):
        Retry(backoff=[1, -5])
    with pytest.raises(ConfigError, match="non-negative numbers"):
        Retry(backoff=[1, "soon"])


# --- receiver-level defaults a target inherits --------------------------------
def test_target_inherits_the_receiver_dedup_window(monkeypatch):
    monkeypatch.delenv("WEBHOOK_DEDUP_WINDOW_S", raising=False)
    config = Config(
        {
            "receiver": {"dedup_window_s": 42},
            "targets": [{"id": "t", "url": "http://x.invalid/h"}],
        }
    )
    assert config.target("t").dedup_window_s == 42
    assert config.defaults.dedup_window_s == 42


def test_env_overrides_the_inherited_dedup_window(monkeypatch):
    monkeypatch.setenv("WEBHOOK_DEDUP_WINDOW_S", "7")
    config = Config(
        {
            "receiver": {"dedup_window_s": 42},
            "targets": [{"id": "t", "url": "http://x.invalid/h"}],
        }
    )
    assert config.target("t").dedup_window_s == 7


def test_an_explicit_target_value_still_wins(monkeypatch):
    monkeypatch.setenv("WEBHOOK_DEDUP_WINDOW_S", "7")
    config = Config(
        {"targets": [{"id": "t", "url": "http://x.invalid/h", "dedup_window_s": 900}]}
    )
    assert config.target("t").dedup_window_s == 900


def test_target_inherits_the_http_timeout(monkeypatch):
    monkeypatch.setenv("WEBHOOK_HTTP_TIMEOUT_S", "2.5")
    config = Config({"targets": [{"id": "t", "url": "http://x.invalid/h"}]})
    assert config.target("t").timeout_s == 2.5
    assert config.defaults.timeout_s == 2.5


def test_settings_and_targets_agree_on_the_defaults(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBHOOK_CONFIG", str(write_config(tmp_path)))
    monkeypatch.setenv("WEBHOOK_DEDUP_WINDOW_S", "11")
    monkeypatch.setenv("WEBHOOK_HTTP_TIMEOUT_S", "4")

    settings = Settings()
    assert settings.dedup_window_s == 11
    assert settings.http_timeout_s == 4.0
    # A target that sets neither knob must see exactly what Settings reports.
    inherited = Target({"id": "t", "url": "http://x.invalid/h"}, settings.config.defaults)
    assert inherited.dedup_window_s == settings.dedup_window_s
    assert inherited.timeout_s == settings.http_timeout_s


# --- malformed numbers name the offending key ---------------------------------
@pytest.mark.parametrize(
    "raw, match",
    [
        ({"dedup_window_s": "soon"}, r"dedup_window_s must be a number, got 'soon'"),
        ({"timeout_s": "later"}, r"timeout_s must be a number, got 'later'"),
        ({"retry": {"attempts": "many"}}, r"retry.attempts must be a number, got 'many'"),
        ({"dedup_window_s": True}, r"dedup_window_s must be a number"),
    ],
)
def test_malformed_numeric_config_raises_a_clear_config_error(raw, match):
    target = {"id": "noisy-target", "url": "http://x.invalid/h", **raw}
    with pytest.raises(ConfigError, match=match) as excinfo:
        Target(target)
    # The message has to name the target, or a 12-target config is a guessing game.
    assert "noisy-target" in str(excinfo.value)


def test_receiver_level_junk_is_also_a_config_error(monkeypatch):
    monkeypatch.delenv("WEBHOOK_DEDUP_WINDOW_S", raising=False)
    with pytest.raises(ConfigError, match="receiver.dedup_window_s must be a number"):
        Config({"receiver": {"dedup_window_s": "soon"}})


# --- routes and sources ------------------------------------------------------
def test_route_accept_list_gates_sources():
    config = Config(parse_yaml(CONFIG_YAML))
    assert config.accepts("/alert", "uptime-kuma") is True
    assert config.accepts("/alert", "nagios") is False


def test_global_allow_list_wins_over_the_route():
    config = Config(
        {
            "routes": {"/alert": {"accept": ["uptime-kuma", "beszel"]}},
            "receiver": {"allowed_sources_global": ["uptime-kuma"]},
        }
    )
    assert config.accepts("/alert", "uptime-kuma") is True
    assert config.accepts("/alert", "beszel") is False


# --- env precedence ----------------------------------------------------------
def test_env_overrides_the_receiver_block(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBHOOK_CONFIG", str(write_config(tmp_path)))
    monkeypatch.setenv("WEBHOOK_PORT", "9999")
    monkeypatch.setenv("WEBHOOK_DB_PATH", str(tmp_path / "elsewhere.db"))

    settings = Settings()
    assert settings.port == 9999  # env beats receiver.port: 8092
    assert settings.db_path == tmp_path / "elsewhere.db"
    assert settings.log_level == "WARNING"  # from the file, no env override
    assert settings.config_path == str(tmp_path / "config.yaml")
