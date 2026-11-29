import json
from pathlib import Path

import pytest

import http_status_mapper.cli as cli
from http_status_mapper.cli import build_parser
from http_status_mapper.config import load_toml_config
from http_status_mapper.policy import expected_status_for_url


def test_profiles_and_toml_precedence_are_resolved_with_cli_overrides(tmp_path, capsys) -> None:
    config_path = tmp_path / "mapper.toml"
    config_path.write_text(
        '[scan]\nprofile = "gentle"\ntimeout = 9\nmethod = "HEAD"\n'
        '[scope]\nallow_hosts = ["*.example.test"]\n'
        '[status_policy]\ndefault = ["200-299"]\n'
        '[[status_policy.rules]]\nhost = "api.example.test"\npath = "/health*"\n'
        'statuses = ["200", "204"]\n',
        encoding="utf-8",
    )

    code = cli.main(["--config", str(config_path), "--timeout", "3", "--show-config"])

    captured = capsys.readouterr()
    settings = json.loads(captured.out)
    assert code == 0
    assert settings["profile"] == "gentle"
    assert settings["concurrency"] == 2
    assert settings["timeout_seconds"] == 3.0
    assert settings["method"] == "HEAD"
    assert settings["scope"]["allow_hosts"] == ["*.example.test"]
    assert settings["status_rules"] == [
        {"host": "api.example.test", "path": "/health*", "statuses": ["200", "204"]}
    ]


def test_show_config_redacts_header_proxy_and_webhook_secrets(tmp_path, capsys) -> None:
    config_path = tmp_path / "private.toml"
    config_path.write_text(
        '[scan]\nheaders = ["Authorization: token-value"]\n'
        'proxy = "http://user:proxy-password@localhost:8080"\n'
        '[notifications]\nwebhook = "https://hooks.example.test/?token=webhook-secret"\n'
        '[reports]\nproject_label = "token=label-secret"\n',
        encoding="utf-8",
    )

    code = cli.main(["--config", str(config_path), "--show-config"])

    output = capsys.readouterr().out
    assert code == 0
    assert "Authorization" in output
    assert "[REDACTED]" in output
    for secret in ("token-value", "proxy-password", "webhook-secret", "user:", "label-secret"):
        assert secret not in output
    assert '"proxy_configured": true' in output
    assert '"webhook_configured": true' in output


def test_invalid_toml_setting_has_actionable_error(tmp_path) -> None:
    config_path = tmp_path / "bad.toml"
    config_path.write_text("[scan]\nconcurreny = 8\n", encoding="utf-8")

    with pytest.raises(SystemExit) as error:
        cli.main(["--config", str(config_path), "--show-config"])

    assert error.value.code == 2


def test_expected_status_rule_precedence_prefers_host_and_path() -> None:
    parser = build_parser()
    args = parser.parse_args(["--url", "https://example.test/"])
    cli._apply_cli_config(args, parser, ["--url", "https://example.test/"])
    rules = (
        cli.StatusRule(host="*.example.test", statuses=("200-299",)),
        cli.StatusRule(host="api.example.test", path="/health*", statuses=("204",)),
    )

    assert (
        expected_status_for_url("https://api.example.test/healthz", 204, ("200-299",), rules)
        is True
    )
    assert (
        expected_status_for_url("https://api.example.test/healthz", 200, ("200-299",), rules)
        is False
    )
    assert expected_status_for_url("https://web.example.test/", 200, ("200-299",), rules) is True


def test_bundled_toml_example_loads_and_show_config_reports_effective_values(capsys) -> None:
    config_path = Path(__file__).resolve().parents[1] / "examples" / "mapper.toml"
    values = load_toml_config(config_path)
    assert values["profile"] == "gentle"
    assert values["allow_host"] == ["*.example.test"]
    assert values["status_rules"][0]["statuses"] == ["200", "204"]

    result = cli.main(["--config", str(config_path), "--show-config"])

    settings = json.loads(capsys.readouterr().out)
    assert result == 0
    assert settings["precedence"].startswith("command line > TOML config")
    assert settings["concurrency"] == 2
    assert settings["timeout_seconds"] == 12.0
    assert settings["outputs"]["jsonl"] is True
    assert settings["check_cert_expiry"] is False
    assert settings["status_rules"][0]["host"] == "api.example.test"
