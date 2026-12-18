from __future__ import annotations

import copy
import subprocess
import sys
from pathlib import Path

import pytest

import relay

ROOT = Path(__file__).resolve().parents[1]


def base_config(tmp_path: Path) -> dict:
    return {
        "bitcoin_datadir": str(tmp_path / "relay-data"),
        "server": {"host": "127.0.0.1", "port": 8432},
        "relay": {"version": "0.1.0", "max_concurrent": 4},
        "tor": {"enabled": False},
        "log_level": "INFO",
    }


def test_validate_config_accepts_the_example_file():
    cfg = relay.load_config(str(ROOT / "config.example.yaml"))
    assert cfg["bitcoin_datadir"] == "/home/relay/relay-data"
    assert cfg["server"]["port"] == 8432


def test_validate_config_fills_empty_optional_sections(tmp_path):
    cfg = relay.validate_config({"bitcoin_datadir": str(tmp_path), "server": None, "relay": None, "tor": None})
    assert cfg["server"] == {} and cfg["relay"] == {} and cfg["tor"] == {}


def test_validate_config_rejects_a_non_mapping():
    with pytest.raises(relay.ConfigError, match="config must be a mapping"):
        relay.validate_config(["not", "a", "mapping"])
    with pytest.raises(relay.ConfigError, match="config must be a mapping"):
        relay.validate_config(None)


@pytest.mark.parametrize(
    "mutate, needle",
    [
        (lambda c: c.pop("bitcoin_datadir"), "bitcoin_datadir"),
        (lambda c: c.update(bitcoin_datadir="  "), "bitcoin_datadir"),
        (lambda c: c.update(server=8432), "server must be a mapping"),
        (lambda c: c["server"].update(port=0), "server.port"),
        (lambda c: c["server"].update(port=70000), "server.port"),
        (lambda c: c["server"].update(port="8432"), "server.port"),
        (lambda c: c["server"].update(port=True), "server.port"),
        (lambda c: c["server"].update(host=""), "server.host"),
        (lambda c: c["server"].update(host=5), "server.host"),
        (lambda c: c.update(relay=[]), "relay must be a mapping"),
        (lambda c: c["relay"].update(max_concurrent=0), "relay.max_concurrent"),
        (lambda c: c["relay"].update(max_concurrent=-2), "relay.max_concurrent"),
        (lambda c: c["relay"].update(max_concurrent="4"), "relay.max_concurrent"),
        (lambda c: c["relay"].update(max_concurrent=True), "relay.max_concurrent"),
        (lambda c: c["relay"].update(version=3), "relay.version"),
        (lambda c: c.update(tor="yes"), "tor must be a mapping"),
        (lambda c: c["tor"].update(enabled="true"), "tor.enabled"),
        (lambda c: c["tor"].update(hidden_service_port=0), "tor.hidden_service_port"),
        (lambda c: c["tor"].update(hidden_service_dir=""), "tor.hidden_service_dir"),
        (lambda c: c.update(log_level="LOUD"), "log_level"),
        (lambda c: c.update(log_level=10), "log_level"),
    ],
)
def test_validate_config_names_the_bad_key(tmp_path, mutate, needle):
    cfg = base_config(tmp_path)
    mutate(cfg)
    with pytest.raises(relay.ConfigError) as excinfo:
        relay.validate_config(cfg)
    assert needle in str(excinfo.value)


def test_load_config_reports_missing_and_broken_files_without_exiting(tmp_path):
    with pytest.raises(relay.ConfigError, match="cannot read"):
        relay.load_config(str(tmp_path / "nope.yaml"))

    broken = tmp_path / "broken.yaml"
    broken.write_text("bitcoin_datadir: [unclosed\n")
    with pytest.raises(relay.ConfigError, match="not valid YAML"):
        relay.load_config(str(broken))

    empty = tmp_path / "empty.yaml"
    empty.write_text("")
    with pytest.raises(relay.ConfigError, match="config must be a mapping"):
        relay.load_config(str(empty))


def run_cli(*args, cwd=None):
    return subprocess.run(
        [sys.executable, str(ROOT / "relay.py"), *args],
        cwd=str(cwd or ROOT),
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_cli_version_and_port_validation(tmp_path):
    version = run_cli("--version", cwd=tmp_path)
    assert version.returncode == 0
    assert "Pocket Node Relay" in version.stdout

    bad_port = run_cli("--port", "0", cwd=tmp_path)
    assert bad_port.returncode == 2
    assert "--port" in bad_port.stderr and "1-65535" in bad_port.stderr


def test_cli_check_config_reports_ok_and_missing_datadir(tmp_path):
    datadir = tmp_path / "relay-data"
    datadir.mkdir()
    cfg_path = tmp_path / "custom.yaml"
    cfg_path.write_text(
        f"bitcoin_datadir: {datadir}\nserver:\n  host: 127.0.0.1\n  port: 8432\n"
        "relay:\n  max_concurrent: 4\ntor:\n  enabled: false\nlog_level: INFO\n"
    )

    ok = run_cli("--check-config", "-c", str(cfg_path), cwd=tmp_path)
    assert ok.returncode == 0, ok.stderr
    assert f"Config OK: {cfg_path}" in ok.stdout

    cfg_path.write_text(f"bitcoin_datadir: {tmp_path / 'missing'}\n")
    bad = run_cli("--check-config", "-c", str(cfg_path), cwd=tmp_path)
    assert bad.returncode == 1
    assert "does not exist" in bad.stderr

    cfg_path.write_text(f"bitcoin_datadir: {datadir}\nserver:\n  port: 70000\n")
    bad_cfg = run_cli("--check-config", "-c", str(cfg_path), cwd=tmp_path)
    assert bad_cfg.returncode == 1
    assert "Config error" in bad_cfg.stderr and "server.port" in bad_cfg.stderr
