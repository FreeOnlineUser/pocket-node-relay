from __future__ import annotations

import json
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


# --- /fetch request parsing and helpers -------------------------------------

import io

import share_auth


class Headers(dict):
    """Minimal email.message.Message-like lookup for read_request_body."""


@pytest.mark.parametrize(
    "body, expected",
    [
        (
            {"key": "abcd-efgh-jklm-npqr", "host": "192.168.1.42"},
            {"key": "ABCDEFGHJKLMNPQR", "host": "192.168.1.42", "port": 8432, "no_filters": False},
        ),
        (
            {"key": "ABCD EFGH JKLM NPQR", "host": " phone.lan ", "port": 9000, "noFilters": True},
            {"key": "ABCDEFGHJKLMNPQR", "host": "phone.lan", "port": 9000, "no_filters": True},
        ),
    ],
)
def test_parse_fetch_request_accepts_valid_bodies(body, expected):
    params, error = relay.parse_fetch_request(body)
    assert error is None
    assert params == expected


@pytest.mark.parametrize(
    "body, needle",
    [
        (["not", "an", "object"], "object"),
        (None, "object"),
        ({}, "key"),
        ({"key": "short", "host": "192.168.1.42"}, "key"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": 5}, "host"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": "--clean"}, "host"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": "-c"}, "host"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": "a b"}, "host"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": "http://192.168.1.42"}, "host"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": "192.168.1.42/evil"}, "host"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": "999.1.1.1"}, "host"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": "a..b"}, "host"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": "fe80::1"}, "host"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": "192.168.1.42", "port": 0}, "port"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": "192.168.1.42", "port": 70000}, "port"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": "192.168.1.42", "port": "8432"}, "port"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": "192.168.1.42", "port": True}, "port"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": "192.168.1.42", "noFilters": "false"}, "noFilters"),
        ({"key": "ABCDEFGHJKLMNPQR", "host": "192.168.1.42", "noFilters": 1}, "noFilters"),
    ],
)
def test_parse_fetch_request_rejects_bad_fields(body, needle):
    params, error = relay.parse_fetch_request(body)
    assert params is None
    assert error is not None and needle in error


def test_read_request_body_bounds_and_validates_content_length():
    body, status, error = relay.read_request_body(Headers(), io.BytesIO(b"ignored"))
    assert (body, error) == (b"", None)

    body, status, error = relay.read_request_body(Headers({"Content-Length": "5"}), io.BytesIO(b"hello"))
    assert (body, status, error) == (b"hello", 200, None)

    for bad in ("abc", "-1", "1.5", "1e3", ""):
        body, status, error = relay.read_request_body(Headers({"Content-Length": bad}), io.BytesIO(b"x"))
        assert body is None and status == 400 and "Content-Length" in error

    stream = io.BytesIO(b"x" * 100)
    body, status, error = relay.read_request_body(
        Headers({"Content-Length": str(relay.MAX_FETCH_BODY + 1)}), stream
    )
    assert body is None and status == 413 and stream.tell() == 0

    body, status, error = relay.read_request_body(Headers({"Content-Length": "10"}), io.BytesIO(b"short"))
    assert body is None and status == 400 and "shorter" in error


def test_build_fetch_command_uses_the_loaded_config_path(tmp_path):
    cfg = tmp_path / "my relay.yaml"
    cmd = relay.build_fetch_command(
        host="192.168.1.42", port=9000, key="ABCDEFGHJKLMNPQR",
        no_filters=True, config_path=cfg,
    )
    assert cmd[0] == sys.executable
    assert cmd[1] == "-u"
    assert Path(cmd[2]).is_absolute() and Path(cmd[2]).parent == ROOT
    assert cmd[3] == "192.168.1.42"
    assert "--port" in cmd and cmd[cmd.index("--port") + 1] == "9000"
    assert "-c" in cmd and cmd[cmd.index("-c") + 1] == str(cfg.resolve())
    assert "--key" in cmd and cmd[cmd.index("--key") + 1] == "ABCDEFGHJKLMNPQR"
    assert cmd[-1] == "--no-filters"

    plain = relay.build_fetch_command(
        host="192.168.1.42", port=8432, key="ABCDEFGHJKLMNPQR",
        no_filters=False, config_path=None,
    )
    assert "--no-filters" not in plain
    assert plain[plain.index("-c") + 1] == "config.yaml"


@pytest.mark.parametrize(
    "line, expected",
    [
        (" 42%  3.2 GB/26.0 GB  5.1 MB/s  [12/300]  blk00000.dat 7%", (42, "42%  3.2 GB/26.0 GB  5.1 MB/s  [12/300]  blk00000.dat 7%")),
        ("\r  0%  0 B/1.2 MB  0 KB/s  [0/3]  x        ", (0, "0%  0 B/1.2 MB  0 KB/s  [0/3]  x")),
        ("100%  26.0 GB/26.0 GB  [300/300]  done", (100, "100%  26.0 GB/26.0 GB  [300/300]  done")),
        (" 42% 3.2 GB/26.0 GB [12/300] " + "x" * 200, (42, None)),
    ],
)
def test_parse_progress_line(line, expected):
    parsed = relay.parse_progress_line(line)
    assert parsed is not None
    pct, text = parsed
    assert pct == expected[0]
    if expected[1] is None:
        assert len(text) == 120
    else:
        assert text == expected[1]


@pytest.mark.parametrize(
    "line",
    [
        "",
        "Finished in 12s",
        " 42% foo",
        " 42% 3.2 GB/26.0 GB",
        "142%  26.0 GB/26.0 GB  [300/300]",
        "no percent [1/2]",
    ],
)
def test_parse_progress_line_ignores_non_progress(line):
    assert relay.parse_progress_line(line) is None


# --- state files and LAN address --------------------------------------------

import ipaddress


def test_pick_lan_ip_filters_and_prefers_private():
    assert relay.pick_lan_ip(["127.0.0.1", "169.254.1.1", "0.0.0.0", "fe80::1", "192.168.1.5"]) == "192.168.1.5"
    assert relay.pick_lan_ip(["8.8.8.8", "10.0.0.7"]) == "10.0.0.7"
    assert relay.pick_lan_ip(["not-an-ip", "10.1.2.3"]) == "10.1.2.3"
    assert relay.pick_lan_ip(["8.8.8.8"]) == "8.8.8.8"
    assert relay.pick_lan_ip([]) is None
    assert relay.pick_lan_ip(["127.0.0.1", "::1"]) is None


def test_detect_lan_ip_returns_a_local_ipv4_or_none():
    ip = relay.detect_lan_ip()
    assert ip is None or ipaddress.IPv4Address(ip).is_loopback is False


def test_get_chain_height_reads_state_beside_the_program_not_the_cwd(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    other_cwd = tmp_path / "elsewhere"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)
    monkeypatch.setattr(relay, "BASE_DIR", state_dir)

    bitcoin_dir = tmp_path / "data"
    bitcoin_dir.mkdir()
    assert relay.get_chain_height(bitcoin_dir) == 0

    (state_dir / "chain_height.json").write_text(json.dumps({"chainHeight": 812345}))
    assert relay.get_chain_height(bitcoin_dir) == 812345

    # A stale file in the caller's cwd is ignored.
    (other_cwd / "chain_height.json").write_text(json.dumps({"chainHeight": 111}))
    assert relay.get_chain_height(bitcoin_dir) == 812345


def test_get_chain_height_falls_back_to_debug_log(tmp_path, monkeypatch):
    monkeypatch.setattr(relay, "BASE_DIR", tmp_path)
    data = tmp_path / "data"
    data.mkdir()
    (data / "debug.log").write_text("noise\nUpdateTip: new best=00 height=800123 version=0x200000\n")
    assert relay.get_chain_height(data) == 800123


# --- HTTP endpoints against a live test server ------------------------------

import http.client
import threading
import urllib.error
import urllib.request
from types import SimpleNamespace

import share_auth


def _http(url, method="GET", headers=None, body=None):
    req = urllib.request.Request(url, method=method, headers=headers or {}, data=body)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


@pytest.fixture
def relay_server(tmp_path, monkeypatch):
    data_dir = tmp_path / "bitcoin"
    (data_dir / "chainstate").mkdir(parents=True)
    (data_dir / "blocks" / "index").mkdir(parents=True)
    (data_dir / "chainstate" / "CURRENT").write_bytes(b"MANIFEST-000001\n")
    (data_dir / "chainstate" / "MANIFEST-000001").write_bytes(b"manifest bytes")
    (data_dir / "chainstate" / "000001.ldb").write_bytes(b"ldb bytes")
    (data_dir / "blocks" / "index" / "CURRENT").write_bytes(b"MANIFEST-000002\n")
    (data_dir / "blocks" / "blk00000.dat").write_bytes(b"block bytes")
    (data_dir / "fee_estimates.dat").write_bytes(b"fees")

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "chain_height.json").write_text(json.dumps(
        {"chainHeight": 812345, "version": "0.1.0", "fetchedAt": "2026-12-18T10:00:00"}
    ))
    (state_dir / "peer_limits.json").write_text(json.dumps({
        "02" + "a" * 64: 100,
        "02" + "a" * 64 + "_floor": True,
        "03" + "b" * 64: 500,
        "03" + "b" * 64 + "_ceiling": True,
    }))
    monkeypatch.setattr(relay, "BASE_DIR", state_dir)

    cfg = {
        "bitcoin_datadir": str(data_dir),
        "server": {"host": "127.0.0.1", "port": 0},
        "relay": {"version": "9.9", "max_concurrent": 4},
        "tor": {"enabled": False},
        "log_level": "INFO",
    }
    server = relay.RelayHTTPServer(
        ("127.0.0.1", 0), relay.RelayHandler, relay_config=cfg,
        config_path=tmp_path / "config.yaml", state_dir=state_dir,
    )
    server.onion_address = "relayexample.onion"
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    ns = SimpleNamespace(
        server=server, data_dir=data_dir, state_dir=state_dir,
        base=f"http://127.0.0.1:{server.server_address[1]}",
    )
    try:
        yield ns
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_root_and_info_endpoints(relay_server):
    status, headers, body = _http(relay_server.base + "/")
    assert status == 200
    assert b"Pocket Node Relay" in body
    assert headers.get("Content-Type") == "text/html"

    status, _, body = _http(relay_server.base + "/info")
    assert status == 200
    info = json.loads(body)
    assert info == {
        "version": "9.9",
        "chainHeight": 812345,
        "hasFilters": False,
        "maxConcurrent": 4,
        "activeTransfers": 0,
    }


def test_manifest_is_signed_and_every_entry_has_its_sha256(relay_server):
    status, headers, body = _http(relay_server.base + "/manifest")
    assert status == 200
    sig = headers.get(share_auth.MAC_HEADER)
    assert sig == share_auth.mac(relay_server.server.share_code, body)

    manifest = json.loads(body)
    by_path = {e["path"]: e for e in manifest["files"]}
    assert set(by_path) == {
        "chainstate/CURRENT", "chainstate/MANIFEST-000001", "chainstate/000001.ldb",
        "blocks/index/CURRENT", "blocks/blk00000.dat", "fee_estimates.dat",
    }
    assert manifest["totalSize"] == sum(e["size"] for e in manifest["files"])
    for entry in manifest["files"]:
        assert (relay_server.data_dir / entry["path"]).stat().st_size == entry["size"]
        assert entry["sha256"] == share_auth.sha256_file(relay_server.data_dir / entry["path"])


def test_file_endpoint_serves_allowed_files_and_refuses_traversal(relay_server):
    status, _, body = _http(relay_server.base + "/file/chainstate/CURRENT")
    assert (status, body) == (200, b"MANIFEST-000001\n")

    status, _, body = _http(relay_server.base + "/file/fee_estimates.dat")
    assert (status, body) == (200, b"fees")

    for path in ("/file/other.txt", "/file/chainstate/../secret", "/file/../secret",
                 "/file/chainstate/..%2f..%2fsecret", "/file/chainstate/"):
        status, _, body = _http(relay_server.base + path)
        assert status in (403, 404), (path, status, body)

    # A symlink inside the served directory must not escape it.
    outside = relay_server.data_dir.parent / "secret.txt"
    outside.write_text("top secret")
    (relay_server.data_dir / "chainstate" / "escape").symlink_to(outside)
    status, _, body = _http(relay_server.base + "/file/chainstate/escape")
    assert status == 403 and b"top secret" not in body


def test_peer_limits_are_signed_and_filtered(relay_server):
    status, headers, body = _http(relay_server.base + "/peer-limits")
    assert status == 200
    assert headers.get(share_auth.MAC_HEADER) == share_auth.mac(relay_server.server.share_code, body)
    assert json.loads(body) == {"02" + "a" * 64: 100, "02" + "a" * 64 + "_floor": True}


def test_status_omits_lan_for_loopback_and_reports_fetch_state(relay_server):
    relay_server.server.fetch_status = {"state": "running", "progress": "42%", "percent": 42}
    status, _, body = _http(relay_server.base + "/status")
    assert status == 200
    data = json.loads(body)
    assert data["lanAddress"] == ""
    assert data["onionAddress"] == "relayexample.onion"
    assert data["lastFetched"] == "2026-12-18T10:00:00"
    assert data["fileCount"] == 6
    assert data["fetchState"] == "running" and data["fetchPercent"] == 42
    assert data["fetchProgress"] == "42%"


def test_unknown_route_and_fetch_from_loopback_refused(relay_server):
    status, _, body = _http(relay_server.base + "/nope")
    assert status == 404 and b"Not found" in body

    status, _, body = _http(
        relay_server.base + "/fetch", method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer whatever"},
        body=b"{}",
    )
    assert status == 403
    assert "local network" in json.loads(body)["error"]


def test_record_fetch_output_updates_running_status_only():
    handler = SimpleNamespace(
        server=SimpleNamespace(fetch_status={"state": "running", "progress": "Connecting...", "percent": 0},
                               fetch_lock=threading.Lock())
    )
    relay.RelayHandler._record_fetch_output(handler, " 42%  3.2 GB/26.0 GB  5.1 MB/s  [12/300]  blk.dat 7%")
    assert handler.server.fetch_status["percent"] == 42
    assert handler.server.fetch_status["state"] == "running"
    assert "42%" in handler.server.fetch_status["progress"]

    handler.server.fetch_status = {"state": "done", "progress": "Complete", "percent": 100}
    relay.RelayHandler._record_fetch_output(handler, " 90%  1 GB/2 GB  [1/2]  x")
    assert handler.server.fetch_status == {"state": "done", "progress": "Complete", "percent": 100}
