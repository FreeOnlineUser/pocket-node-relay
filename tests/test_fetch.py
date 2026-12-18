from __future__ import annotations

import fcntl
import os

import pytest

import fetch


def test_bitcoind_holds_detects_a_held_flock(tmp_path):
    """Bitcoin Core locks <datadir>/.lock with flock(2); the probe must see that."""
    lock = tmp_path / ".lock"
    lock.write_bytes(b"")

    assert fetch.bitcoind_holds(tmp_path) is False

    fd = os.open(lock, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert fetch.bitcoind_holds(tmp_path) is True
    finally:
        os.close(fd)

    assert fetch.bitcoind_holds(tmp_path) is False


def test_bitcoind_holds_without_a_lock_file(tmp_path):
    assert fetch.bitcoind_holds(tmp_path) is False


import hashlib

from support import PhoneStub


def test_download_one_keeps_the_file_when_mtime_cannot_be_set(tmp_path):
    content = b"chainstate current"
    stub = PhoneStub({"chainstate/CURRENT": content}, "ABCDEFGHJKLMNPQR").start()
    try:
        dest = tmp_path / "chainstate" / "CURRENT"
        tracker = fetch.ProgressTracker(1, len(content))
        ok = fetch.download_one(
            "127.0.0.1", stub.port, "chainstate/CURRENT", dest, len(content), tracker,
            file_mtime=10**30, sha256=hashlib.sha256(content).hexdigest(),
        )
        assert ok is True
        assert dest.read_bytes() == content
        assert tracker.failed == []
    finally:
        stub.stop()


import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KEY = "ABCDEFGHJKLMNPQR"


def entry(path: str, size: int = 4, **extra) -> dict:
    return {"path": path, "size": size, "sha256": "a" * 64, **extra}


def valid_files() -> list[dict]:
    return [
        entry("chainstate/CURRENT", 4),
        entry("chainstate/MANIFEST-000001", 5),
        entry("blocks/index/CURRENT", 4),
    ]


def test_manifest_problem_accepts_a_minimal_valid_list():
    assert fetch.manifest_problem(valid_files()) is None
    files = valid_files()
    files[0]["lastModified"] = 1730000000123
    assert fetch.manifest_problem(files) is None


@pytest.mark.parametrize(
    "files, needle",
    [
        ("not a list", "not a list"),
        (None, "not a list"),
        (["not an object"], "not an object"),
        ([entry("../escape", 4)], "unexpected path"),
        ([entry("/abs", 4)], "unexpected path"),
        ([entry("chainstate/CURRENT", True)], "bad size"),
        ([entry("chainstate/CURRENT", 1.5)], "bad size"),
        ([entry("chainstate/CURRENT", -1)], "bad size"),
        ([entry("chainstate/CURRENT", (1 << 30) + 1)], "bad size"),
        ([entry("chainstate/CURRENT", 4, lastModified="yesterday")], "bad lastModified"),
        ([entry("chainstate/CURRENT", 4, lastModified=float("nan"))], "bad lastModified"),
        ([entry("chainstate/CURRENT", 4, lastModified=-5)], "bad lastModified"),
        ([entry("chainstate/CURRENT", 4, lastModified=True)], "bad lastModified"),
        (valid_files() + [entry("chainstate/CURRENT", 4)], "listed twice"),
        (valid_files() + [entry("chainstate\\CURRENT", 4)], "listed twice"),
        ([entry("chainstate/MANIFEST-000001", 5), entry("blocks/index/CURRENT", 4)], "no chainstate/CURRENT"),
        ([entry("chainstate/CURRENT", 4), entry("chainstate/MANIFEST-000001", 5)], "no blocks/index/CURRENT"),
        ([entry("chainstate/CURRENT", 4), entry("blocks/index/CURRENT", 4)], "no chainstate manifest"),
    ],
)
def test_manifest_problem_refuses_bad_lists(files, needle):
    problem = fetch.manifest_problem(files)
    assert problem is not None and needle in problem


def test_manifest_problem_caps_count_and_total(monkeypatch):
    monkeypatch.setattr(fetch, "MAX_FILES", 2)
    assert "too many files" in fetch.manifest_problem(valid_files())

    monkeypatch.setattr(fetch, "MAX_FILES", 100)
    monkeypatch.setattr(fetch, "MAX_TOTAL_BYTES", 5)
    assert "total size too large" in fetch.manifest_problem(valid_files())


@pytest.mark.parametrize(
    "manifest, needle",
    [
        (None, "not an object"),
        ([], "not an object"),
        ({}, "no file list"),
        ({"files": {}, "totalSize": 0}, "no file list"),
        ({"files": []}, "totalSize"),
        ({"files": [], "totalSize": -1}, "totalSize"),
        ({"files": [], "totalSize": "12"}, "totalSize"),
        ({"files": [], "totalSize": True}, "totalSize"),
        ({"files": [42], "totalSize": 0}, "not an object"),
        ({"files": [entry("chainstate/CURRENT", 4, sha256="xyz")], "totalSize": 4}, "without a hash"),
        ({"files": [{"path": "chainstate/CURRENT", "size": 4}], "totalSize": 4}, "without a hash"),
        ({"files": [entry("chainstate/CURRENT", 4, sha256="A" * 64)], "totalSize": 4}, "without a hash"),
    ],
)
def test_manifest_shape_problem_refuses_bad_envelopes(manifest, needle):
    problem = fetch.manifest_shape_problem(manifest)
    assert problem is not None and needle in problem


def test_manifest_shape_problem_accepts_valid_manifest():
    assert fetch.manifest_shape_problem({"files": valid_files(), "totalSize": 13}) is None


def test_info_problem_validates_reply_fields():
    good = {"version": "0.1.0", "chainHeight": 800000, "activeTransfers": 0,
            "maxConcurrent": 4, "hasFilters": True}
    assert fetch.info_problem(good) is None
    assert fetch.info_problem({}) == "missing or invalid version"
    assert fetch.info_problem({**good, "version": 1}) == "missing or invalid version"
    assert "chainHeight" in fetch.info_problem({**good, "chainHeight": "high"})
    assert "chainHeight" in fetch.info_problem({**good, "chainHeight": -1})
    assert "activeTransfers" in fetch.info_problem({k: v for k, v in good.items() if k != "activeTransfers"})
    assert "maxConcurrent" in fetch.info_problem({**good, "maxConcurrent": True})
    assert fetch.info_problem({**good, "hasFilters": "yes"}) == "invalid hasFilters"
    assert fetch.info_problem([]) == "/info reply is not an object"


def test_public_peer_limits_drops_ceilings_bad_values_and_non_nodes():
    n1 = "02" + "a" * 64
    n2 = "03" + "b" * 64
    limits = {
        n1: 100,
        n1 + "_floor": True,
        n2: 50,
        n2 + "_ceiling": True,
        "notanode": 10,
        "02" + "c" * 64: 0,
        "02" + "d" * 64: -5,
        "02" + "e" * 64: float("nan"),
        "02" + "f" * 64: float("inf"),
        "03" + "0" * 64: True,
        "03" + "1" * 64: "100",
        "03" + "2" * 64: 77.9,
    }
    assert fetch.public_peer_limits(limits) == {
        n1: 100, n1 + "_floor": True,
        "03" + "2" * 64: 77, "03" + "2" * 64 + "_floor": False,
    }


def _write_cfg(path: Path, datadir: Path) -> Path:
    path.write_text(json.dumps({"bitcoin_datadir": str(datadir),
                                "server": {"host": "127.0.0.1", "port": 8432},
                                "relay": {"max_concurrent": 4}, "tor": {"enabled": False}}))
    return path


def run_fetch_cli(*args, cwd):
    return subprocess.run(
        [sys.executable, str(ROOT / "fetch.py"), *args],
        cwd=str(cwd), capture_output=True, text=True, timeout=60,
    )


def test_fetch_cli_version_and_argument_validation(tmp_path):
    version = run_fetch_cli("--version", cwd=tmp_path)
    assert version.returncode == 0 and "Pocket Node Relay fetch" in version.stdout

    bad_parallel = run_fetch_cli("127.0.0.1", "--parallel", "0", "--key", KEY, cwd=tmp_path)
    assert bad_parallel.returncode == 2
    assert "parallel downloads must be >= 1" in bad_parallel.stderr

    bad_port = run_fetch_cli("127.0.0.1", "--port", "70000", "--key", KEY, cwd=tmp_path)
    assert bad_port.returncode == 2
    assert "--port" in bad_port.stderr and "1-65535" in bad_port.stderr

    bad_key = run_fetch_cli("127.0.0.1", "-c", str(_write_cfg(tmp_path / "c.yaml", tmp_path / "d")),
                            "--key", "short", cwd=tmp_path)
    assert bad_key.returncode == 1
    assert "--key must be the 16-character code" in bad_key.stdout

    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text("server:\n  port: 8432\n")
    res = run_fetch_cli("127.0.0.1", "-c", str(bad_cfg), "--key", KEY, cwd=tmp_path)
    assert res.returncode == 1
    assert "Config error: bitcoin_datadir" in res.stdout and "Traceback" not in res.stdout

    broken = tmp_path / "broken.yaml"
    broken.write_text("bitcoin_datadir: [unclosed\n")
    res = run_fetch_cli("127.0.0.1", "-c", str(broken), "--key", KEY, cwd=tmp_path)
    assert res.returncode == 1
    assert "not valid YAML" in res.stdout and "Traceback" not in res.stdout


FILES = {
    "chainstate/CURRENT": b"MANIFEST-000001\n",
    "chainstate/MANIFEST-000001": b"manifest bytes",
    "chainstate/000001.ldb": b"ldb" * 100,
    "blocks/index/CURRENT": b"MANIFEST-000002\n",
    "blocks/index/000002.ldb": b"index" * 20,
    "blocks/blk00000.dat": b"block" * 50,
    "fee_estimates.dat": b"fees",
    "indexes/blockfilter/basic/000000.fltr": b"filter",
}


def _copied_fetch_tools(tmp_path: Path) -> Path:
    """Run fetch.py from a copy so its state files stay inside tmp_path."""
    tools = tmp_path / "tools"
    tools.mkdir()
    for name in ("fetch.py", "share_auth.py"):
        shutil.copy2(ROOT / name, tools / name)
    return tools


def test_fetch_end_to_end_swaps_generations_and_writes_state_beside_scripts(tmp_path):
    tools = _copied_fetch_tools(tmp_path)
    data_dir = tmp_path / "relay-data"
    cfg = _write_cfg(tmp_path / "config.yaml", data_dir)
    cwd = tmp_path / "somewhere-else"
    cwd.mkdir()
    stub = PhoneStub(dict(FILES), KEY).start()
    try:
        cmd = [sys.executable, str(tools / "fetch.py"), "127.0.0.1",
               "--port", str(stub.port), "-c", str(cfg), "--key", KEY, "-j", "2"]
        first = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=60)
        assert first.returncode == 0, first.stdout + first.stderr
        assert "Download complete" in first.stdout

        link = data_dir / "current"
        assert link.is_symlink() and link.readlink().name.startswith("gen-")
        first_gen = link.resolve()
        for rel, body in FILES.items():
            assert (first_gen / rel).read_bytes() == body
        assert (data_dir / "chain_height.json").exists() is False  # state is beside the script
        state = json.loads((tools / "chain_height.json").read_text())
        assert state["chainHeight"] == 800000 and state["fetchedAt"]
        assert not (cwd / "chain_height.json").exists()
        assert not (data_dir / ".current.tmp").exists()

        second = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=60)
        assert second.returncode == 0, second.stdout + second.stderr
        assert "Reusing" in second.stdout
        second_gen = (data_dir / "current").resolve()
        assert second_gen != first_gen
        assert not first_gen.exists()
        assert [p.name for p in data_dir.iterdir() if p.name.startswith("gen-")] == [second_gen.name]
        for rel, body in FILES.items():
            assert (second_gen / rel).read_bytes() == body
    finally:
        stub.stop()


def test_fetch_failure_leaves_the_served_copy_untouched(tmp_path):
    tools = _copied_fetch_tools(tmp_path)
    data_dir = tmp_path / "relay-data"
    cfg = _write_cfg(tmp_path / "config.yaml", data_dir)
    good = PhoneStub(dict(FILES), KEY).start()
    try:
        cmd = [sys.executable, str(tools / "fetch.py"), "127.0.0.1",
               "--port", str(good.port), "-c", str(cfg), "--key", KEY]
        first = subprocess.run(cmd, cwd=str(tmp_path), capture_output=True, text=True, timeout=60)
        assert first.returncode == 0, first.stdout + first.stderr
        served = (data_dir / "current").resolve()

        bad_files = dict(FILES)
        bad_files["chainstate/000001.ldb"] = b"different bytes"
        bad_manifest = {
            "files": [
                {"path": p, "size": len(b), "sha256": ("0" * 64 if p == "chainstate/000001.ldb"
                                                       else hashlib.sha256(b).hexdigest())}
                for p, b in FILES.items()
            ],
            "totalSize": sum(len(b) for b in FILES.values()),
        }
        bad = PhoneStub(bad_files, KEY, manifest=bad_manifest).start()
        try:
            cmd_bad = [sys.executable, str(tools / "fetch.py"), "127.0.0.1",
                       "--port", str(bad.port), "-c", str(cfg), "--key", KEY]
            failed = subprocess.run(cmd_bad, cwd=str(tmp_path), capture_output=True, text=True, timeout=60)
        finally:
            bad.stop()
        assert failed.returncode == 1
        assert "failed" in failed.stdout
        assert (data_dir / "current").resolve() == served
        for rel, body in FILES.items():
            assert (served / rel).read_bytes() == body
        assert [p.name for p in data_dir.iterdir() if p.name.startswith("gen-")] == [served.name]
    finally:
        good.stop()


def test_fetch_dry_run_validates_without_touching_disk(tmp_path):
    tools = _copied_fetch_tools(tmp_path)
    data_dir = tmp_path / "relay-data"
    cfg = _write_cfg(tmp_path / "config.yaml", data_dir)
    stub = PhoneStub(dict(FILES), KEY).start()
    try:
        res = subprocess.run(
            [sys.executable, str(tools / "fetch.py"), "127.0.0.1",
             "--port", str(stub.port), "-c", str(cfg), "--key", KEY, "--dry-run"],
            cwd=str(tmp_path), capture_output=True, text=True, timeout=60,
        )
        assert res.returncode == 0, res.stdout + res.stderr
        assert "Dry run" in res.stdout and f"{len(FILES)} files" in res.stdout
        assert "Download complete" not in res.stdout
        assert not data_dir.exists()
        assert not (tools / "chain_height.json").exists()
    finally:
        stub.stop()

    bad = PhoneStub({}, KEY, manifest={"files": [], "totalSize": 0}).start()
    try:
        res = subprocess.run(
            [sys.executable, str(tools / "fetch.py"), "127.0.0.1",
             "--port", str(bad.port), "-c", str(cfg), "--key", KEY, "--dry-run"],
            cwd=str(tmp_path), capture_output=True, text=True, timeout=60,
        )
        assert res.returncode == 1
        assert "not valid" in res.stdout and "no chainstate/CURRENT" in res.stdout
        assert not data_dir.exists()
    finally:
        bad.stop()
