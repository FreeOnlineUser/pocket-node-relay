from __future__ import annotations

import hashlib
import json
import os
import stat

import pytest

import share_auth


def test_new_code_and_display_code():
    code = share_auth.new_code()
    assert len(code) == share_auth.CODE_LENGTH
    assert all(ch in share_auth.ALPHABET for ch in code)
    assert share_auth.display_code(code) == "-".join(code[i:i + 4] for i in range(0, 16, 4))


@pytest.mark.parametrize(
    "value, expected",
    [
        ("ABCD-EFGH-JKLM-NPQR", "ABCDEFGHJKLMNPQR"),
        (" abcd efgh jklm npqr ", "ABCDEFGHJKLMNPQR"),
        ("ABCD_EFGH_JKLM_NPQR", "ABCDEFGHJKLMNPQR"),
        ("ABCD-EFGH-JKLM-NPQ", None),
        ("ABCD-EFGH-JKLM-NPQ1", None),
        ("", None),
        (None, None),
        (123, None),
    ],
)
def test_normalize_code(value, expected):
    assert share_auth.normalize_code(value) == expected


def test_mac_verify_roundtrip_and_rejections():
    key = "ABCDEFGHJKLMNPQR"
    body = b'{"files": []}'
    sig = share_auth.mac(key, body)
    assert share_auth.verify(key, body, sig) is True
    assert share_auth.verify(key, body, sig.upper()) is True
    assert share_auth.verify(key, body + b" ", sig) is False
    assert share_auth.verify("BBCDEFGHJKLMNPQR", body, sig) is False
    assert share_auth.verify(key, body, None) is False
    assert share_auth.verify(key, body, "") is False


def test_load_or_create_secret_creates_private_reuses_and_repairs(tmp_path):
    path = tmp_path / "relay_key.txt"
    made = []
    def make():
        made.append(1)
        return "ABCDEFGHJKLMNPQR"

    assert share_auth.load_or_create_secret(path, make) == "ABCDEFGHJKLMNPQR"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert len(made) == 1

    assert share_auth.load_or_create_secret(path, make) == "ABCDEFGHJKLMNPQR"
    assert len(made) == 1

    path.write_text("  \n")
    assert share_auth.load_or_create_secret(path, make) == "ABCDEFGHJKLMNPQR"
    assert len(made) == 2


def test_live_dir_follows_only_generation_links(tmp_path):
    assert share_auth.live_dir(tmp_path) == tmp_path

    (tmp_path / "gen-123").mkdir()
    (tmp_path / "current").symlink_to("gen-123")
    assert share_auth.live_dir(tmp_path) == tmp_path / "gen-123"

    (tmp_path / "current").unlink()
    (tmp_path / "current").symlink_to("/etc/passwd")
    assert share_auth.live_dir(tmp_path) == tmp_path

    (tmp_path / "current").unlink()
    (tmp_path / "current").symlink_to("somewhere/else")
    assert share_auth.live_dir(tmp_path) == tmp_path


def test_hash_cache_roundtrip_keep_and_invalidation(tmp_path, monkeypatch):
    file = tmp_path / "file.dat"
    file.write_bytes(b"chainstate bytes")
    cache_path = tmp_path / "hash_cache.json"
    expected = hashlib.sha256(b"chainstate bytes").hexdigest()

    cache = share_auth.HashCache(cache_path)
    assert cache.sha256("chainstate/file.dat", file) == expected
    cache.sha256("other", tmp_path / "file.dat")
    cache.save(keep={"chainstate/file.dat"})
    saved = json.loads(cache_path.read_text())
    assert list(saved) == ["chainstate/file.dat"]

    # A fresh process reuses the cached digest without reading the file.
    calls = []
    real = share_auth.sha256_file
    def counting(path):
        calls.append(path)
        return real(path)
    monkeypatch.setattr(share_auth, "sha256_file", counting)
    reloaded = share_auth.HashCache(cache_path)
    assert reloaded.sha256("chainstate/file.dat", file) == expected
    assert calls == []

    # Changing the file invalidates the entry (size, mtime_ns or inode differs).
    file.write_bytes(b"changed bytes and more")
    assert reloaded.sha256("chainstate/file.dat", file) == hashlib.sha256(b"changed bytes and more").hexdigest()
    assert len(calls) == 1


def test_hash_cache_survives_garbage_and_wrong_shapes(tmp_path):
    path = tmp_path / "hash_cache.json"
    for garbage in ("not json", "[]", '"string"', '{"a": [1, 2, "x", "digest"]}', '{"a": {"n": 1}}'):
        path.write_text(garbage)
        cache = share_auth.HashCache(path)
        assert cache.entries == {}
        target = tmp_path / "f"
        target.write_bytes(b"x")
        assert cache.sha256("f", target) == hashlib.sha256(b"x").hexdigest()
        cache.save()


def test_write_json_atomic_replaces_and_cleans_temp_on_failure(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    share_auth.write_json_atomic(path, {"a": 1})
    assert json.loads(path.read_text()) == {"a": 1}
    assert sorted(p.name for p in tmp_path.iterdir()) == ["state.json"]

    share_auth.write_json_atomic(path, {"a": 2})
    assert json.loads(path.read_text()) == {"a": 2}

    def boom(src, dst):
        raise RuntimeError("disk full")
    monkeypatch.setattr(share_auth.os, "replace", boom)
    with pytest.raises(RuntimeError):
        share_auth.write_json_atomic(path, {"a": 3})
    assert sorted(p.name for p in tmp_path.iterdir()) == ["state.json"]
    assert json.loads(path.read_text()) == {"a": 2}
