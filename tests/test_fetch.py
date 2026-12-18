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
