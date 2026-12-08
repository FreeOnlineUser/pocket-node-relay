"""The share code and file hashes, the Python half of ShareAuth.kt in the app.

A phone (or this relay) that shares its node signs the manifest with
HMAC-SHA256 keyed by a short code shown in its QR, and the manifest lists a
SHA-256 for every file. The receiver never sends the code, so someone on the
same network who answers in its place cannot make a manifest the receiver will
accept, or swap a file in transit. Keep this file in step with ShareAuth.kt.
"""

import hashlib
import hmac
import json
import os
import secrets
import threading
from pathlib import Path

MAC_HEADER = "X-Pocket-Mac"
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
CODE_LENGTH = 16  # 80 bits


def new_code() -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(CODE_LENGTH))


def normalize_code(value) -> str | None:
    if not value:
        return None
    c = "".join(ch for ch in str(value).upper() if ch.isalnum())
    if len(c) != CODE_LENGTH or any(ch not in ALPHABET for ch in c):
        return None
    return c


def display_code(code: str) -> str:
    return "-".join(code[i:i + 4] for i in range(0, len(code), 4))


def mac(code: str, body: bytes) -> str:
    return hmac.new(code.encode(), body, hashlib.sha256).hexdigest()


def verify(code: str, body: bytes, mac_hex: str | None) -> bool:
    if not mac_hex:
        return False
    return hmac.compare_digest(mac(code, body), mac_hex.strip().lower())


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_or_create_secret(path: Path, make) -> str:
    """Read a secret kept beside the relay, creating it (mode 600) on first use."""
    if path.exists():
        value = path.read_text().strip()
        if value:
            return value
    value = make()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value + "\n")
    return value


class HashCache:
    """SHA-256 per file, reused while size and mtime are unchanged.

    The relay serves ~26 GB, so hashing on every manifest request is out of the
    question. Entries are keyed by relative path and checked against
    (size, mtime_ns), so a fetch that replaces a file invalidates it.
    """

    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        try:
            self.entries = json.loads(path.read_text())
        except Exception:
            self.entries = {}

    def sha256(self, rel: str, file: Path) -> str:
        st = file.stat()
        key = [st.st_size, st.st_mtime_ns]
        with self.lock:
            hit = self.entries.get(rel)
        if hit and hit[:2] == key:
            return hit[2]
        digest = sha256_file(file)
        with self.lock:
            self.entries[rel] = key + [digest]
        return digest

    def save(self, keep: set[str] | None = None):
        with self.lock:
            if keep is not None:
                self.entries = {k: v for k, v in self.entries.items() if k in keep}
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.entries))
            tmp.replace(self.path)
