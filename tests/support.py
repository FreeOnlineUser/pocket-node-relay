"""Shared fixtures and fakes for the relay and fetch test suites."""

from __future__ import annotations

import hashlib
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import share_auth


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def write_config(path: Path, data_dir: Path, **extra) -> Path:
    cfg = {
        "bitcoin_datadir": str(data_dir),
        "server": {"host": "127.0.0.1", "port": 8432},
        "relay": {"version": "0.1.0", "max_concurrent": 4},
        "tor": {"enabled": False},
        "log_level": "INFO",
    }
    cfg.update(extra)
    path.write_text(json.dumps(cfg))
    return path


class PhoneStub:
    """A minimal signing ShareServer, so fetch.py can be exercised end to end."""

    def __init__(self, files: dict[str, bytes], key: str, info: dict | None = None,
                 manifest: dict | None = None, sign: bool = True, status: int = 200):
        self.files = files
        self.key = key
        self.info = info if info is not None else {
            "version": "0.1.0",
            "chainHeight": 800000,
            "hasFilters": False,
            "maxConcurrent": 4,
            "activeTransfers": 0,
        }
        self.manifest = manifest
        self.sign = sign
        self.status = status
        self.server = None
        self.thread = None
        self.port = 0

    def _manifest_body(self) -> bytes:
        if self.manifest is not None:
            return json.dumps(self.manifest).encode()
        return json.dumps({
            "files": [
                {"path": p, "size": len(b), "sha256": hashlib.sha256(b).hexdigest()}
                for p, b in self.files.items()
            ],
            "totalSize": sum(len(b) for b in self.files.values()),
            "fileCount": len(self.files),
        }).encode()

    def start(self):
        phone = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if phone.status != 200:
                    self.send_response(phone.status)
                    self.end_headers()
                    self.wfile.write(b"phone error")
                    return
                path = self.path.split("?")[0]
                if path == "/info":
                    body = json.dumps(phone.info).encode()
                    self.send_response(200)
                elif path == "/manifest":
                    body = phone._manifest_body()
                    self.send_response(200)
                    if phone.sign:
                        self.send_header(share_auth.MAC_HEADER, share_auth.mac(phone.key, body))
                elif path == "/peer-limits":
                    body = b"{}"
                    self.send_response(200)
                    if phone.sign:
                        self.send_header(share_auth.MAC_HEADER, share_auth.mac(phone.key, body))
                elif path.startswith("/file/"):
                    name = path[len("/file/"):]
                    if name not in phone.files:
                        self.send_response(404)
                        self.end_headers()
                        return
                    body = phone.files[name]
                    self.send_response(200)
                elif path in ("/start-session", "/complete"):
                    self.send_response(200)
                    body = b"{}"
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        return self

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
