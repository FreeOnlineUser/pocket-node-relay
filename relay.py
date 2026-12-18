#!/usr/bin/env python3
"""
Pocket Node Relay — headless chainstate relay server.

Implements the same HTTP API as the phone's ShareServer.kt so that
Pocket Node's ShareClient can download chainstate over Tor without
any client-side changes.
"""

import argparse
import codecs
import ipaddress
import json
import logging
import mimetypes
import os
import re
import hmac
import secrets
import signal
import socket
import subprocess
import sys
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
from pathlib import Path

import yaml

from fetch import public_peer_limits
import share_auth

__version__ = "0.1.0"

logger = logging.getLogger("relay")

# State shared with fetch.py lives beside the programs (relay_key.txt,
# hash_cache.json, chain_height.json, peer_limits.json); systemd starts both
# from this directory, but a manual run from elsewhere must not split them.
BASE_DIR = Path(__file__).resolve().parent

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

class ConfigError(ValueError):
    """The config file cannot be used as written."""


LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


def _mapping(value, name: str) -> dict:
    if not isinstance(value, dict):
        raise ConfigError(f"{name} must be a mapping of keys to values")
    return value


def _port(value, name: str) -> None:
    if type(value) is not int or not 1 <= value <= 65535:
        raise ConfigError(f"{name} must be an integer between 1 and 65535")


def validate_config(cfg) -> dict:
    """Check every setting the relay reads, naming the key and the reason."""
    cfg = _mapping(cfg, "config")
    for section in ("server", "relay", "tor"):
        if cfg.get(section) is None:
            cfg[section] = {}

    datadir = cfg.get("bitcoin_datadir")
    if not isinstance(datadir, str) or not datadir.strip():
        raise ConfigError("bitcoin_datadir must be a non-empty path")

    server = _mapping(cfg["server"], "server")
    host = server.get("host", "127.0.0.1")
    if not isinstance(host, str) or not host.strip():
        raise ConfigError("server.host must be a non-empty string")
    _port(server.get("port", 8432), "server.port")

    relay_cfg = _mapping(cfg["relay"], "relay")
    max_concurrent = relay_cfg.get("max_concurrent", 4)
    if type(max_concurrent) is not int or max_concurrent < 1:
        raise ConfigError("relay.max_concurrent must be an integer >= 1")
    if "version" in relay_cfg and not isinstance(relay_cfg["version"], str):
        raise ConfigError("relay.version must be a string")

    tor = _mapping(cfg["tor"], "tor")
    if "enabled" in tor and type(tor["enabled"]) is not bool:
        raise ConfigError("tor.enabled must be true or false")
    if "hidden_service_port" in tor:
        _port(tor["hidden_service_port"], "tor.hidden_service_port")
    if "hidden_service_dir" in tor:
        hs_dir = tor["hidden_service_dir"]
        if not isinstance(hs_dir, str) or not hs_dir.strip():
            raise ConfigError("tor.hidden_service_dir must be a non-empty path")

    level = cfg.get("log_level", "INFO")
    if not isinstance(level, str) or level.upper() not in LOG_LEVELS:
        raise ConfigError("log_level must be one of DEBUG, INFO, WARNING, ERROR, CRITICAL")

    return cfg


def load_config(path: str = "config.yaml") -> dict:
    try:
        with open(path) as f:
            cfg = yaml.safe_load(f)
    except OSError as e:
        raise ConfigError(f"cannot read {path}: {e.strerror or e}") from e
    except yaml.YAMLError as e:
        detail = str(e).splitlines()[0] if str(e) else type(e).__name__
        raise ConfigError(f"{path} is not valid YAML: {detail}") from e
    return validate_config(cfg)


def _port_arg(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"port must be an integer 1-65535, got {value!r}")
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port must be 1-65535, got {port}")
    return port

# ---------------------------------------------------------------------------
# Bitcoind helpers
# ---------------------------------------------------------------------------

def get_bitcoin_dir(cfg: dict) -> Path:
    # Resolved once per request, so one request sees one generation throughout
    return share_auth.live_dir(Path(cfg["bitcoin_datadir"]).expanduser())


def _interface_ipv4(name: str) -> str | None:
    """IPv4 address of one local interface, asked of the kernel directly."""
    import fcntl
    import struct
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        request = struct.pack("256s", name.encode()[:15])
        reply = fcntl.ioctl(sock.fileno(), 0x8915, request)  # SIOCGIFADDR
        return socket.inet_ntoa(reply[20:24])
    except OSError:
        return None
    finally:
        sock.close()


def pick_lan_ip(addresses) -> str | None:
    """The address a phone on the same LAN can reach, from candidates found locally."""
    usable = []
    for value in addresses:
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            continue
        if addr.version != 4 or addr.is_loopback or addr.is_link_local or addr.is_unspecified:
            continue
        usable.append(addr)
    for addr in usable:
        if addr.is_private:
            return str(addr)
    return str(usable[0]) if usable else None


def _default_route_interface() -> str | None:
    try:
        lines = Path("/proc/net/route").read_text().splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        fields = line.split()
        if len(fields) >= 2 and fields[1] == "00000000":
            return fields[0]
    return None


def detect_lan_ip() -> str | None:
    """LAN IPv4 without opening a route to any outside address.

    The dashboard asks for this on every status poll, including from Tor
    visitors whose reply omits it. The old socket to 8.8.8.8 only read the
    local route table (UDP connect sends nothing) but fails on a host with no
    default route and looks like a call to Google in a Tor-only relay.
    """
    iface = _default_route_interface()
    if iface:
        ip = _interface_ipv4(iface)
        if ip and pick_lan_ip([ip]):
            return ip
    try:
        names = [name for _, name in socket.if_nameindex()]
    except OSError:
        names = []
    found = []
    for name in names:
        ip = _interface_ipv4(name)
        if ip:
            found.append(ip)
    return pick_lan_ip(found)


def get_chain_height(bitcoin_dir: Path) -> int:
    """Read chain height from saved fetch data or debug.log."""
    # First try chain_height.json (saved by fetch.py)
    height_file = BASE_DIR / "chain_height.json"
    if height_file.exists():
        try:
            data = json.loads(height_file.read_text())
            h = data.get("chainHeight", 0)
            if h > 0:
                return h
        except Exception:
            pass

    # Fallback: read from debug.log if bitcoind is running
    debug_log = bitcoin_dir / "debug.log"
    if not debug_log.exists():
        return 0
    try:
        size = debug_log.stat().st_size
        with open(debug_log, "r") as f:
            if size > 65536:
                f.seek(size - 65536)
                f.readline()
            lines = f.readlines()
        for line in reversed(lines):
            if "UpdateTip:" in line:
                m = re.search(r"height=(\d+)", line)
                if m:
                    return int(m.group(1))
    except Exception as e:
        logger.warning(f"Could not read chain height: {e}")
    return 0


def has_block_filters(bitcoin_dir: Path) -> bool:
    filter_dir = bitcoin_dir / "indexes" / "blockfilter" / "basic"
    if not filter_dir.exists():
        return False
    return len(list(filter_dir.iterdir())) > 1

# ---------------------------------------------------------------------------
# File manifest (matches ShareServer.kt exactly)
# ---------------------------------------------------------------------------

ALLOWED_PREFIXES = ("chainstate/", "blocks/", "indexes/")

MAX_FETCH_BODY = 64 * 1024

_HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_PROGRESS_LINE = re.compile(r"^\s*(\d{1,3})%\s+.*\[\d+/\d+\]")


def normalize_host(value) -> str | None:
    """An IPv4 address or DNS hostname the fetch can be pointed at."""
    if not isinstance(value, str):
        return None
    host = value.strip()
    if not host or len(host) > 253:
        return None
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        addr = None
    if addr is not None:
        return host if isinstance(addr, ipaddress.IPv4Address) else None
    labels = host.split(".")
    if not all(_HOST_LABEL.fullmatch(label) for label in labels):
        return None
    if all(label.isdigit() for label in labels):
        return None  # 999.1.1.1 is not a name a phone can be reached at
    return host


def parse_fetch_request(data) -> tuple[dict | None, str | None]:
    """Validate the body of POST /fetch. Returns (params, error)."""
    if not isinstance(data, dict):
        return None, "JSON body must be an object"
    key = share_auth.normalize_code(data.get("key"))
    if not key:
        return None, "Missing or malformed 'key': the code shown on the sharing phone"
    host = normalize_host(data.get("host"))
    if host is None:
        return None, "Missing or malformed 'host': an IPv4 address or hostname on the local network"
    port = data.get("port", 8432)
    if type(port) is not int or not 1 <= port <= 65535:
        return None, "'port' must be an integer between 1 and 65535"
    no_filters = data.get("noFilters", False)
    if type(no_filters) is not bool:
        return None, "'noFilters' must be true or false"
    return {"key": key, "host": host, "port": port, "no_filters": no_filters}, None


def read_request_body(headers, rfile) -> tuple[bytes | None, int, str | None]:
    """Read a bounded request body. Returns (body, http_status, error)."""
    raw = headers.get("Content-Length")
    if raw is None:
        return b"", 200, None
    value = raw.strip()
    if not re.fullmatch(r"[0-9]+", value):
        return None, 400, "Content-Length must be a non-negative integer"
    length = int(value)
    if length > MAX_FETCH_BODY:
        return None, 413, f"Request body is larger than {MAX_FETCH_BODY} bytes"
    body = rfile.read(length)
    if len(body) != length:
        return None, 400, "Request body is shorter than Content-Length"
    return body, 200, None


def build_fetch_command(*, host: str, port: int, key: str, no_filters: bool,
                        config_path) -> list[str]:
    """The fetch.py invocation for one /fetch request.

    fetch.py runs with the relay's directory as cwd, so the config it is
    handed must be the path the relay itself loaded, not a bare config.yaml.
    """
    script = Path(__file__).resolve().with_name("fetch.py")
    if config_path is None:
        cfg_arg = "config.yaml"
    else:
        cfg_arg = str(Path(config_path).expanduser().resolve())
    cmd = [
        sys.executable, "-u", str(script), host,
        "--port", str(port),
        "-c", cfg_arg,
        "--clean", "-j", "4",
        "--key", key,
    ]
    if no_filters:
        cmd.append("--no-filters")
    return cmd


def parse_progress_line(line: str) -> tuple[int, str] | None:
    """Parse fetch.py's carriage-return progress line, e.g. ' 42% 3.2 GB/... [12/80]'."""
    text = line.strip()
    match = _PROGRESS_LINE.match(text)
    if not match:
        return None
    pct = int(match.group(1))
    if not 0 <= pct <= 100:
        return None
    return pct, text[:120]


def build_manifest(bitcoin_dir: Path, include_filters: bool = True, hashes=None) -> dict:
    """Build file manifest matching ShareServer.kt output.

    With a share_auth.HashCache every entry also carries its SHA-256, which
    phones check each file against.
    """
    files = []
    total_size = 0

    # Chainstate
    chainstate_dir = bitcoin_dir / "chainstate"
    if chainstate_dir.exists():
        for f in chainstate_dir.rglob("*"):
            if f.is_file():
                rel = f"chainstate/{f.relative_to(chainstate_dir)}"
                size = f.stat().st_size
                files.append({"path": rel, "size": size})
                total_size += size

    # Block index
    index_dir = bitcoin_dir / "blocks" / "index"
    if index_dir.exists():
        for f in index_dir.rglob("*"):
            if f.is_file():
                rel = f"blocks/index/{f.relative_to(index_dir)}"
                size = f.stat().st_size
                files.append({"path": rel, "size": size})
                total_size += size

    # XOR key
    xor_file = bitcoin_dir / "blocks" / "xor.dat"
    if xor_file.exists():
        size = xor_file.stat().st_size
        files.append({"path": "blocks/xor.dat", "size": size})
        total_size += size

    # Block files (non-empty blk/rev .dat files)
    blocks_dir = bitcoin_dir / "blocks"
    if blocks_dir.exists():
        for pattern in ("blk*.dat", "rev*.dat"):
            for f in sorted(blocks_dir.glob(pattern)):
                if f.is_file() and f.stat().st_size > 0:
                    rel = f"blocks/{f.name}"
                    size = f.stat().st_size
                    files.append({"path": rel, "size": size})
                    total_size += size

    # Fee estimates
    fee_file = bitcoin_dir / "fee_estimates.dat"
    if fee_file.exists():
        size = fee_file.stat().st_size
        files.append({"path": "fee_estimates.dat", "size": size})
        total_size += size

    # Block filters (optional)
    if include_filters:
        filter_dir = bitcoin_dir / "indexes" / "blockfilter" / "basic"
        if filter_dir.exists() and len(list(filter_dir.iterdir())) > 1:
            for f in filter_dir.rglob("*"):
                if f.is_file():
                    rel = f"indexes/blockfilter/basic/{f.relative_to(filter_dir)}"
                    size = f.stat().st_size
                    files.append({"path": rel, "size": size})
                    total_size += size

    if hashes is not None:
        for entry in files:
            entry["sha256"] = hashes.sha256(entry["path"], bitcoin_dir / entry["path"])
        hashes.save(keep={e["path"] for e in files})

    return {
        "files": files,
        "totalSize": total_size,
        "fileCount": len(files),
    }

# ---------------------------------------------------------------------------
# HTTP Handler (mirrors ShareServer.kt API)
# ---------------------------------------------------------------------------

class RelayHandler(BaseHTTPRequestHandler):
    """HTTP handler implementing the same API as ShareServer.kt."""

    server_version = f"PocketNodeRelay/{__version__}"

    # Socket timeout for every read and write. Without it a client that stops
    # reading mid-download holds its thread and its transfer slot for ever.
    timeout = 60

    # The socket timeout only bounds the gap between bytes, so a client sending
    # one header byte at a time could sit on a thread for days. The whole
    # request head has to arrive within this many seconds.
    HEAD_DEADLINE = 30

    def setup(self):
        super().setup()
        self._head_timer = threading.Timer(self.HEAD_DEADLINE, self._abort_slow_head)
        self._head_timer.daemon = True
        self._head_timer.start()

    def _abort_slow_head(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def parse_request(self):
        ok = super().parse_request()
        self._head_timer.cancel()
        return ok

    def finish(self):
        self._head_timer.cancel()
        super().finish()

    def log_message(self, format, *args):
        logger.info(format % args)

    def do_GET(self):
        path = self.path.split("?")[0]  # strip query string

        if path == "/":
            self._serve_dashboard()
        elif path == "/info":
            self._serve_info()
        elif path == "/manifest":
            self._serve_manifest()
        elif path == "/peer-limits":
            self._serve_peer_limits()
        elif path == "/status":
            self._serve_status()
        elif path.startswith("/file/"):
            self._serve_file(path[6:])  # strip "/file/"
        else:
            self._send_text(404, f"Not found: {path}")

    def do_POST(self):
        path = self.path.split("?")[0]
        if path == "/fetch":
            self._handle_fetch()
        else:
            self._send_text(404, f"Not found: {path}")

    # -- Endpoints --

    def _serve_dashboard(self):
        html = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Pocket Node Relay</title>
<style>
  *{margin:0;padding:0;box-sizing:border-box}
  body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#121212;color:#e0e0e0;min-height:100vh;padding:24px;display:flex;justify-content:center}
  .container{max-width:600px;width:100%}
  h1{font-size:28px;color:#fff;text-align:center;margin-bottom:4px}
  .subtitle{color:#999;font-size:14px;text-align:center;margin-bottom:24px}
  .card{background:#1e1e1e;border-radius:16px;padding:24px;margin-bottom:16px}
  .card h2{font-size:16px;color:#FF9800;margin-bottom:16px}
  .stat{display:flex;justify-content:space-between;padding:6px 0}
  .stat-label{color:#999}
  .stat-value{color:#fff;font-weight:600;font-family:monospace}
  .filters{color:#4CAF50;font-size:13px;margin-top:4px}
  .qr-row{display:flex;gap:16px;justify-content:center;flex-wrap:wrap}
  .qr-box{background:#fff;border-radius:12px;padding:16px;text-align:center}
  .qr-box canvas{display:block;margin:0 auto 8px}
  .qr-label{font-size:12px;color:#333;font-weight:600}
  .qr-addr{font-size:11px;color:#666;word-break:break-all;max-width:240px;margin-top:4px;cursor:pointer;user-select:all}
  .btn{display:block;width:100%;padding:14px;border-radius:12px;font-size:16px;font-weight:600;border:none;cursor:pointer;margin-top:12px}
  .btn-primary{background:#FF9800;color:#000}
  .btn-primary:hover{background:#FFA726}
  .btn-primary:disabled{background:#555;color:#888;cursor:not-allowed}
  input[type=text]{width:100%;padding:12px;border-radius:8px;border:1px solid #444;background:#2a2a2a;color:#fff;font-size:14px;margin-top:8px}
  input[type=text]:focus{outline:none;border-color:#FF9800}
  .progress-bar{width:100%;height:8px;background:#2a2a2a;border-radius:4px;margin-top:12px;overflow:hidden}
  .progress-fill{height:100%;background:#FF9800;border-radius:4px;transition:width 0.3s}
  .status-text{font-size:13px;color:#999;margin-top:8px;text-align:center}
  .error{color:#f44336}
  .success{color:#4CAF50}
  .hidden{display:none}
</style>
</head>
<body>
<div class="container">
  <h1>&#x20BF; Pocket Node Relay</h1>
  <div class="subtitle">Chainstate relay server for Bitcoin Pocket Node</div>

  <!-- Status Card -->
  <div class="card">
    <h2>&#x1F4E1; Relay Status</h2>
    <div id="stats">
      <div class="stat"><span class="stat-label">Chain height</span><span class="stat-value" id="height">loading...</span></div>
      <div class="stat"><span class="stat-label">Block filters</span><span class="stat-value" id="filters">...</span></div>
      <div class="stat"><span class="stat-label">Files</span><span class="stat-value" id="filecount">...</span></div>
      <div class="stat"><span class="stat-label">Total size</span><span class="stat-value" id="totalsize">...</span></div>
      <div class="stat"><span class="stat-label">Active transfers</span><span class="stat-value" id="transfers">...</span></div>
      <div class="stat"><span class="stat-label">Last updated</span><span class="stat-value" id="updated">...</span></div>
    </div>
  </div>

  <!-- QR Codes -->
  <div class="card">
    <h2>&#x1F4F1; Share The Freedom</h2>
    <div class="qr-row">
      <div class="qr-box">
        <canvas id="qr-lan"></canvas>
        <div class="qr-label">LAN</div>
        <div class="qr-addr" id="lan-addr"></div>
      </div>
      <div class="qr-box" id="tor-qr-box">
        <canvas id="qr-tor"></canvas>
        <div class="qr-label">Tor</div>
        <div class="qr-addr" id="tor-addr"></div>
      </div>
    </div>
  </div>

  <!-- Receive update from Pocket Node -->
  <div class="card">
    <h2>&#x1F4E5; Receive Update from Pocket Node</h2>
    <p style="color:#999;font-size:13px">Enter the IP of a phone running "Share The Freedom" to pull chainstate.</p>
    <input type="text" id="phone-ip" placeholder="e.g. 192.168.1.42">
    <input type="text" id="phone-code" placeholder="Code under the phone's QR, e.g. ABCD-EFGH-JKLM-NPQR">
    <input type="password" id="fetch-token" placeholder="Relay fetch token (fetch_token.txt)">
    <button class="btn btn-primary" id="fetch-btn" onclick="startFetch()">Fetch Chainstate</button>
    <div id="fetch-progress" class="hidden">
      <div class="progress-bar"><div class="progress-fill" id="progress-fill" style="width:0%"></div></div>
      <div class="status-text" id="fetch-status">Starting...</div>
    </div>
  </div>
</div>

<!-- QR Code: use qrcode-generator CDN (MIT, Kazuhiko Arase) -->
<script src="https://cdn.jsdelivr.net/npm/qrcode-generator@1.4.4/qrcode.min.js" integrity="sha384-lQXOAyZwHXE55JFyrOMB7nY2Wv+m5ZWNtJcHrd1rceRQXAYNLak8ukN5TjBTcIwz" crossorigin="anonymous"></script>
<script>
function makeQR(canvasId, text, size) {
  var qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  var canvas = document.getElementById(canvasId);
  var count = qr.getModuleCount();
  var cellSize = Math.floor(size / count);
  canvas.width = cellSize * count;
  canvas.height = cellSize * count;
  var ctx = canvas.getContext("2d");
  ctx.fillStyle = "#fff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#000";
  for (var r = 0; r < count; r++) {
    for (var c = 0; c < count; c++) {
      if (qr.isDark(r, c)) ctx.fillRect(c * cellSize, r * cellSize, cellSize, cellSize);
    }
  }
}

function formatBytes(b) {
  if (b < 1024) return b + " B";
  if (b < 1048576) return (b/1024).toFixed(1) + " KB";
  if (b < 1073741824) return (b/1048576).toFixed(1) + " MB";
  return (b/1073741824).toFixed(2) + " GB";
}

function refreshStatus() {
  fetch("/info").then(r => r.json()).then(d => {
    document.getElementById("height").textContent = d.chainHeight.toLocaleString();
    document.getElementById("filters").textContent = d.hasFilters ? "yes ⚡" : "no";
    document.getElementById("transfers").textContent = d.activeTransfers + "/" + d.maxConcurrent;
  });
  fetch("/status").then(r => r.json()).then(d => {
    // Resume fetch progress UI on page load/refresh
    if (d.fetchState === "running") {
      document.getElementById("fetch-progress").classList.remove("hidden");
      document.getElementById("fetch-btn").disabled = true;
      document.getElementById("fetch-status").textContent = d.fetchProgress || "Downloading...";
      document.getElementById("progress-fill").style.width = (d.fetchPercent || 0) + "%";
      if (!window._polling) { window._polling = true; pollFetch(); }
    } else if (d.fetchState === "done") {
      document.getElementById("fetch-progress").classList.remove("hidden");
      document.getElementById("fetch-status").innerHTML = '<span class="success">\u2705 Download complete!</span>';
      document.getElementById("progress-fill").style.width = "100%";
    }
    document.getElementById("filecount").textContent = d.fileCount.toLocaleString();
    document.getElementById("totalsize").textContent = formatBytes(d.totalSize);
    document.getElementById("updated").textContent = d.lastFetched || "never";
    // LAN QR
    if (d.lanAddress) {
      var lanUrl = "http://" + d.lanAddress + ":8432";
      document.getElementById("lan-addr").textContent = d.lanAddress + ":8432";
      makeQR("qr-lan", lanUrl, 160);
    } else {
      document.getElementById("lan-addr").textContent = "(shown on the local network only)";
    }
    // Tor QR
    if (d.onionAddress) {
      var torUrl = "http://" + d.onionAddress;
      document.getElementById("tor-addr").textContent = d.onionAddress;
      makeQR("qr-tor", torUrl, 160);
    } else {
      document.getElementById("tor-qr-box").classList.add("hidden");
    }
  });
}

function startFetch() {
  var ip = document.getElementById("phone-ip").value.trim();
  if (!ip) return;
  document.getElementById("fetch-btn").disabled = true;
  document.getElementById("fetch-progress").classList.remove("hidden");
  document.getElementById("fetch-status").textContent = "Connecting to " + ip + "...";
  document.getElementById("progress-fill").style.width = "0%";

  var key = document.getElementById("phone-code").value.trim();
  var token = document.getElementById("fetch-token").value.trim();
  fetch("/fetch", {method:"POST", headers:{"Content-Type":"application/json", "Authorization":"Bearer " + token}, body:JSON.stringify({host:ip, key:key})})
    .then(r => r.json())
    .then(d => {
      if (d.error) {
        document.getElementById("fetch-status").innerHTML = '<span class="error">' + d.error + '</span>';
        document.getElementById("fetch-btn").disabled = false;
      } else {
        pollFetch();
      }
    });
}

function pollFetch() {
  fetch("/status").then(r => r.json()).then(d => {
    if (d.fetchState === "running") {
      document.getElementById("fetch-status").textContent = d.fetchProgress || "Downloading...";
      var pct = d.fetchPercent || 0;
      document.getElementById("progress-fill").style.width = pct + "%";
      setTimeout(pollFetch, 1000);
    } else if (d.fetchState === "done") {
      document.getElementById("fetch-status").innerHTML = '<span class="success">✅ Download complete!</span>';
      document.getElementById("progress-fill").style.width = "100%";
      document.getElementById("fetch-btn").disabled = false;
      refreshStatus();
    } else if (d.fetchState === "error") {
      document.getElementById("fetch-status").innerHTML = '<span class="error">❌ ' + (d.fetchError||"Failed") + '</span>';
      document.getElementById("fetch-btn").disabled = false;
    } else {
      document.getElementById("fetch-btn").disabled = false;
    }
  });
}

refreshStatus();
setInterval(refreshStatus, 10000);
</script>
</body>
</html>"""
        self._send_text(200, html, content_type="text/html")

    def _serve_info(self):
        cfg = self.server.relay_config
        bitcoin_dir = get_bitcoin_dir(cfg)
        max_concurrent = cfg.get("relay", {}).get("max_concurrent", 4)

        info = {
            "version": cfg.get("relay", {}).get("version", __version__),
            "chainHeight": get_chain_height(bitcoin_dir),
            "hasFilters": has_block_filters(bitcoin_dir),
            "maxConcurrent": max_concurrent,
            "activeTransfers": self.server.active_transfers,
        }
        self._send_json(200, info)

    def _serve_manifest(self):
        cfg = self.server.relay_config
        bitcoin_dir = get_bitcoin_dir(cfg)
        max_concurrent = cfg.get("relay", {}).get("max_concurrent", 4)

        # The file list is small and always answered. Downloads are what the
        # limit is for, and they are counted where they start (_serve_file).
        with self.server.manifest_lock:
            manifest = build_manifest(bitcoin_dir, hashes=self.server.hashes)
        self._send_signed(200, manifest)

    def _from_lan(self) -> bool:
        """True for a caller on the local network. Hidden-service visitors arrive from 127.0.0.1."""
        try:
            client = ipaddress.ip_address(self.client_address[0])
        except ValueError:
            return False
        return client.is_private and not client.is_loopback

    def _serve_status(self):
        """Extended status for the dashboard."""
        cfg = self.server.relay_config
        bitcoin_dir = get_bitcoin_dir(cfg)
        manifest = build_manifest(bitcoin_dir)

        # Get LAN IP (only for local callers; Tor visitors do not see it)
        lan_ip = (detect_lan_ip() or "unknown") if self._from_lan() else ""

        # Last fetched time
        height_file = BASE_DIR / "chain_height.json"
        last_fetched = None
        if height_file.exists():
            try:
                data = json.loads(height_file.read_text())
                last_fetched = data.get("fetchedAt")
            except Exception:
                pass

        fs = self.server.fetch_status or {}
        status = {
            "fileCount": manifest["fileCount"],
            "totalSize": manifest["totalSize"],
            "lanAddress": lan_ip,
            "onionAddress": self.server.onion_address,
            "lastFetched": last_fetched,
            "fetchState": fs.get("state", "idle"),
            "fetchProgress": fs.get("progress", ""),
            "fetchPercent": fs.get("percent", 0),
            "fetchError": fs.get("error", ""),
        }
        self._send_json(200, status)

    def _handle_fetch(self):
        """Trigger chainstate fetch from a phone.

        Needs the relay's fetch token (fetch_token.txt beside relay.py) as
        "Authorization: Bearer <token>", and the sharing phone's code as "key",
        so neither another device on the network nor a fake phone can replace
        the chainstate this relay serves to everyone.
        """
        # LAN only. Connections through the hidden service arrive from
        # 127.0.0.1, so loopback is refused too: a fetch writes files and
        # wipes the chainstate, which nobody over Tor should be able to start.
        try:
            client = ipaddress.ip_address(self.client_address[0])
        except ValueError:
            client = None
        if client is None or client.is_loopback or not client.is_private:
            self._send_json(403, {"error": "Fetch can only be started from the local network"})
            return
        auth = self.headers.get("Authorization", "")
        token = auth[7:].strip() if auth.startswith("Bearer ") else ""
        if not token or not hmac.compare_digest(token, self.server.fetch_token):
            self._send_json(401, {"error": "Fetch token missing or wrong (see fetch_token.txt on the relay)"})
            return

        raw_body, status, problem = read_request_body(self.headers, self.rfile)
        if problem:
            self._send_json(status, {"error": problem})
            return
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Invalid JSON"})
            return

        params, problem = parse_fetch_request(data)
        if problem:
            self._send_json(400, {"error": problem})
            return

        with self.server.fetch_lock:
            already = bool(self.server.fetch_status and self.server.fetch_status.get("state") == "running")
            if not already:
                self.server.fetch_status = {"state": "running", "progress": "Connecting...", "percent": 0}
        if already:
            self._send_json(409, {"error": "Fetch already in progress"})
            return

        cmd = build_fetch_command(
            host=params["host"], port=params["port"], key=params["key"],
            no_filters=params["no_filters"],
            config_path=getattr(self.server, "config_path", None),
        )

        def run_fetch():
            try:
                proc = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    cwd=str(Path(__file__).resolve().parent),
                )
                decoder = codecs.getincrementaldecoder("utf-8")("replace")
                buf = ""
                try:
                    while True:
                        chunk = os.read(proc.stdout.fileno(), 4096)
                        if not chunk:
                            break
                        buf += decoder.decode(chunk)
                        pieces = re.split(r"[\r\n]+", buf)
                        buf = pieces.pop()
                        for line in pieces:
                            self._record_fetch_output(line)
                    for line in re.split(r"[\r\n]+", buf):
                        self._record_fetch_output(line)
                finally:
                    proc.stdout.close()
                proc.wait()
                if proc.returncode == 0:
                    self.server.fetch_status = {"state": "done", "progress": "Complete", "percent": 100}
                else:
                    self.server.fetch_status = {"state": "error", "error": f"Fetch failed (exit {proc.returncode})", "percent": 0}
            except Exception as e:
                self.server.fetch_status = {"state": "error", "error": str(e), "percent": 0}

        t = threading.Thread(target=run_fetch, daemon=True)
        t.start()
        self._send_json(200, {"status": "started"})

    def _record_fetch_output(self, line: str):
        parsed = parse_progress_line(line)
        if parsed is None:
            return
        pct, text = parsed
        with self.server.fetch_lock:
            if self.server.fetch_status and self.server.fetch_status.get("state") == "running":
                self.server.fetch_status = {"state": "running", "progress": text, "percent": pct}

    def _serve_peer_limits(self):
        """Serve cached peer channel minimums (relay learns from connected phones)."""
        limits_file = BASE_DIR / "peer_limits.json"
        if limits_file.exists():
            try:
                data = json.loads(limits_file.read_text())
            except Exception:
                data = {}
        else:
            data = {}
        self._send_signed(200, public_peer_limits(data))

    def _serve_file(self, relative_path: str):
        # Security: prevent path traversal
        normalized = relative_path.replace("\\", "/")
        if ".." in normalized or normalized.startswith("/"):
            self._send_text(403, "Invalid path")
            return

        # Only allow files under known directories, plus fee_estimates.dat
        if not any(normalized.startswith(p) for p in ALLOWED_PREFIXES):
            if normalized not in ("fee_estimates.dat",):
                self._send_text(403, f"Path not in allowed directories: {normalized}")
                return

        cfg = self.server.relay_config
        bitcoin_dir = get_bitcoin_dir(cfg)
        file_path = bitcoin_dir / normalized

        if not file_path.exists() or not file_path.is_file():
            self._send_text(404, f"File not found: {normalized}")
            return

        # Resolve to ensure we're still under bitcoin_dir
        try:
            file_path.resolve().relative_to(bitcoin_dir.resolve())
        except ValueError:
            self._send_text(403, "Path traversal detected")
            return

        file_size = file_path.stat().st_size
        # A receiver pulls a few files at once, so the ceiling sits well above
        # one honest client and well below what would exhaust threads
        ceiling = self.server.relay_config.get("relay", {}).get("max_concurrent", 4) * 8
        with self.server._transfers_lock:
            if self.server.active_transfers >= ceiling:
                busy = True
            else:
                busy = False
                self.server.active_transfers += 1
        if busy:
            self._send_text(503, "Too many downloads in progress. Try again shortly.")
            return
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(file_size))
            self.send_header("Connection", "close")
            self.end_headers()

            with open(file_path, "rb") as f:
                buf_size = 65536
                while True:
                    chunk = f.read(buf_size)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            logger.warning(f"Client disconnected or stalled during transfer: {normalized}")
        finally:
            with self.server._transfers_lock:
                self.server.active_transfers -= 1

    # -- Helpers --

    def _send_signed(self, code: int, data: dict):
        """JSON signed with the relay's share code, for phones to check."""
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header(share_auth.MAC_HEADER, share_auth.mac(self.server.share_code, body))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, code: int, data: dict):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, code: int, text: str, content_type: str = "text/plain"):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


class RelayHTTPServer(ThreadingMixIn, HTTPServer):
    """Threaded HTTP server with relay state."""
    daemon_threads = True
    allow_reuse_address = True

    # Every connection gets a thread, so there is a ceiling on how many are open
    MAX_CONNECTIONS = 96

    def process_request(self, request, client_address):
        with self._conn_lock:
            full = self._open_connections >= self.MAX_CONNECTIONS
            if not full:
                self._open_connections += 1
        if full:
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._conn_lock:
                self._open_connections -= 1

    def __init__(self, *args, relay_config=None, config_path=None, state_dir=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.relay_config = relay_config or {}
        self.config_path = config_path
        self.active_transfers = 0
        self._transfers_lock = threading.Lock()
        self._open_connections = 0
        self._conn_lock = threading.Lock()
        self.fetch_lock = threading.Lock()
        self.onion_address = None
        self.fetch_status = None
        self.state_dir = Path(state_dir) if state_dir is not None else BASE_DIR
        here = self.state_dir
        # Phones need this code (it's in the startup QR) to accept the relay's files
        self.share_code = share_auth.load_or_create_secret(here / "relay_key.txt", share_auth.new_code)
        self.fetch_token = share_auth.load_or_create_secret(here / "fetch_token.txt", lambda: secrets.token_hex(16))
        self.hashes = share_auth.HashCache(here / "hash_cache.json")
        self.manifest_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Pocket Node Relay Server")
    parser.add_argument("-c", "--config", default="config.yaml", help="Config file path")
    parser.add_argument("--host", default=None, help="Override bind host")
    parser.add_argument("--port", type=_port_arg, default=None, help="Override bind port")
    parser.add_argument("--version", action="version", version=f"Pocket Node Relay {__version__}")
    parser.add_argument("--check-config", action="store_true", help="Validate the config and exit")
    args = parser.parse_args()

    config_path = Path(args.config).expanduser()
    try:
        cfg = load_config(str(config_path))
    except ConfigError as e:
        print(f"Config error: {e}", file=sys.stderr)
        sys.exit(1)

    if args.check_config:
        datadir = get_bitcoin_dir(cfg)
        if not datadir.exists():
            print(f"Config error: bitcoin_datadir does not exist: {datadir}", file=sys.stderr)
            sys.exit(1)
        print(f"Config OK: {config_path} (serving {datadir})")
        sys.exit(0)

    # Logging
    log_level = cfg.get("log_level", "INFO").upper()
    logging.basicConfig(
        level=getattr(logging, log_level, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    # Validate bitcoin datadir
    bitcoin_dir = get_bitcoin_dir(cfg)
    if not bitcoin_dir.exists():
        logger.error(f"Bitcoin data directory not found: {bitcoin_dir}")
        sys.exit(1)

    chainstate_dir = bitcoin_dir / "chainstate"
    if not chainstate_dir.exists():
        logger.warning(f"Chainstate directory not found: {chainstate_dir}")
        logger.warning("The relay will start but has nothing to serve until a copy is fetched from a phone (POST /fetch).")

    # Server config
    host = args.host if args.host is not None else cfg["server"].get("host", "127.0.0.1")
    port = args.port if args.port is not None else cfg["server"].get("port", 8432)

    # Show startup info
    height = get_chain_height(bitcoin_dir)
    filters = has_block_filters(bitcoin_dir)
    logger.info(f"Bitcoin datadir: {bitcoin_dir}")
    logger.info(f"Chain height: {height:,}")
    logger.info(f"Block filters: {'yes' if filters else 'no'}")

    # Check for .onion address
    tor_cfg = cfg.get("tor", {})
    if tor_cfg.get("enabled"):
        hs_dir = Path(tor_cfg.get("hidden_service_dir", "/var/lib/tor/pocket-relay"))
        hostname_file = hs_dir / "hostname"
        try:
            if hostname_file.exists():
                onion = hostname_file.read_text().strip()
                logger.info(f"Tor hidden service: {onion}:{tor_cfg.get('hidden_service_port', 8432)}")
            else:
                logger.info("Tor hidden service configured but hostname not yet generated.")
                logger.info("Start Tor and the hostname file will be created.")
        except PermissionError:
            # /var/lib/tor is 700/600 (debian-tor only), so being in the
            # debian-tor group does NOT grant read — Tor hardens it on purpose.
            # Use the cached copy if present; otherwise it's purely cosmetic,
            # the hidden service runs via system Tor regardless.
            fallback = Path("onion_address.txt")
            if fallback.exists():
                logger.info(f"Tor hidden service: {fallback.read_text().strip()}:{tor_cfg.get('hidden_service_port', 8432)}")
            else:
                logger.info("Tor hidden service active (onion not readable here; runs via system Tor regardless).")

    # Start server
    server = RelayHTTPServer(
        (host, port), RelayHandler, relay_config=cfg,
        config_path=config_path.resolve(), state_dir=BASE_DIR,
    )

    # Hash everything once in the background so the first phone doesn't wait
    def warm_hashes():
        try:
            with server.manifest_lock:
                build_manifest(bitcoin_dir, hashes=server.hashes)
            logger.info("File hashes ready")
        except Exception as e:
            logger.warning(f"Could not hash files yet: {e}")
    threading.Thread(target=warm_hashes, daemon=True).start()

    # Store onion address if available
    if tor_cfg.get("enabled"):
        hs_dir2 = Path(tor_cfg.get("hidden_service_dir", "/var/lib/tor/pocket-relay"))
        try:
            hf = hs_dir2 / "hostname"
            if hf.exists():
                server.onion_address = hf.read_text().strip()
        except PermissionError:
            # Fallback: read from cached copy
            fallback = Path("onion_address.txt")
            if fallback.exists():
                server.onion_address = fallback.read_text().strip()
        except Exception:
            pass

    # Render a scannable QR of the connect payload so anyone watching the
    # relay log/console can add it in Pocket Node (Nearby node) by scanning.
    onion = getattr(server, "onion_address", None)
    if onion:
        qr_payload = json.dumps(
            {"host": onion, "port": tor_cfg.get("hidden_service_port", 8432), "key": server.share_code},
            separators=(",", ":"),
        )
        try:
            import io
            import qrcode
            qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, border=2)
            qr.add_data(qr_payload)
            qr.make(fit=True)
            def _ascii(inv):
                b = io.StringIO()
                qr.print_ascii(out=b, invert=inv)
                return b.getvalue()
            # Print both polarities: one scans on a dark terminal, the other
            # on a light/white one. Whichever looks right for your background.
            print(
                "\nScan in Pocket Node -> Nearby node to add this relay over Tor.\n"
                "One of the two below will scan, depending on terminal background:\n\n"
                "[A] dark-background terminal:\n\n" + _ascii(True)
                + "\n[B] light / white-background terminal:\n\n" + _ascii(False)
                + "\nPayload: " + qr_payload + "\n",
                flush=True,
            )
        except ImportError:
            logger.info("Relay connect payload (pip install qrcode to render a QR): " + qr_payload)

    def shutdown_handler(sig, frame):
        logger.info("Shutting down...")
        # Run shutdown() off the main thread. The main thread is blocked in
        # serve_forever(), and shutdown() waits for serve_forever() to return,
        # so calling it inline deadlocks — SIGINT/SIGTERM hung until SIGKILL.
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)

    logger.info(f"Relay server listening on {host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        logger.info("Server stopped.")


if __name__ == "__main__":
    main()
