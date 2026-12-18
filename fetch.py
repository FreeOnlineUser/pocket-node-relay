#!/usr/bin/env python3
"""
Fetch chainstate from a phone's ShareServer.

Acts as the receiving side of phone-to-phone sharing.
Downloads manifest, then all files into the local data directory
so the relay can serve them to other phones.

Usage:
    python3 fetch.py <phone-ip> [--port 8432] [--no-filters] [--resume] [--parallel 4]
    python3 fetch.py 10.0.1.42
    python3 fetch.py 10.0.1.42 --resume --parallel 8
"""

import argparse
import hashlib
import json
import math
import os
import re
import sys
import threading
import time
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import yaml

import share_auth

__version__ = "0.1.0"

# chain_height.json and peer_limits.json live beside fetch.py/relay.py, the
# same directory relay_key.txt and hash_cache.json use, whatever the caller's
# working directory is.
BASE_DIR = Path(__file__).resolve().parent

# ---------------------------------------------------------------------------
# Shared progress state for parallel downloads
# ---------------------------------------------------------------------------

class ProgressTracker:
    def __init__(self, total_files: int, total_bytes: int):
        self.total_files = total_files
        self.total_bytes = total_bytes
        self.completed_files = 0
        self.completed_bytes = 0
        self.skipped_files = 0
        self.skipped_bytes = 0
        self.failed = []
        self.active = {}  # thread_id -> (path, downloaded, total)
        self.lock = threading.Lock()
        self.start_time = time.time()
        self._last_print = 0

    def skip(self, path: str, size: int):
        with self.lock:
            self.skipped_files += 1
            self.skipped_bytes += size

    def start_file(self, thread_id: int, path: str, size: int):
        with self.lock:
            self.active[thread_id] = (path, 0, size)

    def update_file(self, thread_id: int, downloaded: int):
        with self.lock:
            if thread_id in self.active:
                path, _, total = self.active[thread_id]
                self.active[thread_id] = (path, downloaded, total)
        self._maybe_print()

    def finish_file(self, thread_id: int, size: int):
        with self.lock:
            self.completed_files += 1
            self.completed_bytes += size
            self.active.pop(thread_id, None)
        self._maybe_print()

    def fail_file(self, thread_id: int, path: str):
        with self.lock:
            self.failed.append(path)
            self.active.pop(thread_id, None)

    def _maybe_print(self):
        now = time.time()
        if now - self._last_print < 0.5:
            return
        self._last_print = now

        with self.lock:
            done = self.completed_bytes + self.skipped_bytes
            # Add partial progress from active downloads
            for _, (_, downloaded, _) in self.active.items():
                done += downloaded

            elapsed = now - self.start_time
            speed = done / elapsed if elapsed > 0 else 0
            pct = (done * 100 // self.total_bytes) if self.total_bytes > 0 else 0
            n_done = self.completed_files + self.skipped_files
            n_active = len(self.active)

            # Show active file names (shortened)
            active_names = []
            for _, (path, dl, total) in self.active.items():
                name = path.split("/")[-1]
                if total > 0:
                    fpct = dl * 100 // total
                    active_names.append(f"{name} {fpct}%")
                else:
                    active_names.append(name)

        active_str = " | ".join(active_names[:4])
        if len(active_names) > 4:
            active_str += f" +{len(active_names) - 4}"

        print(f"\r  {pct:3d}%  {format_bytes(done)}/{format_bytes(self.total_bytes)}  "
              f"{format_speed(speed)}  "
              f"[{n_done}/{self.total_files}]  "
              f"{active_str}        ", end="", flush=True)


def load_config(path: str = "config.yaml"):
    try:
        with open(path) as f:
            cfg = yaml.safe_load(f)
    except OSError as e:
        print(f"Config error: cannot read {path}: {e.strerror or e}")
        sys.exit(1)
    except yaml.YAMLError as e:
        detail = str(e).splitlines()[0] if str(e) else type(e).__name__
        print(f"Config error: {path} is not valid YAML: {detail}")
        sys.exit(1)
    if not isinstance(cfg, dict) or not isinstance(cfg.get("bitcoin_datadir"), str) \
            or not cfg["bitcoin_datadir"].strip():
        print("Config error: bitcoin_datadir must be a non-empty path")
        sys.exit(1)
    return cfg


def format_bytes(b: int) -> str:
    if b < 1024:
        return f"{b} B"
    elif b < 1024 * 1024:
        return f"{b / 1024:.1f} KB"
    elif b < 1024 * 1024 * 1024:
        return f"{b / (1024 * 1024):.1f} MB"
    else:
        return f"{b / (1024 * 1024 * 1024):.2f} GB"


def format_speed(bps: float) -> str:
    if bps < 1024 * 1024:
        return f"{bps / 1024:.0f} KB/s"
    else:
        return f"{bps / (1024 * 1024):.1f} MB/s"


# A full node's file list is about 300 KB; nothing the phone sends as JSON is near these.
MAX_INFO_BYTES = 64 * 1024
MAX_SIGNED_BYTES = 8 * 1024 * 1024
MAX_FILE_BYTES = 1 << 30

MAX_FILES = 20000
MAX_TOTAL_BYTES = 80 << 30
# Left free on the disk whatever the phone's list says
FREE_RESERVE_BYTES = 2 << 30


def manifest_problem(files) -> str | None:
    """Why a file list must be refused, or None. Checked before anything is created."""
    if not isinstance(files, list):
        return "file list is not a list"
    if len(files) > MAX_FILES:
        return "too many files"
    seen = set()
    total = 0
    for f in files:
        if not isinstance(f, dict):
            return "file entry is not an object"
        path, size = f.get("path"), f.get("size")
        if not isinstance(path, str) or not is_allowed_path(path):
            return f"unexpected path {path!r}"
        # bool is an int in Python, so the type is checked exactly
        if type(size) is not int or not 0 <= size <= MAX_FILE_BYTES:
            return f"bad size for {path!r}"
        modified = f.get("lastModified")
        if modified is not None and (
            isinstance(modified, bool) or not isinstance(modified, (int, float))
            or not math.isfinite(modified) or modified < 0
        ):
            return f"bad lastModified for {path!r}"
        key = path.replace("\\", "/")
        if key in seen:
            return f"{path!r} is listed twice"
        seen.add(key)
        total += size
    if total > MAX_TOTAL_BYTES:
        return "total size too large"
    for needed in ("chainstate/CURRENT", "blocks/index/CURRENT"):
        if needed not in seen:
            return f"no {needed}"
    if not any(p.startswith("chainstate/MANIFEST-") for p in seen):
        return "no chainstate manifest"
    return None


def manifest_shape_problem(manifest) -> str | None:
    """Validate the envelope of a signed /manifest reply before reading it."""
    if not isinstance(manifest, dict):
        return "manifest is not an object"
    files = manifest.get("files")
    if not isinstance(files, list):
        return "manifest has no file list"
    total = manifest.get("totalSize")
    if type(total) is not int or total < 0:
        return "manifest has no valid totalSize"
    for entry in files:
        if not isinstance(entry, dict):
            return "manifest entry is not an object"
        if not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256", ""))):
            return f"manifest entry without a hash: {entry.get('path')!r}"
    return None


def info_problem(info) -> str | None:
    """Validate the /info reply the fetch prints before asking for files."""
    if not isinstance(info, dict):
        return "/info reply is not an object"
    if not isinstance(info.get("version"), str):
        return "missing or invalid version"
    if type(info.get("chainHeight")) is not int or info["chainHeight"] < 0:
        return "missing or invalid chainHeight"
    for key in ("activeTransfers", "maxConcurrent"):
        if type(info.get(key)) is not int or info[key] < 0:
            return f"missing or invalid {key}"
    if "hasFilters" in info and type(info["hasFilters"]) is not bool:
        return "invalid hasFilters"
    return None


def read_capped(resp, limit: int) -> bytes:
    """Read a whole body, refusing one longer than limit whatever length it declares."""
    body = resp.read(limit + 1)
    if len(body) > limit:
        raise ValueError(f"reply larger than {limit} bytes")
    return body


def get_info(host: str, port: int) -> dict:
    url = f"http://{host}:{port}/info"
    try:
        req = urllib.request.urlopen(url, timeout=5)
        info = json.loads(read_capped(req, MAX_INFO_BYTES))
    except Exception as e:
        print(f"Failed to connect to {host}:{port}: {e}")
        sys.exit(1)
    problem = info_problem(info)
    if problem:
        print(f"The phone's /info reply is not usable ({problem}).")
        sys.exit(1)
    return info


def read_signed(resp, key: str) -> bytes:
    """Body of a response signed with the sharing phone's code, or exit."""
    try:
        body = read_capped(resp, MAX_SIGNED_BYTES)
    except ValueError as e:
        print(f"The phone's reply was too large: {e}")
        sys.exit(1)
    sig = resp.headers.get(share_auth.MAC_HEADER)
    if not sig:
        print("The phone runs an older Pocket Node that doesn't sign its files. Update it first.")
        sys.exit(1)
    if not share_auth.verify(key, body, sig):
        print("The code doesn't match this phone. Check the code under its QR.")
        sys.exit(1)
    return body


def get_manifest(host: str, port: int, key: str) -> dict:
    url = f"http://{host}:{port}/manifest"
    try:
        # The phone hashes every file before it answers, which takes minutes
        req = urllib.request.urlopen(url, timeout=31 * 60)
        manifest = json.loads(read_signed(req, key))
        problem = manifest_shape_problem(manifest)
        if problem:
            print(f"The phone's file list is not valid ({problem}).")
            sys.exit(1)
        return manifest
    except urllib.error.HTTPError as e:
        if e.code == 503:
            # An error body is not signed, so only a short piece of it is read
            print(f"Server busy: {e.read(300).decode(errors='replace')}")
        else:
            print(f"Failed to get manifest: HTTP {e.code}")
        sys.exit(1)
    except Exception as e:
        print(f"Failed to get manifest: {e}")
        sys.exit(1)


_NODE_ID = re.compile(r"^0[23][0-9a-f]{64}$")


def public_peer_limits(limits: dict) -> dict:
    """Keep only the channel minimums peers announced when they rejected an open.

    A phone's store also records channels that really opened (marked _ceiling),
    and those reveal who the phone has channels with and for how much.
    """
    out = {}
    for key, value in limits.items():
        if not _NODE_ID.match(key):
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            continue
        if not math.isfinite(value) or value <= 0:
            continue
        if limits.get(f"{key}_ceiling") is True:
            continue
        out[key] = int(value)
        out[f"{key}_floor"] = limits.get(f"{key}_floor") is True
    return out


def fetch_peer_limits(host: str, port: int, data_dir: Path, key: str):
    url = f"http://{host}:{port}/peer-limits"
    try:
        req = urllib.request.urlopen(url, timeout=5)
        body = read_capped(req, MAX_SIGNED_BYTES)
        if not share_auth.verify(key, body, req.headers.get(share_auth.MAC_HEADER)):
            print("  Ignoring unsigned peer limits")
            return
        limits = public_peer_limits(json.loads(body))
        if limits:
            limits_file = BASE_DIR / "peer_limits.json"
            existing = {}
            if limits_file.exists():
                try:
                    loaded = json.loads(limits_file.read_text())
                    if isinstance(loaded, dict):
                        existing = loaded
                except Exception:
                    pass
            merged = 0
            for key, value in limits.items():
                old = existing.get(key)
                if isinstance(value, bool):
                    # Booleans: always take new value
                    if old != value:
                        existing[key] = value
                        merged += 1
                elif isinstance(value, (int, float)):
                    # Numbers: keep the larger value
                    if old is None or (isinstance(old, (int, float)) and value > old):
                        existing[key] = value
                        merged += 1
            share_auth.write_json_atomic(limits_file, public_peer_limits(existing))
            if merged:
                print(f"  Merged {merged} peer channel limits")
    except Exception:
        pass


def start_session(host: str, port: int, total_files: int):
    """Tell the sender how many files we'll download (for progress display)."""
    url = f"http://{host}:{port}/start-session"
    try:
        data = json.dumps({"totalFiles": total_files}).encode()
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5)
    except Exception:
        pass  # Non-critical, sender just won't show total progress


def complete_session(host: str, port: int):
    """Tell the sender we're done downloading (triggers '✅ Freedom shared!')."""
    url = f"http://{host}:{port}/complete"
    try:
        req = urllib.request.Request(url, data=b'{}', headers={"Content-Type": "application/json"})
        resp = urllib.request.urlopen(req, timeout=10)
        print(f"  Session complete signal sent (HTTP {resp.status})")
    except Exception as e:
        print(f"  \u26a0\ufe0f  Failed to send completion signal: {e}")


ALLOWED_PREFIXES = ("chainstate/", "blocks/", "indexes/")


def is_allowed_path(path: str) -> bool:
    """The manifest comes from the sending phone, so check every path before
    writing it: without this a hostile sender could write anywhere the relay
    user can, ~/.ssh/authorized_keys included."""
    p = path.replace("\\", "/")
    if not p or p.startswith("/") or "\0" in p:
        return False
    if any(seg in ("", ".", "..") for seg in p.split("/")):
        return False
    return p == "fee_estimates.dat" or p.startswith(ALLOWED_PREFIXES)


def inside(dest: Path, data_dir: Path) -> bool:
    try:
        dest.resolve().relative_to(data_dir.resolve())
        return True
    except ValueError:
        return False


def download_one(host: str, port: int, file_path: str, dest: Path, 
                 file_size: int, tracker: ProgressTracker, file_mtime: int = None,
                 sha256: str = None) -> bool:
    """Download a single file. Called from thread pool."""
    thread_id = threading.get_ident()
    url = f"http://{host}:{port}/file/{file_path}"
    dest.parent.mkdir(parents=True, exist_ok=True)

    tracker.start_file(thread_id, file_path, file_size)
    try:
        req = urllib.request.urlopen(url, timeout=60)
        buf_size = 65536
        downloaded = 0
        digest = hashlib.sha256()

        part = dest.with_name(dest.name + f".part{thread_id}")
        with open(part, "xb") as f:
            while True:
                chunk = req.read(buf_size)
                if not chunk:
                    break
                downloaded += len(chunk)
                # The signed list fixes the size; more than that is not the file
                if downloaded > file_size:
                    raise ValueError(f"{file_path} is longer than the phone listed")
                f.write(chunk)
                digest.update(chunk)
                if downloaded % (256 * 1024) < buf_size:
                    tracker.update_file(thread_id, downloaded)

        if digest.hexdigest() != sha256:
            raise ValueError(f"hash mismatch on {file_path}")

        # Set local mtime to match source (for future incremental checks).
        # The timestamp comes from the phone: if the OS refuses it, keep the
        # verified file instead of failing a download that already matched.
        if file_mtime is not None:
            try:
                mtime_sec = file_mtime / 1000.0
                os.utime(part, (mtime_sec, mtime_sec))
            except (OSError, OverflowError, ValueError, TypeError):
                pass
        os.rename(part, dest)

        tracker.finish_file(thread_id, file_size)
        return True
    except Exception:
        tracker.fail_file(thread_id, file_path)
        # Remove the partial download. dest itself is never touched here: it is
        # either absent or a link to a file in the served copy.
        try:
            part = dest.with_name(dest.name + f".part{thread_id}")
            if part.exists():
                part.unlink()
        except Exception:
            pass
        return False


def bitcoind_holds(data_dir: Path) -> bool:
    """True when a running bitcoind has this folder as its data directory.

    Bitcoin Core keeps a write lock on <datadir>/.lock for as long as it runs.
    That lock is flock(2), not a POSIX record lock, so the probe must use
    fcntl.flock too: trying fcntl.lockf on the same file succeeds even while a
    node holds it, and the guard would let a fetch wipe a live datadir.
    The relay's folder is a served copy, not a node's data directory: a fetch
    replaces chainstate and blocks, which must never happen under a live node.
    """
    import fcntl
    try:
        fd = os.open(data_dir / ".lock", os.O_RDWR)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except OSError:
        return True
    finally:
        os.close(fd)


def _port_value(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"port must be an integer 1-65535, got {value!r}")
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port must be 1-65535, got {port}")
    return port


def _parallel_value(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"parallel downloads must be an integer >= 1, got {value!r}")
    if n < 1:
        raise argparse.ArgumentTypeError(f"parallel downloads must be >= 1, got {n}")
    return n


def main():
    parser = argparse.ArgumentParser(description="Fetch chainstate from a phone's ShareServer")
    parser.add_argument("host", help="Phone IP address or hostname")
    parser.add_argument("--port", type=_port_value, default=8432, help="ShareServer port (default: 8432)")
    parser.add_argument("--version", action="version", version=f"Pocket Node Relay fetch {__version__}")
    parser.add_argument("--no-filters", action="store_true", help="Skip block filter download")
    parser.add_argument("-c", "--config", default="config.yaml", help="Config file path")
    parser.add_argument("--clean", action="store_true", help="Delete existing data before downloading")
    parser.add_argument("--full", action="store_true", help="Re-download all files (default: incremental, skip unchanged)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Check the phone, key and signed file list, then exit without writing anything")
    parser.add_argument("--parallel", "-j", type=_parallel_value, default=4, help="Parallel downloads (default: 4)")
    parser.add_argument("--key", required=True, help="The code shown under the sharing phone's QR")
    args = parser.parse_args()

    cfg = load_config(args.config)
    data_dir = Path(cfg["bitcoin_datadir"]).expanduser()
    key = share_auth.normalize_code(args.key)
    if not key:
        print("--key must be the 16-character code shown under the phone's QR")
        sys.exit(1)
    if bitcoind_holds(data_dir):
        print(f"A bitcoind is running on {data_dir}. The relay needs a folder of its own "
              "(bitcoin_datadir in config.yaml). Nothing was changed.")
        sys.exit(1)

    # Connect and show info
    print(f"Connecting to {args.host}:{args.port}...")
    info = get_info(args.host, args.port)

    print(f"\n  Node found:")
    print(f"    Version:     {info['version']}")
    print(f"    Block height: {info['chainHeight']:,}")
    print(f"    Filters:     {'yes' if info.get('hasFilters') else 'no'}")
    print(f"    Transfers:   {info['activeTransfers']}/{info['maxConcurrent']}")
    print()

    # Get manifest
    print("Fetching file list...")
    manifest = get_manifest(args.host, args.port, key)
    files = manifest["files"]
    total_size = manifest["totalSize"]

    # Filter out block filters if requested
    if args.no_filters:
        files = [f for f in files if not f["path"].startswith("indexes/")]
        total_size = sum(f["size"] for f in files)

    print(f"  {len(files)} files, {format_bytes(total_size)} total")

    # Checked before anything local is wiped: an empty or absurd list would
    # otherwise delete the chainstate and put nothing in its place
    problem = manifest_problem(files)
    if problem:
        print(f"The phone's file list is not valid ({problem}). Nothing was changed.")
        sys.exit(1)
    total_size = sum(f["size"] for f in files)

    if args.dry_run:
        print(f"  Dry run: the phone's signed file list is valid; would fetch "
              f"{len(files)} files ({format_bytes(total_size)}). Nothing was changed.")
        return

    # Nothing live is touched until every file has arrived and passed its hash.
    # The new copy is built in its own generation folder beside the served one
    # (share_auth.live_dir), so the relay keeps serving the old copy meanwhile
    # and keeps it if this fetch fails.
    import fcntl
    import shutil
    data_dir.mkdir(parents=True, exist_ok=True)

    # One fetch at a time per data directory, whoever started it
    lock_file = open(data_dir / ".fetch.lock", "w")
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("Another fetch is already running on this data directory.")
        sys.exit(1)

    live = share_auth.live_dir(data_dir)
    # Clear out anything an earlier fetch left behind, never the copy in use
    for leftover in data_dir.iterdir():
        stale_gen = leftover.name.startswith(share_auth.GENERATION_PREFIX) and leftover != live
        if stale_gen or leftover.name in (".incoming", ".old", ".current.tmp"):
            if leftover.is_dir() and not leftover.is_symlink():
                shutil.rmtree(leftover)
            else:
                leftover.unlink()
    stage = data_dir / f"{share_auth.GENERATION_PREFIX}{int(time.time())}-{os.getpid()}"
    stage.mkdir()

    # Fetch peer limits
    fetch_peer_limits(args.host, args.port, data_dir, key)

    # Build the staged copy: unchanged files are hard-linked from the live copy
    # (no download, no extra disk), everything else is downloaded
    download_list = []
    skip_bytes = 0
    skip_count = 0
    for file_info in files:
        file_path = file_info["path"]
        file_size = file_info["size"]
        if not is_allowed_path(file_path):
            print(f"Refusing manifest entry outside the allowed directories: {file_path!r}")
            sys.exit(1)
        dest = stage / file_path
        if not inside(dest, stage):
            print(f"Refusing path that resolves outside {stage}: {file_path!r}")
            sys.exit(1)
        dest.parent.mkdir(parents=True, exist_ok=True)

        live_file = live / file_path
        # Chainstate and block index always come fresh, as one matched set
        is_critical = file_path.startswith("chainstate/") or file_path.startswith("blocks/index/")
        if (not is_critical and not args.full and live_file.is_file() and not live_file.is_symlink()
                and live_file.stat().st_size == file_size
                and share_auth.sha256_file(live_file) == file_info["sha256"]):
            try:
                os.link(live_file, dest)
            except OSError:
                shutil.copy2(live_file, dest)
            skip_bytes += file_size
            skip_count += 1
            continue
        download_list.append((file_path, file_size, dest, file_info.get("lastModified")))

    if skip_count:
        print(f"  Reusing {skip_count} unchanged files ({format_bytes(skip_bytes)})")

    remaining = sum(s for _, s, _, _ in download_list)
    free = shutil.disk_usage(data_dir).free
    if remaining + FREE_RESERVE_BYTES > free:
        shutil.rmtree(stage, ignore_errors=True)
        print(f"Not enough free space: {format_bytes(remaining)} to download, {format_bytes(free)} free.")
        sys.exit(1)
    print(f"  Downloading {len(download_list)} files ({format_bytes(remaining)})")
    print(f"  Parallel: {args.parallel} connections")
    print()

    # Announce session to sender for progress tracking
    start_session(args.host, args.port, len(download_list))

    # Parallel download
    hashes = {fi["path"]: fi["sha256"] for fi in files}
    tracker = ProgressTracker(len(files), total_size)
    tracker.skipped_files = skip_count
    tracker.skipped_bytes = skip_bytes

    with ThreadPoolExecutor(max_workers=args.parallel) as pool:
        futures = {}
        for file_path, file_size, dest, file_mtime in download_list:
            fut = pool.submit(download_one, args.host, args.port, file_path, dest, file_size, tracker, file_mtime,
                              hashes[file_path])
            futures[fut] = file_path

        for fut in as_completed(futures):
            # A worker that died without recording a failure still counts as one
            if fut.exception() is not None or fut.result() is not True:
                if futures[fut] not in tracker.failed:
                    tracker.failed.append(futures[fut])

    print()  # newline after progress line

    # Summary
    elapsed = time.time() - tracker.start_time
    total_done = tracker.completed_bytes + tracker.skipped_bytes
    avg_speed = tracker.completed_bytes / elapsed if elapsed > 0 else 0

    # Tell sender we're done (always, even if some files failed)
    complete_session(args.host, args.port)

    if not tracker.failed:
        # Every file is in place and verified. Point "current" at the new
        # generation: one rename, so readers never see part of each copy.
        tmp_link = data_dir / ".current.tmp"
        if tmp_link.is_symlink() or tmp_link.exists():
            tmp_link.unlink()
        os.symlink(stage.name, tmp_link)
        os.replace(tmp_link, data_dir / share_auth.CURRENT_LINK)
        dir_fd = os.open(data_dir, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        print("  New copy is now the one being served")

        # Retire the copy that was in use. Files the new copy reused are hard
        # links, so removing the old names frees only what really changed.
        if live == data_dir:
            for name in ("chainstate", "blocks", "indexes"):
                if (data_dir / name).is_dir():
                    shutil.rmtree(data_dir / name)
            if (data_dir / "fee_estimates.dat").is_file():
                (data_dir / "fee_estimates.dat").unlink()
        else:
            shutil.rmtree(live, ignore_errors=True)

        # Height and freshness describe the copy now served, so they are only
        # written once it is
        share_auth.write_json_atomic(BASE_DIR / "chain_height.json", {
            "chainHeight": info.get("chainHeight", 0),
            "version": info.get("version", "unknown"),
            "fetchedAt": time.strftime("%Y-%m-%dT%H:%M:%S"),
        })
    else:
        shutil.rmtree(stage, ignore_errors=True)
        print("  The served copy was left as it was")

    print()
    print("=" * 50)
    if tracker.skipped_files:
        print(f"  Skipped:  {tracker.skipped_files} existing files ({format_bytes(tracker.skipped_bytes)})")
    if not tracker.failed:
        print(f"✅ Download complete!")
    else:
        print(f"⚠️  {len(tracker.failed)} files failed (run the fetch again to retry)")
        for f in tracker.failed[:20]:
            print(f"    - {f}")
        if len(tracker.failed) > 20:
            print(f"    ... and {len(tracker.failed) - 20} more")
    print(f"  Downloaded: {format_bytes(tracker.completed_bytes)} in {elapsed:.1f}s ({format_speed(avg_speed)})")
    print(f"  Total:      {format_bytes(total_done)} / {format_bytes(total_size)}")
    print(f"  Stored:     {data_dir}")
    print()

    print()
    if tracker.failed:
        # The relay reads the exit status: a partial copy must not be reported as done
        sys.exit(1)
    print("The relay is now ready to serve this chainstate to other phones.")
    print(f"  .onion address: check /var/lib/tor/pocket-relay/hostname")


if __name__ == "__main__":
    main()
