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


def load_config(path: str = "config.yaml") -> dict:
    if not os.path.exists(path):
        print(f"Config file not found: {path}")
        sys.exit(1)
    with open(path) as f:
        return yaml.safe_load(f)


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
        return json.loads(read_capped(req, MAX_INFO_BYTES))
    except Exception as e:
        print(f"Failed to connect to {host}:{port}: {e}")
        sys.exit(1)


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
        for entry in manifest["files"]:
            if not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256", ""))):
                print(f"Manifest entry without a hash: {entry.get('path')!r}")
                sys.exit(1)
        return manifest
    except urllib.error.HTTPError as e:
        if e.code == 503:
            print(f"Server busy: {e.read().decode()}")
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
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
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
        body = req.read()
        if not share_auth.verify(key, body, req.headers.get(share_auth.MAC_HEADER)):
            print("  Ignoring unsigned peer limits")
            return
        limits = public_peer_limits(json.loads(body))
        if limits:
            limits_file = Path("peer_limits.json")
            existing = {}
            if limits_file.exists():
                try:
                    existing = json.loads(limits_file.read_text())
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
            limits_file.write_text(json.dumps(public_peer_limits(existing), indent=2))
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

        with open(dest, "wb") as f:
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

        # Set local mtime to match source (for future incremental checks)
        if file_mtime is not None:
            mtime_sec = file_mtime / 1000.0
            os.utime(dest, (mtime_sec, mtime_sec))

        tracker.finish_file(thread_id, file_size)
        return True
    except Exception:
        tracker.fail_file(thread_id, file_path)
        # Remove partial file
        try:
            if dest.exists():
                dest.unlink()
        except Exception:
            pass
        return False


def main():
    parser = argparse.ArgumentParser(description="Fetch chainstate from a phone's ShareServer")
    parser.add_argument("host", help="Phone IP address or hostname")
    parser.add_argument("--port", type=int, default=8432, help="ShareServer port (default: 8432)")
    parser.add_argument("--no-filters", action="store_true", help="Skip block filter download")
    parser.add_argument("-c", "--config", default="config.yaml", help="Config file path")
    parser.add_argument("--clean", action="store_true", help="Delete existing data before downloading")
    parser.add_argument("--full", action="store_true", help="Re-download all files (default: incremental, skip unchanged)")
    parser.add_argument("--parallel", "-j", type=int, default=4, help="Parallel downloads (default: 4)")
    parser.add_argument("--key", required=True, help="The code shown under the sharing phone's QR")
    args = parser.parse_args()

    cfg = load_config(args.config)
    data_dir = Path(cfg["bitcoin_datadir"]).expanduser()
    key = share_auth.normalize_code(args.key)
    if not key:
        print("--key must be the 16-character code shown under the phone's QR")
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
    sizes_ok = all(isinstance(f.get("size"), int) and 0 <= f["size"] <= MAX_FILE_BYTES for f in files)
    if not sizes_ok or len(files) > 20000 or not any(f["path"].startswith("chainstate/") for f in files):
        print("The phone's file list is not valid. Nothing was changed.")
        sys.exit(1)

    # Always wipe chainstate + blocks/index — these are consistency-critical
    # and must come from the same snapshot
    import shutil
    for subdir in ("chainstate", "blocks/index"):
        p = data_dir / subdir
        if p.exists():
            shutil.rmtree(p)
            print(f"  Cleaned {p}")

    # --clean also wipes blocks + indexes (the large stuff)
    if args.clean and data_dir.exists():
        for subdir in ("blocks", "indexes"):
            p = data_dir / subdir
            if p.exists():
                shutil.rmtree(p)
                print(f"  Cleaned {p}")

    # Ensure data directory exists
    data_dir.mkdir(parents=True, exist_ok=True)

    # Fetch peer limits
    fetch_peer_limits(args.host, args.port, data_dir, key)

    # Build download list — incremental by default (skip unchanged files)
    manifest_paths = set()
    download_list = []
    skip_bytes = 0
    skip_count = 0
    for file_info in files:
        file_path = file_info["path"]
        file_size = file_info["size"]
        if not is_allowed_path(file_path):
            print(f"Refusing manifest entry outside the allowed directories: {file_path!r}")
            sys.exit(1)
        dest = data_dir / file_path
        if not inside(dest, data_dir):
            print(f"Refusing path that resolves outside {data_dir}: {file_path!r}")
            sys.exit(1)
        manifest_paths.add(file_path)

        # Always re-download chainstate (consistency-critical, never skip)
        is_critical = file_path.startswith("chainstate/") or file_path.startswith("blocks/index/")
        if (not is_critical and not args.full and dest.exists() and dest.stat().st_size == file_size
                and share_auth.sha256_file(dest) == file_info["sha256"]):
            # Also check lastModified if the manifest provides it
            file_mtime = file_info.get("lastModified")
            if file_mtime is not None:
                local_mtime = int(dest.stat().st_mtime * 1000)  # ms
                if abs(local_mtime - file_mtime) > 1000:  # >1s difference
                    download_list.append((file_path, file_size, dest, file_mtime))
                    continue
            skip_bytes += file_size
            skip_count += 1
            continue
        file_mtime = file_info.get("lastModified")
        download_list.append((file_path, file_size, dest, file_mtime))

    if skip_count:
        print(f"  Skipping {skip_count} unchanged files ({format_bytes(skip_bytes)})")

    # Note: stale file cleanup runs AFTER successful download (see below)

    remaining = sum(s for _, s, _, _ in download_list)
    print(f"  Downloading {len(download_list)} files ({format_bytes(remaining)})")
    print(f"  Parallel: {args.parallel} connections")
    print()

    if not download_list:
        print("✅ Nothing to download — all files present.")
        return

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
            pass  # Results tracked by ProgressTracker

    print()  # newline after progress line

    # Summary
    elapsed = time.time() - tracker.start_time
    total_done = tracker.completed_bytes + tracker.skipped_bytes
    avg_speed = tracker.completed_bytes / elapsed if elapsed > 0 else 0

    # Tell sender we're done (always, even if some files failed)
    complete_session(args.host, args.port)

    if not tracker.failed:
        # Clean up stale files only after successful download
        # Only clean dirs that have files in the manifest (don't touch others)
        manifest_dirs = set()
        for p in manifest_paths:
            parts = p.split("/")
            if len(parts) > 1:
                manifest_dirs.add(parts[0])  # e.g. "chainstate", "blocks", "indexes"
        
        stale_count = 0
        for top_dir in manifest_dirs:
            local_dir = data_dir / top_dir
            if not local_dir.exists():
                continue
            for f in local_dir.rglob("*"):
                if f.is_file():
                    rel = str(f.relative_to(data_dir))
                    if rel not in manifest_paths:
                        f.unlink()
                        stale_count += 1
        if stale_count:
            print(f"  Cleaned {stale_count} stale files")

    print()
    print("=" * 50)
    if tracker.skipped_files:
        print(f"  Skipped:  {tracker.skipped_files} existing files ({format_bytes(tracker.skipped_bytes)})")
    if not tracker.failed:
        print(f"✅ Download complete!")
    else:
        print(f"⚠️  {len(tracker.failed)} files failed (re-run with --resume to retry)")
        for f in tracker.failed[:20]:
            print(f"    - {f}")
        if len(tracker.failed) > 20:
            print(f"    ... and {len(tracker.failed) - 20} more")
    print(f"  Downloaded: {format_bytes(tracker.completed_bytes)} in {elapsed:.1f}s ({format_speed(avg_speed)})")
    print(f"  Total:      {format_bytes(total_done)} / {format_bytes(total_size)}")
    print(f"  Stored:     {data_dir}")
    print()
    # Save chain height for the relay to serve
    height_file = Path("chain_height.json")
    height_file.write_text(json.dumps({
        "chainHeight": info.get("chainHeight", 0),
        "version": info.get("version", "unknown"),
        "fetchedAt": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }, indent=2))
    print(f"  Height:   {info.get('chainHeight', 0):,} (saved to chain_height.json)")

    print()
    if tracker.failed:
        # The relay reads the exit status: a partial copy must not be reported as done
        sys.exit(1)
    print("The relay is now ready to serve this chainstate to other phones.")
    print(f"  .onion address: check /var/lib/tor/pocket-relay/hostname")


if __name__ == "__main__":
    main()
