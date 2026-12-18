# Pocket Node Relay

Headless chainstate relay server for [Bitcoin Pocket Node](https://github.com/FreeOnlineUser/bitcoin-pocket-node).

Serves a copy of the Bitcoin chainstate over Tor so Pocket Node phones can bootstrap from a relay you run yourself. Speaks the same HTTP protocol as the phone-to-phone sharing feature.

## What It Does

- Holds a copy of the chainstate and recent blocks fetched from a phone that is sharing (`POST /fetch`)
- Serves chainstate snapshots via the same HTTP API the app uses for phone-to-phone sharing
- Exposes the server as a Tor hidden service (`.onion` address)
- Pocket Node's existing `ShareClient` connects without modification

## Endpoints (same as phone ShareServer)

| Endpoint | Description |
|---|---|
| `GET /` | Landing page (browser-friendly) |
| `GET /info` | Node info: height, version, filters |
| `GET /manifest` | File list with sizes and a SHA-256 per file, signed (see below) |
| `GET /file/{path}` | Individual file download |
| `GET /peer-limits` | Channel minimums peers announced when rejecting an open, signed |
| `POST /fetch` | Pull a new chainstate from a sharing phone (local network, token needed) |

## Codes and signatures

Phones only accept files they can check. The relay keeps a 16-character code
in `relay_key.txt` (created on first start) and prints it in the startup QR,
`{"host": "<onion>", "port": 8432, "key": "<code>"}`. It signs `/manifest`
and `/peer-limits` with HMAC-SHA256 keyed by that code (header `X-Pocket-Mac`),
and the manifest lists a SHA-256 for every file. Hashes are cached in
`hash_cache.json` and rebuilt in the background after a fetch.

To refresh the relay from a phone, open "Share The Freedom" on the phone and
note the code under its QR, then from the local network:

```bash
curl -X POST http://<relay-ip>:8432/fetch \
  -H "Authorization: Bearer $(cat fetch_token.txt)" \
  -d '{"host": "<phone-ip>", "key": "<code from the phone>"}'
```

`fetch_token.txt` is created on first start, readable only by the relay user.
The fetch checks the phone's signature before it removes anything, and every
file's hash as it arrives.

To check the phone's code and signed file list without touching the data
folder, run `fetch.py` with `--dry-run`: it connects, verifies the signature and
validates the list, prints the file count and total size, and exits.

## Requirements

- Linux (Debian 12 recommended)
- Python 3.10+
- Tor

## Quick Start

```bash
# Clone
git clone https://github.com/FreeOnlineUser/pocket-node-relay.git
cd pocket-node-relay

# Install
chmod +x install.sh
sudo ./install.sh

# Configure
cp config.example.yaml config.yaml
nano config.yaml

# Run
./venv/bin/python3 relay.py -c config.yaml
```

## Architecture

```
Phone (Arti client) --> .onion --> Tor --> localhost:8432 --> relay.py --> served copy
```

The relay is the server-side equivalent of the phone's `ShareServer.kt`. Phones connect using their existing `ShareClient` over Tor, same as they would to another phone on LAN, but routed through onion services.

## The data folder belongs to the relay

The relay does not run `bitcoind` and does not validate anything itself. It
serves the copy it last fetched from a phone, and phones check what they
receive against the signed file list. Each fetch builds a new copy in a
`gen-...` folder inside `bitcoin_datadir`, switches the `current` link to it
once every file has passed, and removes the copy it replaces.

So `bitcoin_datadir` must be a folder only the relay uses. Do not point it at
the data directory of a running node. `fetch.py` refuses to start if a
`bitcoind` holds the folder's lock.

State files (`relay_key.txt`, `fetch_token.txt`, `hash_cache.json`,
`chain_height.json`, `peer_limits.json`) are kept beside the scripts; the
systemd unit's `WorkingDirectory` is that directory.

## Checking the config

`relay.py --check-config -c config.yaml` validates every setting (port ranges,
`relay.max_concurrent`, boolean switches, the data folder's existence) and
exits 1 with one line naming the bad key, without starting the server. It is
handy as an `ExecStartPre` or after editing `config.yaml`. `--version` prints
the version.

## Tests

```bash
pip install pytest
python3 -m pytest -q
```

The suite uses only the stdlib and `pyyaml` beyond pytest; it starts local HTTP
servers (a stub sharing phone and the relay itself) and leaves the repository's
own state files untouched.

## License

MIT
