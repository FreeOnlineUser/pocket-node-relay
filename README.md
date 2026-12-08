# Pocket Node Relay

Headless chainstate relay server for [Bitcoin Pocket Node](https://github.com/FreeOnlineUser/bitcoin-pocket-node).

Serves validated Bitcoin chainstate over Tor so Pocket Node phones can bootstrap a full node without trusting a third party. Speaks the same HTTP protocol as the phone-to-phone sharing feature.

## What It Does

- Runs a pruned `bitcoind` and keeps chainstate current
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

## Requirements

- Linux (Debian 12 recommended)
- Python 3.10+
- Bitcoin Core (bitcoind)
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
nano config.yaml  # Set your bitcoind path

# Run
python3 relay.py
```

## Architecture

```
Phone (Arti client) --> .onion --> Tor --> localhost:8432 --> relay.py --> bitcoind data
```

The relay is the server-side equivalent of the phone's `ShareServer.kt`. Phones connect using their existing `ShareClient` over Tor, same as they would to another phone on LAN, but routed through onion services.

## License

MIT
