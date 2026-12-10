#!/bin/bash
# Pocket Node Relay — Debian/Ubuntu installer
# Run as root: sudo ./install.sh

set -e

echo "=== Pocket Node Relay Installer ==="

# Check root
if [ "$EUID" -ne 0 ]; then
    echo "Please run as root: sudo ./install.sh"
    exit 1
fi

# Detect OS
if ! command -v apt-get &>/dev/null; then
    echo "This installer is for Debian/Ubuntu systems."
    exit 1
fi

echo ""
echo "1. Installing system dependencies..."
apt-get update -qq
apt-get install -y -qq python3 python3-pip python3-venv tor curl

echo ""
echo "2. Installing Python dependencies..."
cd "$(dirname "$0")"
python3 -m venv venv
source venv/bin/activate
pip install -q -r requirements.txt

echo ""
echo "3. Creating relay user..."
if ! id -u relay &>/dev/null; then
    useradd -r -m -s /bin/bash relay
    echo "   User 'relay' created."
else
    echo "   User 'relay' already exists."
fi

echo ""
echo "4. Setting up the relay's data folder..."
# The relay serves a copy fetched from a phone. It does not run bitcoind, and
# this folder must never be a running node's data directory.
DATA_DIR="/home/relay/relay-data"
mkdir -p "$DATA_DIR"
chown -R relay:relay "$DATA_DIR"

if systemctl list-unit-files bitcoind-relay.service 2>/dev/null | grep -q bitcoind-relay; then
    echo "   An older install left bitcoind-relay.service behind. The relay does not"
    echo "   use it. Keep it disabled, or give it a data directory of its own."
fi

echo ""
echo "5. Configuring Tor hidden service..."
TOR_CONF="/etc/tor/torrc"
if ! grep -q "pocket-relay" "$TOR_CONF" 2>/dev/null; then
    cat >> "$TOR_CONF" << 'EOF'

# Pocket Node Relay
HiddenServiceDir /var/lib/tor/pocket-relay/
HiddenServicePort 8432 127.0.0.1:8432
EOF
    echo "   Tor hidden service configured."
    systemctl restart tor
    sleep 2
    
    ONION_FILE="/var/lib/tor/pocket-relay/hostname"
    if [ -f "$ONION_FILE" ]; then
        echo ""
        echo "   Your .onion address: $(cat $ONION_FILE)"
    fi
else
    echo "   Tor hidden service already configured."
fi

echo ""
echo "6. Installing systemd service..."

# Relay server service
RELAY_DIR="$(pwd)"
cat > /etc/systemd/system/pocket-relay.service << EOF
[Unit]
Description=Pocket Node Relay Server
After=network-online.target tor@default.service
Wants=network-online.target

[Service]
Type=simple
User=relay
WorkingDirectory=${RELAY_DIR}
ExecStart=${RELAY_DIR}/venv/bin/python3 ${RELAY_DIR}/relay.py -c ${RELAY_DIR}/config.yaml
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
echo "   Service installed."

echo ""
echo "7. Setting up config..."
RELAY_DIR="$(pwd)"
if [ ! -f "$RELAY_DIR/config.yaml" ]; then
    cp "$RELAY_DIR/config.example.yaml" "$RELAY_DIR/config.yaml"
    echo "   config.yaml created from example."
fi

echo ""
echo "=== Installation Complete ==="
echo ""
echo "Next steps:"
echo "  1. Edit config.yaml if needed"
echo "  2. Start the relay:"
echo "     sudo systemctl enable --now pocket-relay"
echo "  3. Your .onion address: cat /var/lib/tor/pocket-relay/hostname"
echo "  4. Fetch a copy from a phone that is sharing (see README, POST /fetch)"
echo ""
