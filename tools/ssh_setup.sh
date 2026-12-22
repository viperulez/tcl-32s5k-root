#!/system/bin/sh
# ssh_setup.sh — Install persistent SSH (dropbear) on TCL TV
# Run as root on the TV after bootloader unlock + Magisk
#
# Installs to /persist/ssh/ (writable, survives factory reset)
# Starts on port 2222 to avoid conflicts

PERSIST_DIR="/persist/ssh"
DROPBEAR="$PERSIST_DIR/dropbearmulti"
HOSTKEY_RSA="$PERSIST_DIR/dropbear_rsa_host_key"
HOSTKEY_ED25519="$PERSIST_DIR/dropbear_ed25519_host_key"
AUTHKEYS="$PERSIST_DIR/authorized_keys"
PORT=2222

echo "[*] SSH Setup for TCL TV"
echo "[*] Target: $PERSIST_DIR"

# Verify running as root
if [ "$(id -u)" != "0" ]; then
    echo "[!] ERROR: Must be root"
    exit 1
fi

# Verify /persist is writable
if ! touch /persist/.ssh_test 2>/dev/null; then
    echo "[!] ERROR: /persist is not writable"
    exit 1
fi
rm /persist/.ssh_test

# Create directory
mkdir -p "$PERSIST_DIR"

# Check if dropbearmulti exists (must be pushed via adb first)
if [ ! -f "$DROPBEAR" ]; then
    echo "[!] dropbearmulti not found at $DROPBEAR"
    echo "[!] Push it first: adb push dropbearmulti $PERSIST_DIR/"
    exit 1
fi

chmod 755 "$DROPBEAR"

# Create symlinks for multi-binary
ln -sf dropbearmulti "$PERSIST_DIR/dropbear"
ln -sf dropbearmulti "$PERSIST_DIR/dropbearkey"
ln -sf dropbearmulti "$PERSIST_DIR/dbclient"
ln -sf dropbearmulti "$PERSIST_DIR/scp"

# Generate host keys if missing
if [ ! -f "$HOSTKEY_RSA" ]; then
    echo "[*] Generating RSA host key..."
    "$PERSIST_DIR/dropbearkey" -t rsa -f "$HOSTKEY_RSA" -s 2048
fi

if [ ! -f "$HOSTKEY_ED25519" ]; then
    echo "[*] Generating Ed25519 host key..."
    "$PERSIST_DIR/dropbearkey" -t ed25519 -f "$HOSTKEY_ED25519"
fi

# Install authorized_keys if not already present
if [ ! -f "$AUTHKEYS" ]; then
    echo "[!] No authorized_keys found at $AUTHKEYS"
    echo "[!] Push your public key: adb push tv_ed25519.pub $PERSIST_DIR/authorized_keys"
    exit 1
fi

chmod 600 "$AUTHKEYS"

# Create /etc/shells if missing (dropbear needs it)
if [ ! -f /etc/shells ]; then
    echo "/system/bin/sh" > /etc/shells
fi

# Create dropbear start script
cat > "$PERSIST_DIR/start_ssh.sh" << 'SCRIPT'
#!/system/bin/sh
PERSIST_DIR="/persist/ssh"
PORT=2222

# Check if already running
if [ -f "$PERSIST_DIR/dropbear.pid" ]; then
    PID=$(cat "$PERSIST_DIR/dropbear.pid")
    if kill -0 "$PID" 2>/dev/null; then
        echo "[*] SSH already running (PID $PID)"
        exit 0
    fi
fi

# Start dropbear
"$PERSIST_DIR/dropbear" \
    -r "$PERSIST_DIR/dropbear_rsa_host_key" \
    -r "$PERSIST_DIR/dropbear_ed25519_host_key" \
    -p "$PORT" \
    -P "$PERSIST_DIR/dropbear.pid" \
    -R \
    -s \
    -g

echo "[*] SSH started on port $PORT (PID $(cat $PERSIST_DIR/dropbear.pid 2>/dev/null))"
SCRIPT
chmod 755 "$PERSIST_DIR/start_ssh.sh"

# Start SSH now
echo "[*] Starting SSH server..."
"$PERSIST_DIR/start_ssh.sh"

echo ""
echo "[*] Done! Connect with:"
echo "    ssh -i tv_ed25519 -p $PORT root@192.168.100.159"
