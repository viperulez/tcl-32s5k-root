#!/system/bin/sh
# Magisk module service.sh — runs at late_start
# Starts dropbear SSH from /persist/ssh

PERSIST_DIR="/persist/ssh"

# Wait for network
sleep 10

# Start SSH if setup is complete
if [ -f "$PERSIST_DIR/start_ssh.sh" ]; then
    "$PERSIST_DIR/start_ssh.sh"
fi
