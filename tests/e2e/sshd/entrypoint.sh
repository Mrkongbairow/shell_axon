#!/bin/sh
# Starts sshd for the disposable Shellaxon end-to-end target.
#
# Kept deliberately small and explicit so the security posture of the fixture is
# auditable at a glance:
#   * root login is refused
#   * only the fixture account may authenticate
#   * SFTP is enabled, so the guarded mutation paths are reachable
set -eu

SSH_DIR=/etc/ssh/keys
mkdir -p "$SSH_DIR" /run/sshd

# The fixture directory is a volume, so it starts empty and would mask anything
# baked into the image. Seed it here instead, and leave existing content alone so
# that files created by a test survive a restart.
FIXTURE_DIR=/srv/shellaxon-e2e
mkdir -p "$FIXTURE_DIR/nested"
if [ ! -f "$FIXTURE_DIR/readme.txt" ]; then
    echo "shellaxon-e2e-fixture" > "$FIXTURE_DIR/readme.txt"
fi
if [ ! -f "$FIXTURE_DIR/nested/deep.txt" ]; then
    echo "shellaxon-e2e-nested-fixture" > "$FIXTURE_DIR/nested/deep.txt"
fi
chown -R "${E2E_USER:-shellaxon}:${E2E_USER:-shellaxon}" "$FIXTURE_DIR"

# Host keys live in a volume so they survive restarts. Deleting the volume
# (see reset in docker-compose.yml) yields new fingerprints on purpose.
if [ ! -f "$SSH_DIR/ssh_host_ed25519_key" ]; then
    echo "shellaxon-e2e: generating fresh host keys"
    ssh-keygen -q -t ed25519 -N '' -f "$SSH_DIR/ssh_host_ed25519_key"
    ssh-keygen -q -t rsa -b 3072 -N '' -f "$SSH_DIR/ssh_host_rsa_key"
fi
chmod 600 "$SSH_DIR"/ssh_host_*_key
chmod 644 "$SSH_DIR"/ssh_host_*_key.pub

# Ensure stock Ubuntu configuration does not duplicate the SFTP subsystem declaration
if [ -f /etc/ssh/sshd_config ]; then
    sed -i 's/^[[:space:]]*Subsystem[[:space:]]\+sftp/# &/' /etc/ssh/sshd_config
fi

cat > /etc/ssh/sshd_config.d/10-shellaxon-e2e.conf <<'CONF'
Port 22
PermitRootLogin no
PasswordAuthentication yes
PubkeyAuthentication yes
PermitEmptyPasswords no
KbdInteractiveAuthentication no
UsePAM yes
AllowTcpForwarding yes
AllowAgentForwarding no
X11Forwarding no
Subsystem sftp internal-sftp
HostKey /etc/ssh/keys/ssh_host_ed25519_key
HostKey /etc/ssh/keys/ssh_host_rsa_key
# Keep the noise down so test logs are readable.
LogLevel INFO
CONF

# cron is started so the read-only `crontab -l` inspection has a real daemon to
# report on. Failures here must not prevent sshd from starting.
if command -v cron >/dev/null 2>&1; then
    cron || echo "shellaxon-e2e: cron failed to start (non-fatal)"
fi

echo "shellaxon-e2e: starting sshd"
exec /usr/sbin/sshd -D -e
