#!/bin/sh
# Installs the services. It applies no rules: that takes "fwctl apply".
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run this with sudo" >&2; exit 1; }
command -v nft >/dev/null || { echo "nftables is not installed" >&2; exit 1; }
id fwcore >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin fwcore
rm -rf /usr/local/lib/fwcore
install -d /usr/local/lib/fwcore/fwcore
install -m 644 src/fwcore/*.py /usr/local/lib/fwcore/fwcore/
cat > /usr/local/sbin/fwctl <<'EOF'
#!/bin/sh
export PYTHONPATH=/usr/local/lib/fwcore PYTHONDONTWRITEBYTECODE=1
exec /usr/bin/python3 -m fwcore "$@"
EOF
chmod 755 /usr/local/sbin/fwctl
install -m 644 systemd/*.service /etc/systemd/system/
systemctl daemon-reload
# "boot" is enabled, not started: starting it would switch routing off now.
systemctl enable fwcore-boot.service
systemctl enable fwcore-helper.service fwcore-web.service
systemctl restart fwcore-helper.service fwcore-web.service
echo "Installed. This did not change any rules; see: fwctl status"
