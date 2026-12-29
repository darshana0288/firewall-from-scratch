#!/bin/sh
# Removes the services and our rules. Configurations stay in /var/lib/fwcore.
set -eu
[ "$(id -u)" = 0 ] || { echo "run this with sudo" >&2; exit 1; }
systemctl disable --now fwcore-web.service fwcore-helper.service fwcore-boot.service || true
/usr/local/sbin/fwctl recover --disable || true
rm -f /etc/systemd/system/fwcore-boot.service /etc/systemd/system/fwcore-helper.service /etc/systemd/system/fwcore-web.service
rm -rf /usr/local/lib/fwcore /usr/local/sbin/fwctl
systemctl daemon-reload
echo "Removed. Saved configurations, the admin login and the audit log are still in /var/lib/fwcore and /var/lib/fwcore-web."
