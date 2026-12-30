#!/bin/sh
# Removes the services and our rules. Configurations stay in /var/lib/fwcore.
set -eu
[ "$(id -u)" = 0 ] || { echo "run this with sudo" >&2; exit 1; }
systemctl disable --now fwcore-web.service fwcore-helper.service fwcore-boot.service fwcore-dns.service || true
/usr/local/sbin/fwctl recover --disable || true
rm -f /etc/systemd/system/fwcore-boot.service /etc/systemd/system/fwcore-helper.service /etc/systemd/system/fwcore-web.service /etc/systemd/system/fwcore-dns.service
rm -rf /usr/local/lib/fwcore /usr/local/sbin/fwctl /etc/fwcore /var/lib/fwcore-dns
systemctl daemon-reload
if ls /etc/systemd/network/05-fwcore-*.network >/dev/null 2>&1; then
    echo "The addresses you set on the web page stay. To go back to the settings in /etc/netplan, delete /etc/systemd/network/05-fwcore-*.network and restart."
fi
echo "Removed. Saved configurations, the admin login and the audit log are still in /var/lib/fwcore and /var/lib/fwcore-web."
