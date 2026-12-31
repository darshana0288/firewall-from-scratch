#!/bin/sh
# Builds dist/fwcore_VERSION_all.deb. Needs only dpkg-deb, which every Ubuntu has. The same source gives the same file.
set -eu
cd "$(dirname "$0")"
version=$(PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python3 -c "import fwcore; print(fwcore.__version__)")
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}
export SOURCE_DATE_EPOCH
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 755 "$root"

install -d "$root/DEBIAN" "$root/usr/share/fwcore/fwcore/static" "$root/usr/share/doc/fwcore"
install -m 644 src/fwcore/*.py "$root/usr/share/fwcore/fwcore/"
install -m 644 src/fwcore/static/* "$root/usr/share/fwcore/fwcore/static/"
install -D -m 755 packaging/fwctl "$root/usr/sbin/fwctl"
install -m 755 packaging/lease-seen "$root/usr/share/fwcore/lease-seen"
install -D -m 644 -t "$root/usr/lib/systemd/system" packaging/*.service
install -D -m 644 packaging/sysusers.conf "$root/usr/lib/sysusers.d/fwcore.conf"
install -D -m 644 packaging/networkd.conf "$root/usr/lib/systemd/networkd.conf.d/10-fwcore.conf"
install -m 755 packaging/preinst packaging/postinst packaging/prerm packaging/postrm "$root/DEBIAN/"

cat > "$root/DEBIAN/control" <<EOF
Package: fwcore
Version: $version
Architecture: all
Maintainer: Firewall From Scratch <root@localhost>
Section: net
Priority: optional
Installed-Size: $(du -sk "$root/usr" | cut -f1)
Depends: python3 (>= 3.12), python3-argon2, python3-segno, python3-cryptography, nftables, iproute2, openssl, dnsmasq-base, wireguard-tools, systemd, ppp, charon-systemd, strongswan-swanctl, libstrongswan-standard-plugins, frr, suricata, keepalived, conntrackd, caddy, openvpn, wpasupplicant, tayga
Recommends: ieee-data, tcpdump, iperf3
Description: firewall for a dedicated machine, with a web interface
 Zones, rules, NAT, DHCP, DNS, VLANs and a WireGuard VPN, based on nftables.
 A change is undone unless you confirm it over a new connection.
EOF
(cd "$root" && find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 md5sum) > "$root/DEBIAN/md5sums"
find "$root" -newermt "@$SOURCE_DATE_EPOCH" -exec touch -hd "@$SOURCE_DATE_EPOCH" {} +
mkdir -p dist
dpkg-deb --root-owner-group -Zxz --build "$root" "dist/fwcore_${version}_all.deb"
