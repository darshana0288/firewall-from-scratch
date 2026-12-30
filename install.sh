#!/bin/sh
# Installs or updates the services. It never changes the active rules.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run this with sudo" >&2; exit 1; }
missing=""
for package in nftables iproute2 openssl python3-argon2 python3-segno dnsmasq-base wireguard-tools; do
    dpkg -s "$package" >/dev/null 2>&1 || missing="$missing $package"
done
if [ -n "$missing" ]; then
    apt-get update -q
    # shellcheck disable=SC2086
    apt-get install -yq --no-install-recommends $missing
fi
id fwcore >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin fwcore

rm -rf /usr/local/lib/fwcore
install -d /usr/local/lib/fwcore/fwcore/static
install -m 644 src/fwcore/*.py /usr/local/lib/fwcore/fwcore/
install -m 644 src/fwcore/static/* /usr/local/lib/fwcore/fwcore/static/
cat > /usr/local/sbin/fwctl <<'EOF'
#!/bin/sh
export PYTHONPATH=/usr/local/lib/fwcore PYTHONDONTWRITEBYTECODE=1
exec /usr/bin/python3 -m fwcore "$@"
EOF
chmod 755 /usr/local/sbin/fwctl

web=/var/lib/fwcore-web
install -d -m 700 -o fwcore -g fwcore "$web"
if [ ! -f "$web/cert.pem" ]; then
    names="DNS:$(hostname)"
    for address in $(ip -br -4 addr | awk '$1 != "lo" { for (i = 3; i <= NF; i++) if ($i ~ /\//) print $i }' | cut -d/ -f1); do
        names="$names,IP:$address"
    done
    (umask 077 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 \
        -subj "/CN=Firewall $(hostname)" -addext "subjectAltName=$names" -addext "basicConstraints=critical,CA:FALSE" \
        -keyout "$web/key.pem" -out "$web/cert.pem" 2>/dev/null) || { echo "could not create the certificate" >&2; exit 1; }
    chown fwcore:fwcore "$web/key.pem" "$web/cert.pem"
fi

install -d -m 755 /etc/systemd/network /etc/fwcore
install -m 644 systemd/*.service /etc/systemd/system/
systemctl daemon-reload
# "boot" is enabled, not started: starting it would switch routing off now.
systemctl enable -q fwcore-boot.service fwcore-helper.service fwcore-web.service fwcore-dns.service
systemctl restart fwcore-helper.service fwcore-web.service
echo "Installed. The active rules did not change; see: sudo fwctl status"
[ -f "$web/users.json" ] || [ -f "$web/account.json" ] || { echo; echo "Next, create your admin login."; /usr/local/sbin/fwctl setup-code; }
