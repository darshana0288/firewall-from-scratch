#!/bin/sh
# Installs or updates the firewall on a dedicated Ubuntu machine: checks the machine, then installs the package next to this file.
# Usage: sudo sh install.sh [--check | --yes]     --check: only look, change nothing. --yes: do not ask.
set -eu
cd "$(dirname "$0")"
mode=${1:-ask}
bad=0
say() { printf '  %-6s %s\n' "$1" "$2"; }
stop() { say STOP "$1"; bad=1; }
port_used() { ss -Hltn "sport = :$1" | grep -q .; }

case $mode in ask | --check | --yes) ;; *) sed -n 2,3p "$0"; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "Run it with sudo: sudo sh install.sh" >&2; exit 1; }

echo "Checking this machine:"
# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
    ubuntu:24.04 | ubuntu:26.04) say ok "$PRETTY_NAME" ;;
    *) stop "This is ${PRETTY_NAME:-an unknown system}. The firewall needs Ubuntu Server 24.04 or 26.04." ;;
esac
[ -d /run/systemd/system ] || stop "systemd does not run here. A container is not enough; use a real or a virtual machine."

set -- fwcore_*_all.deb
if [ $# -ne 1 ] || [ ! -f "$1" ]; then stop "There must be exactly one fwcore_..._all.deb next to this file."
elif [ ! -f SHA256SUMS ] || ! sha256sum --quiet -c SHA256SUMS >/dev/null 2>&1; then stop "The files are damaged or not complete. Copy the whole archive again."
else say ok "$1 is complete"; fi
package=$1
installed=$(dpkg-query -W -f '${Version}' fwcore 2>/dev/null || true)

if systemctl is-active -q NetworkManager; then stop "NetworkManager runs the network ports, as on Ubuntu Desktop. Use Ubuntu Server."
elif ! systemctl is-active -q systemd-networkd; then stop "systemd-networkd does not run. Ubuntu Server uses it by default."
else say ok "the network is run by systemd-networkd"; fi

ports=""
for path in /sys/class/net/*; do [ -e "$path/device" ] && ports="$ports ${path##*/}"; done
# shellcheck disable=SC2086
case $(set -- $ports; echo $#) in
    0) stop "No network port was found." ;;
    1) say note "Only one network port:$ports. You need two, or a managed switch with VLANs." ;;
    *) say ok "network ports:$ports" ;;
esac

if [ -z "$installed" ]; then
    port_used 443 && stop "Another program uses port 443, which the web page needs. See: sudo ss -ltnp"
    for name in ufw firewalld; do
        case $name in ufw) grep -qs '^ENABLED=yes' /etc/ufw/ufw.conf ;; *) systemctl is-active -q firewalld ;; esac &&
            stop "$name is on. Two firewalls get in each other's way. Turn it off: sudo $([ $name = ufw ] && echo "ufw disable" || echo "systemctl disable --now firewalld")"
    done
    systemctl is-active -q docker && say note "Docker runs here and has firewall rules of its own. Better use a machine only for the firewall."
elif fwctl status 2>/dev/null | grep -q '"pending": [0-9]'; then
    stop "A change is still being checked. Wait two minutes and start again."
fi
memory=$(awk '/^MemTotal/ { print int($2 / 1024) }' /proc/meminfo)
if [ "$memory" -lt 900 ]; then say note "Only $memory MB of memory. 2 GB are recommended."; else say ok "$memory MB of memory"; fi
[ "$(df --output=avail -m /var | tail -1)" -ge 1000 ] || stop "Less than 1 GB is free on the disk."

[ $bad = 0 ] || { echo; echo "Nothing was changed. Fix what is marked STOP and start again."; exit 1; }
[ "$mode" != --check ] || { echo; echo "This machine is ready."; exit 0; }

new=$(dpkg-deb -f "$package" Version)
echo
if [ -n "$installed" ]; then echo "Version $installed is installed. This updates it to $new. Settings, users and history stay. Everyone is signed out of the web page."
else echo "This installs version $new. Nothing is filtered until you apply your first change on the web page."; fi
if [ "$mode" = ask ]; then
    printf 'Go on? [y/N] '
    read -r answer || answer=
    case $answer in [Yy]*) ;; *) echo "Nothing was changed."; exit 0 ;; esac
fi

# A copy that the user of apt may read.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"
cp "$package" "$work/"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null || { echo "apt cannot reach Ubuntu's servers. The machine needs the internet for the installation." >&2; exit 1; }
apt-get install -yq "$work/$package"
