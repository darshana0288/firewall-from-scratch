#!/bin/sh
# Installs or updates the firewall on a dedicated Ubuntu or Debian machine: checks the machine, then installs the package next to this file.
# Usage: sudo sh install.sh [--check | --yes | --network]     --check: only look, change nothing. --yes: do not ask. --network: only hand the network ports of Debian to systemd-networkd.
set -eu
cd "$(dirname "$0")"
mode=${1:-ask}
bad=0
say() { printf '  %-6s %s\n' "$1" "$2"; }
stop() { say STOP "$1"; bad=1; }
port_used() { ss -Hltn "sport = :$1" | grep -q .; }

case $mode in ask | --check | --yes | --network) ;; *) sed -n 2,3p "$0"; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "Run it with sudo: sudo sh install.sh   (Debian without sudo: su - first)" >&2; exit 1; }

echo "Checking this machine:"
# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
    ubuntu:24.04 | ubuntu:26.04 | debian:13) say ok "$PRETTY_NAME" ;;
    *) stop "This is ${PRETTY_NAME:-an unknown system}. The firewall needs Ubuntu Server 24.04 or 26.04, or Debian 13." ;;
esac
[ -d /run/systemd/system ] || stop "systemd does not run here. A container is not enough; use a real or a virtual machine."

set -- fwcore_*_all.deb
if [ $# -ne 1 ] || [ ! -f "$1" ]; then stop "There must be exactly one fwcore_..._all.deb next to this file."
elif [ ! -f SHA256SUMS ] || ! sha256sum --quiet -c SHA256SUMS >/dev/null 2>&1; then stop "The files are damaged or not complete. Copy the whole archive again."
else say ok "$1 is complete"; fi
package=$1
installed=$(dpkg-query -W -f '${Version}' fwcore 2>/dev/null || true)

# Debian runs its ports with ifupdown, NetworkManager or both. The firewall needs systemd-networkd, so the installer hands them over.
hand_over=""
by_ifupdown() { if command -v ifquery >/dev/null; then ifquery --state 2>/dev/null | cut -d= -f1 | grep -vx lo || true; fi; }
if [ "${ID:-}" = debian ] && { systemctl is-active -q NetworkManager || ! systemctl is-active -q systemd-networkd || [ -n "$(by_ifupdown)" ]; }; then
    hand_over=yes
    for path in /sys/class/net/*; do
        port=${path##*/}
        [ -n "$(ip -o -4 addr show dev "$port" scope global)" ] || continue
        if [ ! -e "$path/device" ] || [ -e "$path/wireless" ]; then
            stop "$port has an address, but it is not a plain network port. Remove it from the network settings of Debian first. You can set VLANs and groups of ports on the page of the firewall later."
            hand_over=""
        fi
    done
    [ -z "$hand_over" ] || say note "Debian's own tools run the network. This hands the ports to systemd-networkd, with the addresses they have now. The network stops for some seconds."
elif systemctl is-active -q NetworkManager; then stop "NetworkManager runs the network ports, as on Ubuntu Desktop. Use Ubuntu Server."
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
if [ "$mode" = --network ] && [ -z "$hand_over" ]; then echo; echo "systemd-networkd runs the ports already. Nothing was changed."; exit 0; fi

with_address() { for path in /sys/class/net/*; do if [ -e "$path/device" ] && [ -n "$(ip -o -4 addr show dev "${path##*/}" scope global)" ]; then echo "${path##*/}"; fi; done; }
address_of() { ip -o -4 addr show dev "$1" scope global | awk '{ print $4 }' | sort | tr '\n' ' '; }

describe_port() { # the file of systemd-networkd that keeps what this port has now
    way=$(ip -4 route show default dev "$1" | head -n 1)
    metric=$(echo "$way" | sed -n 's/.* metric \([0-9][0-9]*\).*/\1/p')
    printf '# Written by the installer of the firewall, from the settings that Debian had.\n[Match]\nName=%s\n\n[Link]\nRequiredForOnline=%s\n\n[Network]\n' "$1" "$([ -n "$way" ] && echo yes || echo no)"
    if ip -o -4 addr show dev "$1" scope global | grep -q ' dynamic '; then
        # The server knows this machine by another name until now, so ask for the same address.
        printf 'DHCP=ipv4\n\n[DHCPv4]\nClientIdentifier=mac\nRequestAddress=%s\n' "$(ip -o -4 addr show dev "$1" scope global | awk '/ dynamic / { sub("/.*", "", $4); print $4; exit }')"
        if [ -n "$metric" ]; then echo "RouteMetric=$metric"; fi
    else
        ip -o -4 addr show dev "$1" scope global | awk '{ print "Address=" $4 }'
        if [ -n "$way" ]; then
            sed -n 's/^nameserver *\([0-9.]*\) *$/DNS=\1/p' "$work/resolv.conf" | grep -v '=127\.' || true
            printf '\n[Route]\nGateway=%s\n' "$(echo "$way" | awk '{ print $3 }')"
            if [ -n "$metric" ]; then echo "Metric=$metric"; fi
        fi
    fi
}

all_there() { for port in $1; do [ -n "$(address_of "$port")" ] || return 1; done; [ -z "$2" ] || ip -4 route show default | grep -q .; }

hand_ports_over() {
    before=$(with_address); had_way=$(ip -4 route show default | head -n 1)
    for port in $before; do
        describe_port "$port" > "$work/$port.network"
        echo "$port had $(address_of "$port")"
    done
    install -d -m 755 /etc/systemd/network
    for port in $before; do install -m 644 "$work/$port.network" "/etc/systemd/network/10-installer-$port.network"; done
    ups=$(by_ifupdown); manager=""
    for port in $ups; do ifdown "$port" || true; done
    if [ -n "$ups" ]; then
        cp -p /etc/network/interfaces "$work/interfaces"
        [ -e /etc/network/interfaces.before-firewall ] || cp -p /etc/network/interfaces /etc/network/interfaces.before-firewall
        printf '# systemd-networkd runs the ports, for the firewall. The old settings: interfaces.before-firewall\nauto lo\niface lo inet loopback\n' > /etc/network/interfaces
    fi
    if systemctl is-active -q NetworkManager; then
        manager=yes
        for port in $before; do nmcli device disconnect "$port" 2>/dev/null || true; done
        systemctl disable NetworkManager NetworkManager-wait-online || true
        systemctl reset-failed NetworkManager-wait-online || true
        systemctl mask --now NetworkManager || true  # other programs, such as Cockpit, could start it again
    fi
    for port in $before; do ip addr flush dev "$port" || true; done
    systemctl enable systemd-networkd systemd-resolved || true
    systemctl restart systemd-resolved systemd-networkd || true
    seconds=0
    while ! all_there "$before" "$had_way"; do
        seconds=$((seconds + 1)); sleep 1
        if [ $seconds -ge 60 ]; then
            echo "A port got no address. The old settings come back."
            systemctl disable --now systemd-networkd.socket systemd-networkd || true
            for port in $before; do rm -f "/etc/systemd/network/10-installer-$port.network"; ip addr flush dev "$port" || true; done
            if [ -n "$ups" ]; then cp -p "$work/interfaces" /etc/network/interfaces; for port in $ups; do ifup "$port" || true; done; fi
            if [ -n "$manager" ]; then systemctl unmask NetworkManager || true; systemctl enable --now NetworkManager || true; fi
            if [ -n "$new_resolver" ]; then apt-get purge -yq systemd-resolved || true; fi
            return 1
        fi
    done
    for port in $before; do echo "$port has $(address_of "$port")"; done
}

new=$(dpkg-deb -f "$package" Version)
echo
if [ "$mode" = --network ]; then echo "This changes only who runs the network ports."
elif [ -n "$installed" ]; then echo "Version $installed is installed. This updates it to $new. Settings, users and history stay. Everyone is signed out of the web page."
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
apt-get update -q >/dev/null || { echo "apt cannot reach the servers of ${NAME:-this system}. The machine needs the internet for the installation." >&2; exit 1; }
# From here on it writes into a file, and the window shows that file: a window that closes or freezes must not stop it halfway.
# Only root may read the file, because the link for the first admin is in it.
progress=/var/log/fwcore-install.log
rm -f "$progress"
(umask 077 && : > "$progress")
tail -n +1 -f "$progress" 2>/dev/null &
shown=$!
trap 'sleep 2; kill $shown 2>/dev/null || true; rm -rf "$work"' EXIT
trap '' HUP
exec > "$progress" 2>&1
if [ -n "$hand_over" ]; then
    # Everything is here before the network stops.
    cp /etc/resolv.conf "$work/resolv.conf" 2>/dev/null || : > "$work/resolv.conf"
    if [ "$mode" != --network ]; then apt-get install -yq --download-only "$work/$package" systemd-resolved; fi
    new_resolver=""
    dpkg-query -W -f '${Status}' systemd-resolved 2>/dev/null | grep -q ' installed$' || { new_resolver=yes; apt-get install -yq systemd-resolved; }
    echo "Handing the network ports to systemd-networkd. If this window stops here, look at the console: the machine can have got another address."
    done_well=yes
    hand_ports_over > /var/log/fwcore-network.log 2>&1 || done_well=""
    grep -E '^[^ ]+ (had|has) |^A port' /var/log/fwcore-network.log || true
    [ -n "$done_well" ] || { echo "The network is as before, and the firewall is not installed. More in /var/log/fwcore-network.log"; exit 1; }
fi
if [ "$mode" = --network ]; then echo "Done."; exit 0; fi
apt-get install -yq "$work/$package" || { echo "The installation did not end well. These messages are in $progress. You can start it again."; exit 1; }
echo
echo "Version $new is installed."
if [ ! -f /var/lib/fwcore-web/users.json ] && [ ! -f /var/lib/fwcore-web/account.json ]; then
    echo "The link for the first admin is a few lines above. This prints a new one: sudo fwctl setup-code"
fi
sleep 2  # the window shows the end before the file goes
rm -f "$progress"
