#!/bin/bash
# Runs inside a clean Ubuntu, once after each start: installs, uses, removes and upgrades the package. See run.sh.
exec > /dev/ttyS1 2>&1  # a port of its own: the login prompt cuts off everyone else who writes to ttyS0
export DEBIAN_FRONTEND=noninteractive HOME=/root
cd /root || exit 1
stage=$(cat stage 2>/dev/null || echo 1)
check() { local what=$1; shift; if "$@" > check.log 2>&1; then echo "OK    $what"; else echo "FAIL  $what"; head -c 1000 check.log; echo; echo "[...]"; tail -c 1500 check.log; echo x >> failed; fi; }
same() { diff "$1" "$2"; }
is() { [ "$1" = "$2" ] || { echo "got: $1, expected: $2"; return 1; }; }
refuses() { local why=$1; shift; if "$@" > refused.log 2>&1; then cat refused.log; return 1; fi; grep "$why" refused.log; }
gone() { for path in "$@"; do [ ! -e "$path" ] || { echo "$path is there"; return 1; }; done; }
rules() { nft -s list ruleset 2>/dev/null; }
forwarding() { cat /proc/sys/net/ipv4/ip_forward; }
# ipvsadm comes with keepalived. Without settings of its own it does nothing, and neither does the service of the package openvpn.
state() { rules; forwarding; find /etc/systemd /etc/fwcore /usr/local /usr/share/fwcore /usr/sbin/fwctl /var/lib/fwcore* -not -name "*.timer" -not -name ipvsadm.service -not -name openvpn.service 2>/dev/null | sort; id fwcore 2>&1; id fwcore-filter 2>&1; ip -br -4 addr | awk '{ print $1, $3 }'; ss -Hltn | awk '{ print $4 }' | sort; }
closed_window() { # the terminal goes away as soon as the packages are being fetched
    python3 - <<'END'
import os, pty, subprocess, sys, time
child, window = pty.fork()
if child == 0: os.execvp("sh", ["sh", "release/install.sh", "--yes"])
seen = b""
while b"Reading package lists" not in seen: seen += os.read(window, 1000)
os.close(window)
sys.exit(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))
END
}
page() { curl -sk --max-time 20 -o /dev/null -w '%{http_code}' https://127.0.0.1/; }
version() { fwctl status | python3 -c 'import json, sys; print(json.load(sys.stdin)["confirmed"])'; }
running() { systemctl is-active fwcore-helper fwcore-web fwcore-dns fwcore-filter fwcore-monitor; }
measuring() { # after a minute there is a first row; user fwcore has the group from the unit file only
    for _ in $(seq 90); do
        PYTHONPATH=/usr/share/fwcore PYTHONDONTWRITEBYTECODE=1 setpriv --reuid=fwcore --regid=fwcore --groups=fwcore-filter python3 -c '
from fwcore.monitor import Reader
assert Reader().live() and Reader().series("hour")["rows"]' 2>/dev/null && return
        sleep 1
    done
    return 1
}
filtering() { # the lists arrived, or the filter says why not (this machine may reach the internet through a proxy only); the web app can read both
    for _ in $(seq 60); do
        PYTHONPATH=/usr/share/fwcore PYTHONDONTWRITEBYTECODE=1 python3 -c '
from fwcore.helper import ask
found = ask("dns_filter"); print(found); assert found["size"] > 100000 or found["lists"]["ads"]["problem"]' && return
        sleep 2
    done; return 1
}
asks() { PYTHONPATH=/usr/share/fwcore PYTHONDONTWRITEBYTECODE=1 python3 -c "from fwcore.helper import ask; $1"; }
others() { # the services that use programs of other packages run inside their limits, and their stock services stay off
    local unit
    for unit in portal ipsec routing pppoe port-login intrusion websites flows openvpn openvpn-sites; do
        systemctl is-active "fwcore-$unit" && [ "$(systemctl show -P NRestarts "fwcore-$unit")" = 0 ] || { journalctl -u "fwcore-$unit" --no-pager | tail -20; return 1; }
    done
    for unit in strongswan frr suricata keepalived conntrackd caddy; do ! systemctl is-active $unit || return 1; done
}
shares() { # this firewall works, because the other one is silent
    for _ in $(seq 40); do
        ip -4 addr show dev0 | grep "192.168.78.1/24" && nft list set inet fwcore pair_active | grep 67 && asks 'found = ask("pair"); print(found); assert found["active"] and "does not answer" in found["problem"]' && return
        sleep 1
    done
    journalctl -u fwcore-pair --no-pager | tail -20; return 1
}
signs_in() { for _ in $(seq 30); do ip netns exec pc curl -sS --max-time 5 -L http://1.1.1.1/ | grep "Hello guests" && return; sleep 1; done; return 1; }
inspects() { # with the real rules from the internet. Without internet it says so
    for _ in $(seq 100); do
        asks 'found = ask("threats"); print(found); s = found["status"]; assert s["state"] == "on" and s["rules"] > 5000 or "download" in (s["problem"] or "")' && break
        sleep 3
    done || return 1
    journalctl -u fwcore-intrusion --no-pager | tail -15; systemctl show -P MemoryPeak fwcore-intrusion
    [ "$(systemctl show -P NRestarts fwcore-intrusion)" = 0 ]
}
updated() { # as the web page does it: bring a file or ask, and wait for the result. $1: firewall FILE, system or check
    asks "
import base64, sys, time
who = {'user': 'anna', 'source': 'test'}
def patient(*a, **k):
    for left in reversed(range(60)):
        try: return ask(*a, **k)
        except Exception as error:  # the helper restarts in the middle
            if not left or 'cannot reach' not in str(error) and 'closed' not in str(error): raise
            time.sleep(1)
before = patient('updates')
found = before['offer'] if '${2:-}' == 'offer' else ask('take_update', file=base64.b64encode(open('${2:-}', 'rb').read()).decode(), who=who) if '$1' == 'firewall' else {}
ask('update', what='$1', sha256=found.get('sha256'), who=who)
time.sleep(3)
for _ in range(600):
    state = patient('updates')
    if not state['running']: break
    time.sleep(1)
print(state)
sys.exit(0 if (state['result'] or {'ok': '$1' == 'check'})['ok'] else 1)"
}
finds_update() { updated check | grep fwtest; }
broken_update() { if updated firewall 9.0.1.deb > update.log 2>&1; then cat update.log; return 1; fi; cat update.log; grep "did not work here" update.log; }
network() { ip -br addr show vpn0 | grep 10.8.0.1 && ip -br addr show "$lan" | grep 192.168.77.1/24 && ip route | grep "10.20.0.0/16 via 192.168.77.2"; }
wait_for_page() { for _ in $(seq 60); do [ "$(page)" = 200 ] && return; sleep 1; done; return 1; }
keep() { # apply a configuration and confirm it over a new connection
    fwctl apply "$1" > applied.log 2>&1 || { cat applied.log; return 1; }
    local token; token=$(grep -om1 'confirm=[^ ]*' applied.log | cut -d= -f2)
    for _ in $(seq 40); do
        sleep 1
        curl -sk --max-time 10 -H 'Content-Type: application/json' -H 'Origin: https://127.0.0.1' -d "{\"token\": \"$token\"}" https://127.0.0.1/api/confirm > confirm.log
        grep -q '"version"' confirm.log && return
    done
    cat applied.log confirm.log; journalctl -u fwcore-helper --no-pager | tail -9; return 1
}
goes_back() { # the service that does it has ended, and this version is in use
    for _ in $(seq 100); do
        sleep 2
        [ "$(systemctl is-active fwcore-go-back)" = inactive ] && [ "$(fwctl --version)" = "$1" ] && return
    done
    systemctl status --no-pager fwcore-go-back; journalctl --no-pager | tail -30; return 1
}
shows() {
    for _ in $(seq 40); do
        ip netns exec pc curl -sS --max-time 5 "$@" > page.log 2>&1
        grep -q "contact Sam" page.log && return
        sleep 2
    done
    cat page.log; return 1
}
learns() {
    local key; key=$(PYTHONPATH=/usr/share/fwcore PYTHONDONTWRITEBYTECODE=1 python3 -c 'from fwcore.helper import ask; print(ask("vlans", addresses=["192.168.79.10"])["secrets"]["192.168.79.10"])') || return 1
    ip netns exec pc python3 - "$key" <<'EOF'
import hashlib, hmac, os, socket, struct, sys
key, start, name = sys.argv[1].encode(), os.urandom(16), b"02-00-00-00-00-77"
body = bytes([31, 19]) + name + bytes([1, 19]) + name
packet = struct.pack("!BBH", 1, 9, 38 + len(body)) + start + body + bytes([80, 18])
packet += hmac.digest(key, packet + bytes(16), "md5")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5); s.sendto(packet, ("192.168.79.1", 1812)); reply = s.recv(4096)
assert reply[0] == 2 and reply[4:20] == hashlib.md5(reply[:4] + start + reply[20:] + key).digest() and bytes([81, 4]) + b"30" in reply, reply
EOF
}
answers() {  # what the device gets for a name: the page, or not the page. A test machine without internet gets no address then
    for _ in $(seq 30); do
        ip netns exec pc python3 -c 'import socket, sys; print(socket.gethostbyname(sys.argv[1]))' "$1" > answer.log 2>&1
        if grep -q '^192.0.2.1$' answer.log; then [ "$2" = page ] && return; else [ "$2" = page ] || return 0; fi
        sleep 2
    done
    cat answer.log; return 1
}
undone() {
    local before; before=$(fwctl status | grep '"confirmed"')
    fwctl apply "$1" > applied.log 2>&1 || { cat applied.log; return 1; }
    for _ in $(seq 70); do
        sleep 1
        fwctl status > status.log; grep -q '"pending": null' status.log && break
    done
    journalctl -u fwcore-helper --no-pager | tail -9 >> status.log
    grep -q "encrypted DNS server did not answer" status.log && grep -qF "$before" status.log && [ ! -e /etc/fwcore/secure-dns.json ] && ! systemctl is-active fwcore-secure-dns || { cat status.log; return 1; }
}
strict() {
    ip netns exec pc python3 -c 'import socket; print(socket.gethostbyname("www.bing.com"), socket.gethostbyname("maps.bing.com"))' > answer.log 2>&1
    grep -q "^151.101.1.2 151.101.1.1$" answer.log || { cat answer.log; return 1; }
}
slowed() {
    for _ in $(seq 40); do
        ip netns exec pc python3 -c 'import socket; print(socket.gethostbyname("www.reddit.com"))' > answer.log 2>&1
        nft list set inet fwcore friction_sites > set.log; grep -q "192.168.78.10 . 151.101.1.1" set.log && return
        sleep 1
    done
    cat answer.log set.log /run/fwcore-filter/sites.json; ls -l /run/fwcore-filter; journalctl -u fwcore-helper --no-pager | tail -5; return 1
}
recorded() {
    for _ in $(seq 50); do
        # Again each time: the first visits can be over before the records listen.
        for site in casino.net 1.1.1.1; do ip netns exec pc curl -s -m 3 -o /dev/null "http://$site/"; done
        PYTHONPATH=/usr/share/fwcore PYTHONDONTWRITEBYTECODE=1 setpriv --reuid=fwcore --regid=fwcore --groups=fwcore-filter python3 -c '
from fwcore.monitor import Reader
rows = Reader().blocked(1); print(rows)
assert {("casino.net", "own"), ("1.1.1.1", "default")} <= {(r["name"] or r["address"], r["why"]) for r in rows if r["device"] == "192.168.78.10"}' > records.log 2>&1 && return
        sleep 2
    done
    cat records.log; journalctl -u fwcore-monitor --no-pager | tail -5; return 1
}
terminal() { # through the services that really run it, with their limits
    PYTHONPATH=/usr/share/fwcore PYTHONDONTWRITEBYTECODE=1 python3 -c '
from fwcore.helper import ask
who = {"user": "test"}
for text in ("ping 192.168.78.1", "interfaces", "routes", "neighbors", "services", "log 20", "uptime", "memory", "disk"):
    print("---", text); answer = ask("terminal", text=text, admin=False, who=who); print(answer); assert "ping" not in text or "4 of 4" in answer
for text in ("rules", "restart dns"): print("---", text); print(str(ask("terminal", text=text, admin=True, who=who))[:300])
try: ask("terminal", text="rules", admin=False, who=who)
except Exception as error: print("refused:", error)
else: raise SystemExit("rules without admin")
' && systemd-run -q --pipe --wait -p User=fwcore -p NoNewPrivileges=yes -p PrivateDevices=yes -p "RestrictAddressFamilies=AF_UNIX AF_INET" -p CapabilityBoundingSet= -E PYTHONPATH=/usr/share/fwcore -E PYTHONDONTWRITEBYTECODE=1 \
        python3 -c 'from fwcore.terminal import run; text = run("trace 192.168.78.1"); print(text); assert " 1  192.168.78.1" in text; print(run("lookup localhost"))'
}
next() { echo "$1" > stage; sync; ${2:-reboot}; exit; }
power_from_page() { check "the page $1s the machine" asks "print(ask('power', what='$1', who={'user': 'anna', 'source': 'test'}))"; sleep 90; echo "FAIL  the machine is still here"; echo x >> failed; }
reboot_from_page() { power_from_page reboot; }
reboot_from_terminal() { check "the terminal restarts the machine" env PYTHONPATH=/usr/share/fwcore PYTHONDONTWRITEBYTECODE=1 python3 -c 'from fwcore.helper import ask; print(ask("terminal", text="reboot", admin=True, who={"user": "test"}))'; sleep 60; }
for _ in $(seq 60); do ip -4 route show default | grep -q . && break; sleep 1; done  # ifupdown of Debian does not wait
wan=$(ip -4 route show default | awk '{ print $5; exit }')
lan=$(ip -br link | awk -v wan="$wan" '$1 != "lo" && $1 != wan && $1 != "vpn0" { print $1; exit }')
# shellcheck source=/dev/null
. /etc/os-release
echo "=== $VERSION_ID, start $stage, WAN $wan, inside $lan"

case $stage in
1)
    echo net.ipv4.ip_forward=1 > /etc/sysctl.d/99-before.conf; sysctl -q -w net.ipv4.ip_forward=1
    ip link set "$lan" up
    apt-get update -q > apt.log 2>&1
    mkdir release; tar xf fwcore.tar.gz -C release --strip-components=1
    if [ "$ID" = debian ]; then # its own tools run the network. A port that gets no address brings the old settings back
        address=$(ip -br -4 addr show "$wan" | awk '{ print $3 }')
        sed 's/Name=%s/Name=nothing-%s/' release/install.sh > release/broken.sh; cmp -s release/install.sh release/broken.sh && echo x >> failed
        check "a failed handover brings the old network back" refuses "is as before" sh release/broken.sh --network
        rm release/broken.sh; for _ in $(seq 30); do ip -4 route show default | grep -q . && break; sleep 1; done
        check "the port has its address again, from Debian" sh -c "ip -br -4 addr show $wan | grep -F '$address' && systemctl is-active NetworkManager && ! systemctl is-active systemd-networkd"
        check "hands the network over to systemd-networkd" sh release/install.sh --network
        check "the address is the same" is "$(ip -br -4 addr show "$wan" | awk '{ print $3 }')" "$address"
        check "Debian's tools do not run it any more" sh -c "! systemctl is-active NetworkManager && ! ifquery --state | grep -v '^lo'"
        check "a second time changes nothing" sh -c "sh release/install.sh --network | grep 'already'"
    fi
    state > before.txt
    check "the installer finds the machine ready" sh release/install.sh --check
    check "the check changes nothing" is "$(dpkg-query -W -f x fwcore 2>/dev/null)" ""
    echo >> release/INSTALL.md
    check "the installer refuses damaged files" refuses "damaged" sh release/install.sh --yes
    truncate -s -1 release/INSTALL.md
    install -d /etc/ufw; [ -e /etc/ufw/ufw.conf ] && cp /etc/ufw/ufw.conf ufw.before; echo ENABLED=yes > /etc/ufw/ufw.conf
    check "the installer refuses next to another firewall" refuses "ufw is on" sh release/install.sh --yes
    if [ -e ufw.before ]; then cp ufw.before /etc/ufw/ufw.conf; else rm -r /etc/ufw; fi
    if grep -q "^ID=debian" /etc/os-release; then
        check "installs on a clean system, although its window closes" closed_window
        fwctl setup-code > installed.log
    else
        check "installs on a clean system" sh release/install.sh --yes
        cp check.log installed.log
    fi
    check "the link stays in no file" gone /var/log/fwcore-install.log
    check "a link for the first admin" grep -q "https://.*/#setup=" installed.log
    grep -A3 "The active rules" installed.log
    check "services run" wait_for_page
    check "installing changes no rules" is "$(rules)" ""
    check "installing leaves routing alone" is "$(forwarding)" 1
    cat > config.json <<EOF
{"version": 1, "interfaces": {"$wan": "WAN", "$lan": "MGMT"}, "management": {"zones": ["MGMT"], "tcp_ports": [22, 443]},
 "interface_addresses": {"$lan": {"mode": "static", "address": "192.168.77.1/24"}}, "network_services": {"$lan": {"dhcp": {"from": "192.168.77.100", "to": "192.168.77.199"}}},
 "dns_servers": ["1.1.1.1"], "routes": [{"name": "branch", "destination": "10.20.0.0/16", "gateway": "192.168.77.2"}], "vpn": {"address": "10.8.0.1/24", "endpoint": "203.0.113.7"},
 "dns_filter": {"networks": ["$lan"]}}
EOF
    # A device behind the firewall, for the page and the records of blocked sites.
    ip netns add pc; ip link add dev0 type veth peer name eth0 netns pc
    ip -n pc addr add 192.168.78.10/24 dev eth0; ip -n pc link set eth0 up; ip -n pc route add default via 192.168.78.1
    install -d /etc/netns/pc; echo nameserver 192.168.78.1 > /etc/netns/pc/resolv.conf
    cat > blocked.json <<EOF
{"version": 1, "interfaces": {"$wan": "WAN", "$lan": "MGMT", "dev0": "LAN"}, "management": {"zones": ["MGMT"], "tcp_ports": [22, 443]},
 "interface_addresses": {"dev0": {"mode": "static", "address": "192.168.78.1/24"}}, "network_services": {"dev0": {}}, "dns_servers": ["1.1.1.1"],
 "dns_filter": {"networks": ["dev0"], "block": ["casino.net"]}, "block_page": {"contact": "Sam", "https": true}, "blocked": {"days": 7}}
EOF
    check "applies the page for blocked sites" keep blocked.json
    check "a blocked name shows the page" shows http://casino.net/
    check "a visit that no rule allows shows the page" shows http://1.1.1.1/
    check "https shows it with the certificate" shows https://casino.net/ --cacert /var/lib/fwcore-page/ca.pem
    check "only its service can read the key" is "$(stat -c '%U %a' /var/lib/fwcore-page/ca.key)" "fwcore-page 600"
    check "the records say what was blocked and why" recorded
    mac=$(ip netns exec pc cat /sys/class/net/eth0/address)
    sed 's/"block": \["casino.net"\]/"block": ["casino.net", "example.org"], "allow_for": [{"site": "example.org", "devices": ["kids"]}]/; s/"version": 1,/"version": 1, "address_groups": [{"name": "kids", "members": ["'"$mac"'"]}],/' blocked.json > allowed.json
    check "applies a site that is allowed for a group" keep allowed.json
    check "the group gets the page for other sites" answers casino.net page
    check "the group does not get the page for the allowed site" answers example.org other
    sed "s/$mac/02:00:00:00:00:99/" allowed.json > other.json
    check "applies it for another device" keep other.json
    check "the first device gets the page again" answers example.org page
    # A DNS server that knows every name, because this machine may have no internet.
    ip netns add far; ip link add far0 type veth peer name eth0 netns far; ip addr add 100.64.9.1/24 dev far0; ip link set far0 up
    ip -n far addr add 100.64.9.2/24 dev eth0; ip -n far link set eth0 up; ip -n far link set lo up
    ip netns exec far dnsmasq --conf-file=/dev/null --no-resolv --address=/#/151.101.1.1 --address=/strict.bing.com/151.101.1.2 --pid-file=/run/far.pid
    sed 's/"1.1.1.1"/"100.64.9.2"/; s/"version": 1,/"version": 1, "friction": [{"name": "kids", "devices": ["kids"], "sites": ["reddit.com"], "works": 2, "stops": 60}], "limits": [{"name": "kids", "devices": ["kids"], "down": 10, "up": 2.5}],/; s/"dns_filter": {/"dns_filter": {"safe": ["search"], /' allowed.json > friction.json
    check "applies Friction Mode for one site and a group" keep friction.json
    check "it holds back this site for this device" slowed
    check "safe search leads to the strict server" strict
    nft list table inet fwcore > set.log; check "the speed limit is there" grep -q 'limit rate over 312500 bytes/second' set.log
    sed 's/"version": 1,/"version": 1, "network_templates": [{"name": "school", "devices": ["kids"], "access": "only", "allow": ["bing.com"], "vpn": "block"}],/' friction.json > template.json
    check "applies a network template with only one site" keep template.json
    check "the site works" answers www.bing.com other
    check "another site gets the page" answers www.reddit.com page
    check "the terminal looks at the machine" terminal
    # The same server, reached as an encrypted one. First nobody answers there.
    ip -n far addr add 1.1.1.1/32 dev lo; ip route add 1.1.1.1 via 100.64.9.2; ip route add blackhole 1.0.0.1
    sed 's/"version": 1,/"version": 1, "secure_dns": "cloudflare",/' friction.json > secure.json
    check "encrypted DNS without an answer is undone" undone secure.json
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 9 -subj /CN=far -addext subjectAltName=DNS:cloudflare-dns.com -keyout far.key -out /usr/local/share/ca-certificates/far.crt 2> /dev/null
    update-ca-certificates > /dev/null 2>&1
    ip netns exec far python3 -c '
import socket, ssl, threading
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain("/usr/local/share/ca-certificates/far.crt", "far.key")
def copy(a, b):
    while data := a.recv(9999): b.sendall(data)
    b.close()
def serve(c):
    s = context.wrap_socket(c, server_side=True); d = socket.create_connection(("127.0.0.1", 53))
    threading.Thread(target=copy, args=(d, s), daemon=True).start(); copy(s, d)
listen = socket.create_server(("1.1.1.1", 853))
while True: threading.Thread(target=serve, args=(listen.accept()[0],), daemon=True).start()' 2> tls.log &
    check "encrypted DNS with an answer stays" keep secure.json
    check "its service runs without a user of its own" sh -c 'systemctl is-active fwcore-secure-dns && [ "$(ps -o user= -p "$(systemctl show -P MainPID fwcore-secure-dns)")" != root ]'
    check "devices get their answers that way" strict
    kill $!; kill "$(cat /run/far.pid)"; ip netns delete far; ip route del blackhole 1.0.0.1; rm /usr/local/share/ca-certificates/far.crt; update-ca-certificates > /dev/null 2>&1
    # The firewall moves the device into a VLAN, and answers a switch. The page and the DNS of the VLAN prove that it is there.
    ip -n pc addr flush dev eth0; ip -n pc addr add 192.168.79.10/24 dev eth0; ip -n pc route add default via 192.168.79.1
    echo nameserver 192.168.79.1 > /etc/netns/pc/resolv.conf
    sed 's/"dev0": "LAN"/"dev0": "LAN", "dev0.30": "LAN"/; s/"interface_addresses": {/"interface_addresses": {"dev0.30": {"mode": "static", "address": "192.168.79.1\/24"}, /; s/"network_services": {/"network_services": {"dev0.30": {}, /; s/"networks": \["dev0"\]/"networks": ["dev0", "dev0.30"]/
         s/"version": 1,/"version": 1, "vlans": [{"name": "guests", "port": "dev0", "id": 30}], "vlan_switches": [{"name": "switch", "address": "192.168.79.10"}], "device_vlans": {"'"$mac"'": {"vlan": "dev0.30"}, "02:00:00:00:00:77": {"vlan": "dev0.30", "by": "switch"}},/' blocked.json > vlan.json
    check "applies a VLAN for a device" keep vlan.json
    check "the device is in the VLAN" shows http://casino.net/
    check "the switch learns the VLAN" learns
    check "its service has a user of its own" is "$(ps -o user= -p "$(systemctl show -P MainPID fwcore-vlans)" | head -c 8)" "fwcore-v"
    check "only this service can read the key" is "$(stat -c '%U %G %a' /etc/fwcore/vlans.key)" "root fwcore-vlans 640"
    ip -n pc addr flush dev eth0; ip -n pc addr add 192.168.78.10/24 dev eth0; ip -n pc route add default via 192.168.78.1
    echo nameserver 192.168.78.1 > /etc/netns/pc/resolv.conf
    ip link add pp0 type veth peer name provider; ip link set provider up
    key=$(asks 'print(ask("save_secret", value="long-key-for-tests", who={"user": "test"})["secret"])')
    phone=$(PYTHONPATH=/usr/share/fwcore PYTHONDONTWRITEBYTECODE=1 python3 -c 'import json
from fwcore import ike
print(json.dumps({"name": "iphone", "address": "10.20.0.2", "networks": ["192.168.78.0/24"], **ike.device("m0123456789abcdef.vpn")[2]}))')
    office=$(asks 'from fwcore import openvpn
key, cert, _ = openvpn.certificate("branch", True)
print(ask("save_ovpn", file=f"client\ndev tun\nremote 203.0.113.8 1194 udp\n<ca>\n{cert}</ca>\n<cert>\n{cert}</cert>\n<key>\n{key}</key>\n", user="", password="", who={"user": "test"})["profile"])')
    watch=$(asks 'from pathlib import Path
from fwcore import others
import base64, json
code, keep = others.make_code(Path("/var/lib/fwcore-web/cert.pem").read_text(), 443)
code = json.loads(base64.urlsafe_b64decode(code[4:] + "=="))
print(json.dumps(keep) + ", " + json.dumps("other_firewalls") + ": [" + json.dumps({"name": "itself", "address": "127.0.0.1", "certificate": code["certificate"], "secret": ask("save_secret", value=code["token"], who={"user": "test"})["secret"]}) + "]")')
    login=$(asks 'print(ask("save_port_login", method="peap", password="x", certificates="", who={"user": "test"})["secret"])')
    cat > others.json <<EOF
{"version": 1, "interfaces": {"$wan": "WAN", "$lan": "MGMT", "dev0": "LAN", "pp0": "WAN"}, "management": {"zones": ["MGMT"], "tcp_ports": [22, 443]},
 "interface_addresses": {"dev0": {"mode": "static", "address": "192.168.78.1/24"}, "pp0": {"mode": "pppoe", "user": "me", "secret": "$key"}}, "network_services": {"dev0": {}}, "dns_servers": ["1.1.1.1"],
 "guest_portal": {"networks": ["dev0"], "title": "Hello guests"}, "ipsec_sites": [{"name": "branch", "networks": ["10.30.0.0/16"], "endpoint": "203.0.113.9", "ours": ["dev0"], "secret": "$key"}],
 "routing": {"announce": ["dev0"], "ospf": {"networks": ["dev0"]}, "rip": {"networks": ["dev0"]}, "bgp": {"as": 65001, "neighbors": [{"name": "core", "address": "192.168.78.9", "as": 65002, "secret": "$key"}]}},
 "vpn": {"address": "10.18.0.1/24", "endpoint": "192.168.78.1"}, "openvpn": {"address": "10.19.0.1/24"}, "ike": {"address": "10.20.0.1/24"},
 "vpn_devices": [{"name": "laptop", "address": "10.19.0.2", "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=", "openvpn": "k0123456789abcdef"}, $phone],
 "port_logins": {"pp0": {"method": "peap", "user": "me", "secret": "$login"}},
 "openvpn_sites": [{"name": "office", "networks": ["10.31.0.0/16"], "ours": ["dev0"], "profile": "$office"}],
 "watched_by": $watch, "settings_given": ["filter", "names"], "settings_from": {"firewall": "itself", "parts": ["filter", "names"]}, "dns_names": [{"name": "nas", "address": "192.168.78.10"}],
 "websites": [{"name": "cloud", "host": "cloud.duckdns.org", "to_address": "192.168.78.10", "to_port": 8080, "more": ["192.168.78.11"]}], "flow_export": {"server": "192.168.78.10", "networks": ["dev0"]}, "sign_in_server": {"server": "192.168.78.10", "secret": "$key"},
 "intrusion": {"networks": ["dev0"], "block": true}}
EOF
    check "applies PPPoE, IPsec, dynamic routing, websites, records of connections, a page for guests and intrusion protection" keep others.json
    sleep 20
    check "their services run" others
    check "guests see the page" signs_in
    check "the routers are asked" asks 'found = ask("routing"); print(found); assert not found["problem"] and [n["name"] for n in found["neighbors"]] == ["core"]'
    check "the websites are ready" asks 'import time
for _ in range(30):
    found = ask("websites"); print(found)
    if found: break
    time.sleep(2)
assert list(found) == ["cloud.duckdns.org"]'
    check "a visitor by http is sent to https" is "$(curl -sS --max-time 5 -o /dev/null -w '%{redirect_url}' -H 'Host: cloud.duckdns.org' http://127.0.0.1:5382/)" https://cloud.duckdns.org/
    check "OpenVPN has its interface" sh -c "ip -4 addr show ovpn0 | grep 10.19.0.1/24"
    check "the page sees the key for OpenVPN" asks 'import time
for _ in range(30):
    import os
    if os.path.exists("/run/fwcore-openvpn/status.json"): break
    time.sleep(2)
open("/run/fwcore-openvpn/status.json").read(); found = ask("vpn")["devices"]; print(len(found)); assert [d["online"] for d in found] == [False, False]'
    check "the page may read the states" sh -c 'stat -c %a /run/fwcore-openvpn/status.json /run/fwcore-websites/status.json | sort -u | grep -x 644'
    check "OpenVPN gives its certificate, and keeps its key" asks 'found = ask("openvpn"); assert "BEGIN CERTIFICATE" in found["cert"] and "PRIVATE" not in str(found)'
    check "wpa_supplicant waits for the other side" sh -c 'for _ in $(seq 20); do grep "not asked" /run/fwcore-port-login/status.json && exit; sleep 1; done; cat /run/fwcore-port-login/status.json; journalctl -u fwcore-port-login --no-pager | tail; exit 1'
    check "the way to a site with OpenVPN is there" sh -c "ip route get 10.31.0.1 | grep 'dev ovs-'"
    check "OpenVPN for sites runs without rights" sh -c 'for p in $(pgrep -u fwcore-openvpn -f openvpn-sites/ovs); do grep CapEff /proc/$p/status; done | grep -x "CapEff:.0000000000000000"'
    check "the site is asked" asks 'found = ask("vpn")["openvpn_sites"]; print(found); assert found["office"]["connected"] is False and "ready" not in str(found) and "missing" not in str(found)'
    check "the VPN for iPhones has its interface" sh -c "ip -4 addr show ike0 | grep 10.20.0.1/24"
    check "strongSwan knows the iPhone" sh -c 'swanctl --list-conns | grep m0123456789abcdef.vpn; stat -c %a /run/fwcore-ipsec/phones.json | grep -x 644'
    check "it gives its certificate, and keeps its key" asks 'found = ask("ike"); assert len(found["certificate"]) > 500 and "PRIVATE" not in str(found)'
    check "only root can read that key" is "$(stat -c '%U %a' /etc/fwcore/ike.key)" "root 600"
    check "the server for logins is asked" asks 'from fwcore.engine import ApplyError
try: ask("check_password", user="bob", password="x")
except ApplyError as error: print(error); assert "does not answer" in str(error) or "cannot be reached" in str(error)
else: raise SystemExit(1)'
    check "a watched firewall answers" asks 'import time
for _ in range(30):
    found = ask("others"); print(found)
    if found and found["itself"]["ok"]: break
    time.sleep(2)
assert found["itself"]["found"]["version"] and found["itself"]["found"]["warnings"] >= 0'
    check "its settings are read, and nothing wrong is taken over" asks 'import time
for _ in range(30):
    found = ask("others")["itself"].get("settings"); print(found)
    if found: break
    time.sleep(2)
assert found["problem"] == "ad blocking is off there" and found["time"] is None'
    check "the other firewall is asked" asks 'found = ask("vpn"); print(found["ipsec"]); assert "branch" in str(found["ipsec"])'
    check "Suricata works with the public rules" inspects; cat check.log | cut -c1-600 | tail -20
    cat > pair.json <<EOF
{"version": 1, "interfaces": {"$wan": "WAN", "$lan": "MGMT", "dev0": "LAN", "pp0": "DMZ"}, "management": {"zones": ["MGMT"], "tcp_ports": [22, 443]},
 "interface_addresses": {"dev0": {"mode": "static", "address": "192.168.78.2/24"}, "pp0": {"mode": "static", "address": "10.9.0.1/30"}}, "network_services": {"dev0": {"dhcp": {"from": "192.168.78.100", "to": "192.168.78.120"}}}, "dns_servers": ["1.1.1.1"],
 "pair": {"port": "pp0", "peer": "10.9.0.2", "secret": "$key", "addresses": {"dev0": {"shared": "192.168.78.1", "other": "192.168.78.3"}}}}
EOF
    check "applies a second firewall" keep pair.json
    check "this one has the shared address" shares
    sed 's/"192.168.78.120"/"192.168.78.130"/; s/"dns_servers"/"vlans": [{"name": "more", "port": "dev0", "id": 31}], "dns_servers"/; s/"dev0": "LAN"/"dev0": "LAN", "dev0.31": "LAN"/; s/"interface_addresses": {/"interface_addresses": {"dev0.31": {"mode": "static", "address": "192.168.80.2\/24"}, /; s/"addresses": {/"addresses": {"dev0.31": {"shared": "192.168.80.1", "other": "192.168.80.3"}, /' pair.json > pair2.json
    check "applies one more network" keep pair2.json
    check "it still has the shared address" shares
    check "connections do not carry times, which end conntrackd of Ubuntu 26.04" is "$(cat /proc/sys/net/netfilter/nf_conntrack_timestamp)" 0
    check "the services for the pair were not restarted by themselves" sh -c '[ "$(systemctl show -P NRestarts fwcore-pair)" = 0 ] || { journalctl -u fwcore-pair --no-pager -o short-precise | grep -B12 "stopped by itself" | cut -c1-170; exit 1; }'
    ip netns delete pc; rm -r /etc/netns/pc
    ip link add p1 type veth peer name q1; ip link add p2 type veth peer name q2; ip link set q1 up; ip link set q2 up
    for kind in switch lacp backup; do
        group=lag-box; [ "$kind" = switch ] && group=sw-box
        cat > group.json <<EOF
{"version": 1, "interfaces": {"$wan": "WAN", "$lan": "MGMT", "$group": "LAN", "$group.8": "LAN"}, "management": {"zones": ["MGMT"], "tcp_ports": [22, 443]},
 "port_groups": [{"name": "box", "kind": "$kind", "ports": ["p1", "p2"]}], "vlans": [{"name": "on-top", "port": "$group", "id": 8}],
 "interface_addresses": {"$group": {"mode": "static", "address": "192.168.81.1/24"}, "$group.8": {"mode": "static", "address": "192.168.82.1/24"}}, "network_services": {"$group": {}}}
EOF
        check "puts two ports together ($kind)" keep group.json
        check "both ports are in it, with its address and VLAN ($kind)" sh -c "[ \"\$(ls -d /sys/class/net/$group/lower_p1 /sys/class/net/$group/lower_p2 | wc -l)\" = 2 ] && ip -4 addr show $group | grep 192.168.81.1/24 && ip -4 addr show $group.8 | grep 192.168.82.1/24"
    done
    cat > six.json <<EOF
{"version": 1, "interfaces": {"$wan": "WAN", "$lan": "MGMT", "dev0": "LAN", "pp0": "WAN"}, "management": {"zones": ["MGMT"], "tcp_ports": [22, 443]}, "network_services": {"dev0": {}}, "dns_servers": ["1.1.1.1"],
 "interface_addresses": {"dev0": {"mode": "static", "address": "192.168.78.1/24"}, "pp0": {"mode": "static", "address": "10.9.0.1/30"}},
 "ipv6": {"port": "pp0", "networks": ["dev0"], "nat64": ["dev0"], "address": "2001:db8:1::2/64", "gateway": "2001:db8:1::1", "prefix": "2001:db8:88::/56"}}
EOF
    ip link add dev0 type veth peer name dev1; ip link set dev1 up  # the other end went away with its namespace
    check "lets devices without IPv4 in" keep six.json
    check "the way to IPv4 servers is there, and its program has no rights" sh -c 'for _ in $(seq 20); do pgrep -u fwcore-nat64 tayga > /dev/null && break; sleep 1; done; ip -6 route | grep "dev nat64-0" && grep CapEff "/proc/$(pgrep -u fwcore-nat64 tayga)/status" | grep 0000000000000000 && [ "$(systemctl show -P NRestarts fwcore-nat64)" = 0 ] || { journalctl -u fwcore-nat64 --no-pager | tail; exit 1; }'
    check "applies and keeps a configuration" keep config.json
    check "nothing is left of the others" gone /etc/fwcore/nat64.json /run/fwcore-nat64 /sys/class/net/nat64-0 /sys/class/net/nat64 /run/fwcore-portal /run/fwcore-routing/status.json /run/fwcore-intrusion /sys/class/net/ipsec0 /sys/class/net/ike0 /etc/fwcore/routing.json /etc/fwcore/intrusion.json /run/fwcore-websites /etc/fwcore/flows.json /sys/class/net/ovpn0 /run/fwcore-openvpn "/sys/class/net/ovs-$(echo "$office" | cut -c2-9)" /etc/fwcore/openvpn-sites.json /etc/fwcore/port-logins.json /run/fwcore-port-login /sys/class/net/sw-box /sys/class/net/lag-box /sys/class/net/p1/master
    check "helper, web page, DHCP, DNS and its filter run" running
    check "the DNS filter has its lists" filtering
    check "the web app can read the measurements" measuring
    check "the VPN, the address and the route are there" network
    rules > rules.txt
    next 2 reboot_from_terminal ;;
2)
    check "services run after a restart" wait_for_page
    check "helper, web page, DHCP, DNS and its filter run" running
    check "the VPN, the address and the route are there" network
    check "the rules load at the start" sh -c "nft -s list ruleset | diff rules.txt -"
    check "the rules load before the network" python3 -c "
import subprocess
a, b = (int(subprocess.check_output(['systemctl', 'show', '-P', p, u])) for p, u in (('ExecMainExitTimestampMonotonic', 'fwcore-boot'), ('ExecMainStartTimestampMonotonic', 'systemd-networkd')))
print(a, b); assert 0 < a < b"
    check "installs again over itself" apt-get install -yq --reinstall ./fwcore.deb
    check "and leaves the rules alone" sh -c "nft -s list ruleset | diff rules.txt -"
    check "removes" apt-get remove -yq fwcore
    grep -A3 "no longer" check.log
    check "no rules after removing" is "$(rules)" ""
    check "routing is as before the install" is "$(forwarding)" 1
    check "no services, no VPN, no program" gone /usr/lib/systemd/system/fwcore* /etc/systemd/system/*/fwcore* /usr/share/fwcore /usr/sbin/fwctl /sys/class/net/vpn0
    check "no process" is "$(pgrep -af 'fwcore|dnsmasq')" ""
    check "the settings stay" ls /var/lib/fwcore/state.json /var/lib/fwcore-web/cert.pem
    check "installs again after removing" apt-get install -yq ./fwcore.deb
    check "services run" wait_for_page
    check "still no rules" is "$(rules)" ""
    check "the old version can come back" sh -c "fwctl restore && nft -s list ruleset | diff rules.txt - && fwctl cancel"
    check "purges" apt-get purge -yq fwcore
    next 3 ;;
3)
    ip link set "$lan" up
    state > after.txt
    [ ! -f before.txt ] || check "after purging, all is as before the install" same before.txt after.txt

    dpkg -s nftables > /dev/null 2>&1 || apt-get update -q > apt.log 2>&1
    mkdir mvp; tar xf mvp.tar -C mvp
    check "the MVP installs" sh mvp/install.sh
    wait_for_page
    PYTHONPATH=/usr/local/lib/fwcore python3 - > made.log 2>&1 <<'EOF'
import time
from fwcore.auth import Auth, totp
auth = Auth("/var/lib/fwcore-web")
code = auth.new_setup_code()
auth.finish_setup(code, "fwadmin", "correct horse battery staple", totp(auth.setup_secret(code), int(time.time() // 30)))
EOF
    cat made.log; chown fwcore:fwcore /var/lib/fwcore-web/*
    cat > config.json <<EOF
{"version": 1, "interfaces": {"$wan": "WAN", "$lan": "LAN"}, "management": {"zones": ["LAN"], "tcp_ports": [22, 443]},
 "rules": [{"name": "lan-to-internet", "src_zone": "LAN", "dst_zone": "WAN", "action": "allow", "log": true}], "outbound_nat": [{"name": "nat", "src_zone": "LAN"}]}
EOF
    check "the MVP keeps a configuration" keep config.json
    rules > rules.txt; version > version.txt
    check "upgrades the MVP" apt-get install -yq ./fwcore.deb
    hash -r  # fwctl is in another folder now
    check "services run" wait_for_page
    check "the rules did not change" sh -c "nft -s list ruleset | diff rules.txt -"
    check "the same version is in use" is "$(version)" "$(cat version.txt)"
    check "the login is now an admin" is "$(PYTHONPATH=/usr/share/fwcore PYTHONDONTWRITEBYTECODE=1 python3 -c 'from fwcore.auth import Auth; print(Auth("/var/lib/fwcore-web").role("fwadmin"))')" Admin
    check "nothing of the old installation is left" gone /usr/local/lib/fwcore /usr/local/sbin/fwctl /etc/systemd/system/fwcore*
    next 4 reboot_from_page ;;
4)
    check "services run after a restart" wait_for_page
    check "the same rules load after a restart" sh -c "nft -s list ruleset | diff rules.txt -"
    # Older versions of the program: one that works, and one whose web page does not start.
    now=$(fwctl --version)
    dpkg-deb -R fwcore.deb old; cp old/usr/share/fwcore/fwcore/web.py fwcore-web.py
    for made in 1.0.0 1.0.1 9.0.0 9.0.1; do
        sed -i "s/^Version: .*/Version: $made/" old/DEBIAN/control
        echo "__version__ = \"$made\"" > old/usr/share/fwcore/fwcore/__init__.py
        if [ "${made#*.0.}" = 0 ]; then cp fwcore-web.py old/usr/share/fwcore/fwcore/web.py; else echo 'raise SystemExit("broken")' > old/usr/share/fwcore/fwcore/web.py; fi
        (cd old && find usr -type f -print0 | xargs -0 md5sum) > sums; mv sums old/DEBIAN/md5sums
        dpkg-deb --root-owner-group -b old "$made.deb" > /dev/null
    done
    check "installs an older version" apt-get install -yq --allow-downgrades ./1.0.0.deb; cp check.log check.log.kept
    check "the version before it was kept" sh -c "! grep 'could not be kept' check.log.kept && ls /var/lib/fwcore/programs/$now.deb /var/lib/fwcore/programs/$now.settings"
    check "it runs" wait_for_page
    sed 's/lan-to-internet/lan-to-outside/' config.json > other.json
    check "it keeps other settings" keep other.json
    check "the version before it can come back from the web page" sh -c "PYTHONPATH=/usr/share/fwcore python3 -B -c 'from fwcore.helper import ask; print(ask(\"programs\")); ask(\"go_back\", program=\"$now\", who={\"user\": \"anna\", \"source\": \"test\"})'"
    check "it is back" goes_back "$now"
    check "with its settings" sh -c "nft -s list ruleset | diff rules.txt - && fwctl show config | grep lan-to-internet"
    cp 1.0.1.deb /var/lib/fwcore/programs/; cp config.json /var/lib/fwcore/programs/1.0.1.settings
    check "one that does not work is refused" refuses "is back: its web page did not answer" fwctl go-back 1.0.1
    check "and the present one works again" sh -c "[ \"\$(fwctl --version)\" = '$now' ] && fwctl show config | grep lan-to-internet && nft -s list ruleset | diff rules.txt -"
    check "services run" wait_for_page
    # Updates from the web page: of the system, and of the firewall itself.
    mkdir -p test/DEBIAN news
    for made in 1.0 2.0; do printf 'Package: fwtest\nVersion: %s\nArchitecture: all\nMaintainer: x <x@localhost>\nDescription: x\n' $made > test/DEBIAN/control; dpkg-deb -b test news/fwtest_$made.deb > /dev/null; done
    dpkg -i news/fwtest_1.0.deb > /dev/null
    (cat test/DEBIAN/control; echo "Filename: ./fwtest_2.0.deb"; echo "Size: $(stat -c %s news/fwtest_2.0.deb)"; echo "SHA256: $(sha256sum < news/fwtest_2.0.deb | cut -d' ' -f1)") > news/Packages
    chmod a+x /root; chmod -R a+rX news; echo "deb [trusted=yes] file:/root/news ./" > /etc/apt/sources.list.d/news.list
    check "the page finds an update of the system" finds_update
    check "and installs it" updated system
    check "it is there, and the firewall is the same" is "$(dpkg-query -W -f '${Package} ${Version}, ' fwcore fwtest; apt-mark showhold)" "fwcore $now, fwtest 2.0, "
    check "a restart is recommended" asks 'found = ask("updates"); print(found); assert found["restart"]'
    check "a new version that does not work goes away again" broken_update
    check "the present one is in use" sh -c "[ \"\$(fwctl --version)\" = '$now' ] && nft -s list ruleset | diff rules.txt -"
    check "its page answers" wait_for_page
    # The project's folder with new versions: here a folder on the disk in its place.
    name=fwcore-9.0.0; mkdir -p shop/$name; cp 9.0.0.deb shop/$name/fwcore_9.0.0_all.deb; (cd shop/$name && sha256sum ./*.deb > SHA256SUMS); tar -C shop -czf shop/$name.tar.gz $name
    printf '{"version": "9.0.0", "file": "%s.tar.gz", "sha256": "%s"}' $name "$(sha256sum < shop/$name.tar.gz | cut -d' ' -f1)" > shop/latest.json
    mkdir -p /etc/systemd/system/fwcore-update.service.d; printf '[Service]\nEnvironment=FWCORE_SOURCE=file:///root/shop/\n' > /etc/systemd/system/fwcore-update.service.d/test.conf; systemctl daemon-reload
    check "a new version of the project is found" updated check
    check "it is fetched and installed from the web page" updated firewall offer
    check "it is in use, with the same settings and rules" sh -c "[ \"\$(fwctl --version)\" = 9.0.0 ] && fwctl show config | grep lan-to-internet && nft -s list ruleset | diff rules.txt -"
    check "the page of the new one answers" wait_for_page
    check "the version before it was kept too" ls "/var/lib/fwcore/programs/$now.deb"
    check "no service failed" is "$(systemctl list-units --failed --no-legend | grep fwcore)" ""
    if [ -s failed ]; then echo "=== $VERSION_ID: $(wc -l < failed) CHECKS FAILED"; else echo "=== $VERSION_ID: ALL CHECKS PASSED"; fi
    sync; asks "ask('power', what='poweroff', who={'user': 'anna', 'source': 'test'})"; sleep 90
    echo "FAIL  the page shuts the machine down"; poweroff ;;
esac
