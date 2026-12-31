#!/bin/sh
# Runs every test, then checks that this machine's own network, settings files and services are unchanged.
cd "$(dirname "$0")" || exit 1
echo "Testing. This takes about a minute and shows nothing until it ends. Please wait..."
export PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 FW_REQUIRE_IPV6=1
# Checksums, because one of the files is the private key of the VPN. Without what is in the sets (-t): Friction Mode fills some while devices are in use.
state() { nft -s -t list ruleset; ip -br addr | awk '{print $1, $2, $3}'; ip route; sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding; ip netns list; ls -l /etc/fwcore /etc/systemd/network; sha256sum /etc/fwcore/* /etc/systemd/network/*; systemctl show -p ActiveState,MainPID fwcore-dns fwcore-filter fwcore-helper fwcore-monitor fwcore-web; } 2>/dev/null
state > /tmp/fw-before.txt
# For a quick look at some tests only, name them in tests/only.txt.
run() { file=$1; shift; python3 -m unittest -v "$@" > "/tmp/fw-result$file.txt" 2>&1; }
s=tests.netns.test_services
rm -f /tmp/fw-result*.txt
if [ -s tests/only.txt ]; then
    # shellcheck disable=SC2046
    run "" $(cat tests/only.txt)
else
    run -2 tests.netns.test_safe_apply tests.netns.test_addresses $s.ServiceTest $s.FilterTest &
    run -3 $s.TemplateTest $s.ActivityTest &
    run -4 $s.FrictionTest $s.BlockPageTest &
    # shellcheck disable=SC2046
    run "" $(ls tests/test_*.py | sed 's/\//./;s/\.py$//') tests.netns.test_traffic tests.netns.test_failover tests.netns.test_edge tests.netns.test_inside
    wait
fi
state > /tmp/fw-after.txt
tail -qn 3 /tmp/fw-result*.txt
if cmp -s /tmp/fw-before.txt /tmp/fw-after.txt; then echo "VM network unchanged"; else echo "VM NETWORK CHANGED"; fi
