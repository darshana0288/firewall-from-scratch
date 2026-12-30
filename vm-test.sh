#!/bin/sh
# Runs every test, then checks that this machine's own network, settings files and services are unchanged.
cd "$(dirname "$0")" || exit 1
echo "Testing. This takes about a minute and shows nothing until it ends. Please wait..."
export PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 FW_REQUIRE_IPV6=1
# Checksums, because one of the files is the private key of the VPN.
state() { nft -s list ruleset; ip -br addr | awk '{print $1, $2, $3}'; ip route; sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding; ip netns list; ls -l /etc/fwcore /etc/systemd/network; sha256sum /etc/fwcore/* /etc/systemd/network/*; systemctl show -p ActiveState,MainPID fwcore-dns fwcore-filter fwcore-helper fwcore-web; } 2>/dev/null
state > /tmp/fw-before.txt
python3 -m unittest -v tests.netns.test_safe_apply tests.netns.test_addresses tests.netns.test_services > /tmp/fw-result-2.txt 2>&1 &
python3 -m unittest -v tests.test_filter tests.test_model tests.test_diff tests.test_compiler tests.test_engine tests.test_auth tests.test_kernel tests.test_web tests.netns.test_traffic > /tmp/fw-result.txt 2>&1
wait
state > /tmp/fw-after.txt
tail -qn 3 /tmp/fw-result.txt /tmp/fw-result-2.txt
if cmp -s /tmp/fw-before.txt /tmp/fw-after.txt; then echo "VM network unchanged"; else echo "VM NETWORK CHANGED"; fi
