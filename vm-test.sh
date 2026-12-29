#!/bin/sh
# Runs every test, then checks that this machine's own network is unchanged.
cd "$(dirname "$0")" || exit 1
state() { nft -s list ruleset; ip -br addr | awk '{print $1, $2, $3}'; ip route; sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding; ip netns list; }
state > /tmp/fw-before.txt
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 FW_REQUIRE_IPV6=1 python3 -m unittest discover -t . -s tests -v > /tmp/fw-result.txt 2>&1
state > /tmp/fw-after.txt
tail -n 4 /tmp/fw-result.txt
if cmp -s /tmp/fw-before.txt /tmp/fw-after.txt; then echo "VM network unchanged"; else echo "VM NETWORK CHANGED"; fi
