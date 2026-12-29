# Firewall From Scratch

A self-built firewall for a dedicated Ubuntu machine, based on nftables.

**Status: milestone M1.** This turns a JSON configuration into an nftables ruleset: zones, address and
service objects, ordered rules, NAT, port forwards, device isolation, and an IPv6 block. There is no
command to apply it yet. Applying waits for milestone M2, which adds automatic rollback.

## Try it

    PYTHONPATH=src python3 -m fwcore examples/lab.json

Needs Python 3.12 or newer. There is nothing else to install.

## Test it

    PYTHONPATH=src python3 -m unittest discover -t . -s tests              # unit tests; some need root
    sudo sh vm-test.sh                                                     # everything, on a lab VM

The second command also sends real traffic between a client, a server and a firewall, each in its own
network namespace. It does not touch the machine's own interfaces, rules or settings.

## Limits

- Devices on the same subnet talk directly, so isolating a device cannot stop that traffic.
- Rule changes affect new connections only. Isolation also cuts open ones.
- IPv6 is blocked, not filtered.
