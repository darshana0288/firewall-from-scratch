# Firewall From Scratch

A self-built firewall for a dedicated Ubuntu machine, based on nftables.

**Status: milestone M2.** A JSON configuration becomes an nftables ruleset: zones, address and service
objects, ordered rules, NAT, port forwards, device isolation, and an IPv6 block. Changes are applied
safely: unless you confirm one over a new connection within 90 seconds, the previous rules come back.
There is no web UI yet (M3), so the confirm page is plain HTTP and protected only by a one-time code.

## Use it

    PYTHONPATH=src python3 -m fwcore preview examples/lab.json   # print the rules only
    sudo sh install.sh                                           # install the services; applies nothing
    sudo fwctl apply my-config.json                              # then open the link it prints
    sudo fwctl status
    sudo fwctl restore                                           # back to the previous version, also with a countdown
    sudo fwctl recover                                           # from the console: reload the last confirmed version
    sudo fwctl recover --disable                                 # from the console: remove all rules

Needs Ubuntu 24.04, Python 3.12 or newer and nftables. There is nothing else to install.

## How safe apply holds up

- The countdown runs in the privileged service, so closing the browser or killing the web app does not stop it.
- If that service or the whole machine restarts during the countdown, the last confirmed version comes back.
- At boot, rules load before the network starts. If they cannot load, all traffic is blocked and
  `fwctl recover` on the console repairs it.
- The web app runs as its own user. It may only read the status and pass on a confirm.

## Test it

    PYTHONPATH=src python3 -m unittest discover -t . -s tests              # unit tests; some need root
    sudo sh vm-test.sh                                                     # everything, on a lab VM

The second command also sends real traffic between a client, a server and a firewall, each in its own
network namespace. It does not touch the machine's own interfaces, rules or settings.

## Limits

- Devices on the same subnet talk directly, so isolating a device cannot stop that traffic.
- Rule changes affect new connections only, unless you add `--end-connections`. Isolation always cuts open ones.
- IPv6 is blocked, not filtered.
