# Firewall From Scratch

A self-built firewall for a dedicated Ubuntu or Debian machine, based on nftables.

**Status: 1.4 release candidate.** You manage zones, address and service objects, ordered rules, NAT and port
forwards on a web page, see what was blocked, isolate a device with one click, and save and restore backups. You can
also set the IP address of each network port, split one port into several networks (VLANs), and let the firewall give
devices their addresses (DHCP) and answer name lookups (DNS). Phones and laptops elsewhere connect through a WireGuard
VPN. Several people can manage it, each with their own role, and every version of the settings can be compared and brought
back. Changes are applied safely: unless the page reaches the firewall over a new connection within 90 seconds, the previous rules
come back.

Version 1.1 adds a live dashboard, a page for every device, ad, app and country blocking, an optional record of the sites and apps that devices use, rules at set
times, decoy addresses, alerts, and a second internet connection as a backup.

Version 1.3 adds network templates for networks, groups and devices, traffic through a VPN service, speed limits for networks, a new devices page and a small terminal. The VPN is managed by people: users with their own keys, and user groups that say what they reach.

Version 1.4 adds what larger firewalls have: IPv6, PPPoE, VPN to other sites (WireGuard, and IPsec or OpenVPN for other brands), several ports as one switch or one line, a VPN that iPhones, iPads and Macs have built in, OpenVPN, websites on your own servers with free certificates, dynamic routing (OSPF, BGP), intrusion prevention with Suricata, load balancing, short waiting times under load, a sign-in page for guests, notifications, encrypted automatic backups and more. The [comparison with pfSense](docs/features.md) says what is there and what is missing.

![The dashboard, with sample data](docs/images/dashboard.png)

**Start here:** [install it on a new machine](docs/install-from-scratch.md) and [the whole project on one page](docs/project.md).

More: [admin guide](docs/admin-guide.md), [upgrading and removing](docs/upgrading.md), [architecture](docs/architecture.md), [security design and threat model](docs/security.md),
[smoke tests for Hyper-V](docs/smoke-tests.md), [test report](docs/test-report.md),
[demo script](docs/demo-script.md).

## Install it

On a dedicated machine with Ubuntu Server 24.04 or 26.04 or Debian 13, with the archive from the folder [download](download):

    tar xf fwcore-*.tar.gz && cd fwcore-*/
    sudo sh install.sh      # checks the machine, then installs or updates; does not change the active rules

It prints a one-time link to create your admin login. The [installation guide](docs/install-from-scratch.md) goes from an empty computer to a working network. To build the archive
yourself, run `sh build-release.sh`. The [admin guide](docs/admin-guide.md) covers daily use, and
[upgrading and removing](docs/upgrading.md) covers updates, the way back, and a clean uninstall.

## From the command line

    sudo fwctl status
    sudo fwctl setup-code            # prints a one-time link to create an admin, or to replace a lost login
    sudo fwctl unlock                # ends a login lockout
    sudo fwctl apply my-config.json  # then open the link it prints
    sudo fwctl restore               # back to the previous version, also with a countdown
    sudo fwctl recover               # from the console: reload the last confirmed version
    sudo fwctl recover --disable     # from the console: remove all rules

    PYTHONPATH=src python3 -m fwcore preview examples/lab.json   # print the rules only; needs no installation

## How safe apply holds up

- The countdown runs in the privileged service, so closing the browser or killing the web app does not stop it.
- If that service or the whole machine restarts during the countdown, the last confirmed version comes back.
- At boot, rules load before the network starts. If they cannot load, all traffic is blocked and
  `fwctl recover` on the console repairs it.
- The web app runs as its own user without root rights. It can only ask the privileged service for a fixed list of actions.

## How the web interface is protected

- Login needs a password (stored with Argon2id) and a phone code that works once. Five failures lock that user for 15 minutes.
- Three roles: Admin does everything, Operator changes the firewall but not the users, Auditor only reads. The server checks them.
- Sessions end after 30 idle minutes. Changes also need a token that other websites cannot read.
- Logins, changes, confirms and rollbacks go to an audit log that only root can write.
- Known limit: someone who takes over the web app itself can change rules while the machine runs, but cannot
  edit the audit log.

## Test it

    PYTHONPATH=src python3 -m unittest discover -t . -s tests              # unit tests; some need root
    sudo sh vm-test.sh                                                     # everything, on a lab VM

The second command also sends real traffic between a client, a server and a firewall, each in its own
network namespace. It does not touch the machine's own interfaces, rules or settings.

`tests/package/run.sh` installs, upgrades and removes the package on a clean Ubuntu in a virtual machine, and `tests/package/debian.sh` on a clean Debian.

## Limits

- Devices on the same subnet talk directly, so isolating a device cannot stop that traffic.
- Rule changes affect new connections only, unless you add `--end-connections`. Isolation always cuts open ones.
- IPv6 is blocked until you turn it on. A device with rules or limits of its own stays on IPv4.
