# The project: what was built, how, and what is left

State: 31 December 2026, version 1.4.0~rc16. This page collects the whole project in one place. For using the firewall, see the
[admin guide](admin-guide.md); for a new machine, the [installation guide](install-from-scratch.md).

## In short

Firewall From Scratch turns a dedicated Ubuntu or Debian machine into a network firewall that is managed on a web page, similar in feel to the
products of Ubiquiti. It is not a skin over another firewall product: the rules, the safe way to apply them, the web app and the services around them were
written for this project. It stands on parts of Linux that are proven: nftables for the rules, systemd-networkd for the ports, dnsmasq for DHCP and DNS, and WireGuard for the VPN. IPsec, dynamic routing, PPPoE and intrusion prevention use strongSwan, FRRouting, pppd and Suricata, and two firewalls as a pair use keepalived and conntrackd, which run only when they are set up.

The owner, Darshana, decided what it should do and tried it on a Hyper-V lab with a real Windows client. Claude, an AI developer, wrote the code, the tests and these pages.

![The dashboard, with sample data](images/dashboard.png)

## What it does

| Area | What you can do |
| --- | --- |
| **Rules** | Zones (WAN, LAN, DMZ, MGMT, VPN), ordered rules with allow, deny and reject, rules at set times, NAT, port forwards. What no rule allows is blocked. IPv6 is blocked until it is turned on, and then has the same rules. |
| **Safe changes** | Every change starts with a draft and a preview. If the page cannot reach the firewall afterwards, the old settings come back after 90 seconds. Undo, history, comparison of versions, backup. |
| **Networks** | Port addresses, VLANs, static routes, guest networks. The VLAN of each device is chosen on the firewall, which moves the device itself or tells managed switches and access points (RADIUS). |
| **Internet** | A second internet connection as a backup or to share the load, chosen traffic through a chosen line, PPPoE, IPv6, short waiting times under load, priorities, OSPF and BGP. |
| **DHCP and DNS** | Addresses, reservations, local names, protection against DNS rebinding, encrypted lookups to the internet. |
| **VPN** | Users with labelled keys, and user groups that say what they reach. Also the other way round: chosen devices go out through a VPN service such as Proton VPN or Mullvad. |
| **Other sites** | Networks in other places with WireGuard, or with IPsec if the other side is of another brand. |
| **Attacks** | Intrusion prevention with Suricata, protection against false senders, lists of bad addresses from the internet. |
| **Two firewalls** | A second machine gets the same settings and takes over within seconds. Open connections go on. |
| **Guests** | A sign-in page with a button or codes. |
| **Filtering** | Ads and trackers, categories, apps, countries, safe search. A site can be allowed for some devices only. A page tells people why a site is blocked and whom to ask. |
| **Devices** | Every device with a picture, its maker and everything that is set for it, in one panel. Isolate a device with one click, also its open connections. |
| **Templates and limits** | One set of rules for sites, apps, VPNs and speed, for networks, groups or devices. Speed limits. Friction Mode, which makes connections drop again and again. |
| **Seeing what happens** | Dashboard with traffic, response time and outages, speed test, log, alerts, decoy addresses, and optional records of the sites and apps that devices use. |
| **People** | Sign-in with password and phone code. Three roles: Admin, Operator, Auditor. A log of who did what. |
| **Comfort** | Light and dark look, works on a phone, a terminal with a fixed list of commands, and deleting something together with everything that needs it, after one question. |

![VPN users and user groups, with sample data](images/vpn-users.png)

![Which device uses what, with sample data](images/activity.png)

## How it is built

```mermaid
flowchart LR
  browser[Browser] -- HTTPS --> web["Web app<br>no root rights"]
  web -- fixed list of requests --> helper["Helper<br>root, few rights"]
  console["fwctl on the console"] --> helper
  helper -- one transaction --> nft["nftables"]
  helper --> services["Ports, DHCP, DNS, VPN, filter"]
```

- **One model.** All settings are one JSON document. `model.py` checks it and refuses anything that it does not know. `compiler.py` turns it into one nftables script, which is loaded completely or not at all.
- **Two halves.** The web app has no root rights. It can only send a fixed list of requests to the helper, which checks everything again.
- **Little code from others.** Python's own library, plus three Ubuntu packages (Argon2 for passwords, Segno for QR codes, cryptography for the backups). The web page has no framework and loads nothing from the internet.
- **Size.** About 10,800 lines of Python, 4,700 lines for the page and 7,200 lines of tests.

More: [architecture](architecture.md) and [security design](security.md).

## How it came about

All times are 2026.

| When | What | Version |
| --- | --- | --- |
| 27 Dec | The roadmap was reviewed and rewritten: a smaller first version, IPv6 blocked from the start, a confirm only over a new connection | |
| 29 Dec | First version (MVP) in five steps: rule compiler, safe apply, web page with sign-in, templates with log and backup, documentation. All ten smoke tests passed with a real Windows client | MVP |
| 29 to 30 Dec | Port addresses, DHCP and DNS, VLANs, WireGuard VPN, users and roles, comparison of versions, static routes, the `.deb` package | 1.0 |
| 30 Dec | Ad blocking, activity, dashboard, devices, schedules, Friction Mode, countries, apps, decoys, alerts, backup line | 1.1 |
| 30 Dec | Page for blocked sites and its records, sites allowed for some devices, groups, traffic through a chosen line, safe search, speed limits, encrypted DNS | 1.2 |
| 30 Dec | Network templates, VPN services, new Devices page, terminal, the VLAN of each device, deleting with everything that needs it, a security review | 1.3.0~rc1 to rc8 |
| 30 Dec | Steps and live status for the VPN, dark look, terminal colors, VPN users with keys and user groups | 1.3.0~rc9 to rc11 |
| 30 Dec | Search with suggestions above the menu, a VPN status that notices within about a minute that somebody left | 1.3.0~rc12 |
| 31 Dec | Compared with pfSense, first part: 1:1 NAT, reflection, address lists, load balancing, line speed and priorities, own names, DNSSEC, time server, mDNS, dynamic DNS, notifications, log server, packet capture | 1.4.0~rc1 |
| 31 Dec | Second part: IPv6, PPPoE, VPN between sites (WireGuard, IPsec), OSPF and BGP, intrusion prevention, sign-in page for guests, encrypted backups, logins that end, two firewalls as a pair | 1.4.0~rc2 |
| 31 Dec | Third part: OpenVPN, websites on own servers with free certificates, sign-in through RADIUS, records of connections (NetFlow, IPFIX), speed test inside the network | 1.4.0~rc3 |
| 31 Dec | Rules for single networks and internet ports, sign-in through LDAP, priority of a VLAN | 1.4.0~rc4 |
| 31 Dec | One rule for several zones, the VPN that is built into iPhone, iPad and Mac (IKEv2) | 1.4.0~rc5 |
| 31 Dec | OpenVPN to other sites, several ports as one switch or one line, sign-in at a port (802.1X), RIP | 1.4.0~rc6 |
| 31 Dec | Devices without IPv4 reach IPv4 servers (NAT64, DNS64) | 1.4.0~rc7 |
| 31 Dec | Several servers behind one website, other firewalls on one page | 1.4.0~rc8 |
| 31 Dec | Older versions of the firewall itself can come back, with their settings | 1.4.0~rc9 |
| 31 Dec | Rules inside one network, by hardware address | 1.4.0~rc10 |
| 31 Dec | Your own certificate for the page of the firewall | 1.4.0~rc11 |
| 31 Dec | Several firewalls take over chosen settings from one of them | 1.4.0~rc12 |
| 31 Dec | A map of the network | 1.4.0~rc13 |
| 31 Dec | Two firewalls as a pair: a fault with Ubuntu 26.04 fixed | 1.4.0~rc14 |
| 31 Dec | It installs on Debian 13 too | 1.4.0~rc15 |
| 31 Dec | Power button, and updates from the web page | 1.4.0~rc16 |

## Decisions, and why

| Decision | Why |
| --- | --- |
| The page checks by itself that it still reaches the firewall, over a new connection | An old connection can survive a rule that locks everybody out. A confirm over it would prove nothing. |
| Isolation is checked before the rule for open connections | Otherwise a running download of a suspicious device would go on. |
| IPv6 is blocked until it is turned on, not ignored | A firewall that filters only IPv4 leaves the other door open. Also when it is on, a device with settings of its own stays on IPv4, because an IPv6 address changes too often to tie a rule to it. |
| Port addresses are files for systemd-networkd, not Netplan | Netplan adds up the addresses of all its files, so it cannot replace one. |
| An empty list never comes from deleting something | In a rule, an empty list means "any". So a rule that was only for a deleted device is deleted too. |
| VPN access goes by user and user group | The owner manages people. WireGuard ties each key to an address, so the address proves the user. |
| If a VPN service stops, the traffic that should use it stops | It must not go out in the open without anyone noticing. |
| Records of sites are off by default, visible to admins only, and deleted after a chosen time | They say a lot about the people in the network. |

## How it was tested

- **381 unit and web tests** check the model, the compiler, sign-in, roles and every request.
- **Network tests** build small networks inside one machine and send real traffic through the real rules. They cover rules, NAT, DHCP, DNS, VLANs, the VPN, failover, limits and lockouts. The last full run on the lab VM, with rc8, passed 78 of 78.
- **Package tests** install, use, restart, update and remove the package on clean copies of Ubuntu 24.04 and 26.04 and of Debian 13.
- **Each new version** passes all of these before it is installed. GitHub ran them for every change up to 1.4.0~rc13. Since 31 December 2026 it only stores the code, and they run on another machine: the package tests on both versions of Ubuntu (`tests/package/run.sh`), the others on 24.04.
- **Browser tests** click through the page and fail on any script error.
- **The lab:** a Hyper-V machine as the firewall, with a Windows client and a Linux client behind it.

Every run and every problem found is in the [test report](test-report.md).

### What the tests found

The most useful ones: a warning after a lockout that was missing; the test suite that deleted live settings; Hyper-V losing large blocks during uploads (1 Mbit/s became 84 to 153);
the tests on GitHub showed that Ubuntu 26.04 interrupts connected VPN users when the VPN changes, and 24.04 does not; a block list that stopped DNS because one program compares every name with every other; and names of devices that appeared twice after a move.

## Not tried yet

Be careful with these until somebody did:

- a real switch or access point that asks for VLANs,
- a real VPN service, and VPN users on real phones,
- a certificate from the real Let's Encrypt, the OpenVPN app on real phones, and the VPN built into a real iPhone or Mac,
- PPPoE, 802.1X, IPv6 and dynamic DNS at a real provider, IPsec with a device of another brand, and OSPF or BGP with a router of another maker,
- intrusion prevention for some weeks in a real network, and a pair of two real machines,
- speed limits and a second internet line on real connections,
- many devices with much traffic, and speed on small hardware,
- a physical computer instead of a virtual machine,
- an attack or a review by someone from outside the project.

## What is left

- **Before it replaces a real firewall:** run it for some weeks next to the present one, on the hardware it will use, with the list above.
- **Known gaps:** signed packages, sharing rules between firewalls, a cache for websites (Squid). The [comparison with pfSense](features.md) has the full list.
- **Wanted later:** a light Linux with 512 MB of memory, a Raspberry Pi, and small routers.
- **Open decisions of the owner:** the licence, and whether the repository becomes public.

## Where things are

| Folder or file | What |
| --- | --- |
| `src/fwcore/` | The program. `static/` is the web page |
| `packaging/` | Services, the installer, and the scripts of the package |
| `tests/` | Unit tests, network tests (`netns/`), package tests (`package/`) |
| `examples/` | Settings to look at or to try |
| `docs/` | This page and the guides |
| `download/` | The finished archive for a new machine |
| `build-deb.sh`, `build-release.sh` | Make the package, and the archive for a new machine |
| `vm-test.sh` | Runs all tests on a lab machine |
