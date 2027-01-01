# Features, compared with pfSense

This page goes through the feature list of pfSense, point by point. State: version 1.4.0~rc16, 31 December 2026.

- **Yes**: it is in the program and was tested with real traffic between test networks, or with real programs.
- **Partly**: the main use works, the rest is named.
- **No**: not there yet.

Everything that is new in 1.4 is off until you turn it on. "Tested" does not mean tried on a real internet line or with real hardware of other makers; the [project page](project.md) lists what nobody tried yet.

## Firewall and NAT

| pfSense | Here | Notes |
| --- | --- | --- |
| Stateful filtering, IPv4 and IPv6 | Yes | IPv6 is new in 1.4. Rules for whole networks count for both. A device with rules or limits of its own stays on IPv4 |
| Floating rules | Yes, new | One rule for all your zones or for every zone, or for single networks and internet ports. Not for traffic that the firewall itself starts |
| Default deny, protection against locking yourself out | Yes | Every change is taken back after 90 seconds if the page does not reach the firewall |
| Blocking false senders, private and reserved networks | Yes, new | Network, Protection of the internet ports |
| Aliases for addresses, networks, ports | Yes | Objects: addresses, groups, services |
| Address lists from the internet | Yes, new | Objects, Address lists. Updated every day |
| Port forwards | Yes | |
| 1:1 NAT | Yes, new | |
| Outbound NAT | Yes | Automatic or a fixed address |
| Port forwards from inside (reflection) | Yes, new | |
| Rules at set times | Yes | |
| Opening ports with IPv6 | Yes, new | Follows the device when the provider changes the prefix |
| NAT64 and DNS64 | Yes, new | For each network with IPv6. Only devices without IPv4 use it, and the rules for IPv4 count. Not in a network where something is set for single IPv4 addresses |
| Filtering inside one network (layer 2) | Yes, new | Rules by hardware address and kind of traffic (IPv4, IPv6, ARP, other), for example "only known devices". Between two devices they work at the ports of a switch that is made here; an outside switch does not ask the firewall |
| VLAN priority tags at the provider | Yes, new | A priority from 0 to 7 for each VLAN |
| 802.1X at the provider | Yes, new | With a certificate or a password. The firewall signs in itself. It does not pass on the sign-in of a box from the provider |

## Routing and the internet line

| pfSense | Here | Notes |
| --- | --- | --- |
| VLANs | Yes | Also choosing the VLAN of each device on the firewall |
| Several ports as one network (bridge) | Yes, new | With protection against a cable that makes a circle (STP) |
| Several cables as one line (LAGG) | Yes, new | LACP, or one cable and a spare. Tested with the bonding of the Linux kernel, not yet with a switch of another maker |
| Backup line, load balancing | Yes | Load balancing is new. Two lines at most |
| Traffic through a chosen line | Yes | |
| Watching the lines | Yes | Every 5 seconds, with a history |
| Static routes | Yes | |
| Dynamic routing | Yes, new | OSPF, BGP and RIP for IPv4, with FRRouting |
| PPPoE | Yes, new | |
| Short waiting times under load (bufferbloat), priorities | Yes, new | CAKE. Calls and games first |
| Speed limits | Yes | For devices, groups and networks |

## VPN

| pfSense | Here | Notes |
| --- | --- | --- |
| WireGuard for phones and laptops | Yes | Users, user groups, labelled keys |
| WireGuard between sites | Yes, new | |
| IPsec between sites | Yes, new | IKEv2 and IKEv1 with a shared key, for other brands and clouds |
| IPsec for phones and laptops | Yes, new | IKEv2 with a certificate for each key. iPhone, iPad and Mac need no app, Android uses the strongSwan app. Not for the VPN that is built into Windows: use WireGuard there |
| OpenVPN for phones and laptops | Yes, new | UDP or TCP, with the same users and user groups as WireGuard. A certificate for each key, no user name and password on top |
| OpenVPN between sites | Yes, new | This firewall is the client, with the file that the other side exports. It cannot be the server for another site: use WireGuard or IPsec for that |
| Traffic through a VPN service | Yes | Proton VPN, Mullvad and others with WireGuard |
| Encryption by the processor | Yes | The kernel does it by itself |

## Services in the network

| pfSense | Here | Notes |
| --- | --- | --- |
| DHCP server with reservations | Yes | For IPv6, devices make their own addresses (SLAAC) |
| DNS with own names | Yes | Own names are new |
| DNSSEC | Yes, new | |
| Encrypted DNS to the internet | Yes | DNS over TLS |
| Dynamic DNS | Yes, new | DuckDNS, Cloudflare, No-IP, dynv6, Dyn, OVH |
| Sign-in page for guests | Yes, new | With a button or with codes. No payment, no RADIUS |
| Time server | Yes, new | |
| Finding printers and TVs in other networks | Yes, new | mDNS |
| Waking up a computer | Yes, new | In the panel of the device |

## Running without a break

| pfSense | Here | Notes |
| --- | --- | --- |
| Two firewalls as a pair (CARP, pfsync, settings) | Yes, new | keepalived and conntrackd. The second one takes over in 3 to 4 seconds, open connections go on after 3 to 7. Not together with IPv6, PPPoE, IPsec, VPN between sites, VPN services, dynamic routing, 1:1 NAT, decoys, or choosing the VLAN of a device here |
| Automatic encrypted backups | Yes, new | To a folder on a NAS or in a cloud (WebDAV), or by email |
| Older versions of the settings | Yes | The last 50, with a comparison |
| Updates from the web page | Yes, new | Page Updates: new versions of the firewall from this project on GitHub or from a file, and the packages of Ubuntu or Debian. Nothing is installed without a click, and the files are not signed yet |
| Restart and shut down | Yes, new | The power button at the top right |
| Older versions of the whole system | Yes, new | Each update keeps the version before it, with its settings (page History). Ubuntu itself is not part of it |

## Managing and watching

| pfSense | Here | Notes |
| --- | --- | --- |
| Web page with roles | Yes | Admin, Operator, Auditor. Every login needs a phone code |
| Logins that end on a day | Yes, new | |
| Sign-in through RADIUS | Yes, new | A RADIUS server checks the password, for example Windows NPS or FreeRADIUS. The role and the phone code stay here |
| Sign-in through LDAP | Yes, new | A Windows domain, OpenLDAP or another directory checks the password, always encrypted (LDAPS). Groups there are not used |
| Console and SSH | Yes | `fwctl` |
| Many firewalls on one page | Partly, new | One firewall shows if the others work, their version, internet, load and number of devices, and tells you when one does not answer. They can take over what is blocked, encrypted DNS and own names from one firewall. All other settings are changed on their own pages |
| Certificates | Partly | From Let's Encrypt for your websites, by itself. For the page of the firewall, your own or one it makes (page Network). For OpenVPN and IPsec, it makes its own. There is no authority for other uses |
| Graphs | Yes | Internet, response time, processor, memory, temperature |
| Capturing packets, ping, trace, lookups, connections | Yes | Terminal. Capturing is new |
| Log to another machine | Yes, new | Syslog |
| Notifications | Yes, new | Email, Telegram, Pushover, web addresses |
| Traffic records for other programs (NetFlow) | Yes, new | NetFlow 9 or IPFIX |

## Packages

| pfSense | Here | Notes |
| --- | --- | --- |
| Suricata, Snort | Yes, new | Suricata with the free rules of Emerging Threats. Needs about 500 MB of memory |
| pfBlockerNG | Yes | Ads, trackers, countries, address lists, apps |
| ntopng, darkstat | Partly | Activity: sites, apps and data for each device |
| Avahi | Yes, new | |
| FRR | Yes, new | See dynamic routing |
| FreeRADIUS | Partly | The firewall tells switches and WiFi the VLAN of a device. It holds no passwords of people |
| HAProxy, ACME | Yes, new | With Caddy: several websites on one address, each on its own server, with free certificates. Up to 10 servers can share the visitors of one website, or wait as a spare |
| Squid | No | Most traffic is encrypted now, so a cache helps little |
| iperf | Yes, new | In the terminal. There is also a speed test to the internet |

## Not in pfSense

VLAN of a device chosen on the firewall without touching the switch, Friction Mode, app blocking, exceptions per device, a page that says why a site is blocked, network templates, decoy addresses, search, and an automatic way back after every change.
