# Architecture

```mermaid
flowchart LR
  browser[Browser on LAN or MGMT] -- HTTPS 443 --> web
  subgraph machine[Ubuntu or Debian machine]
    web["fwcore-web<br>user fwcore, no root rights"] -- Unix socket --> helper["fwcore-helper<br>root, limited capabilities"]
    console[fwctl on the console] --> helper
    helper -- one transaction --> table[nftables table inet fwcore]
    helper --> state[(versions, state, audit log)]
    boot[fwcore-boot] -- before the network starts --> table
  end
```

| Part | File | Job |
| --- | --- | --- |
| Model | `model.py` | Checks a JSON configuration. Anything unknown is refused. |
| Compiler | `compiler.py` | Turns the model into one nftables script. |
| Comparison | `diff.py` | Says what is different between two versions. |
| Engine | `engine.py` | Safe apply: countdown, confirm, rollback, boot, recovery. |
| Addresses | `addresses.py` | Turns the port addresses into files for systemd-networkd. |
| DHCP and DNS | `services.py` | Turns these settings into a configuration file for dnsmasq. |
| DNS filter | `filter.py`, `apps.py`, `safesearch.py` | Blocks names, knows which names belong to which app, and leads search engines to their strict servers. |
| Countries | `countries.py` | Reads the list of countries and their addresses. |
| Encrypted DNS | `securedns.py` | Sends the lookups to the internet over TLS. |
| Measurements | `monitor.py` | Counts, pings, and keeps the figures, activity and alerts. |
| Kernel | `kernel.py` | The only code that changes the running system. |
| Helper | `helper.py` | Offers the engine to the web app over a Unix socket. |
| Web app | `web.py`, `auth.py`, `static/` | HTTPS, users and roles, sessions and the pages. |

## A change, step by step

1. The page sends the whole configuration. The helper checks it and asks nftables to check the rules.
2. The helper writes "version N is pending" to disk, then loads the rules in one transaction and starts the countdown.
3. The web app closes every other connection, so the browser must come back over a new one.
4. A confirm counts only with the one-time token and over a connection opened after the change. The page sends it by itself, again and again until it gets through, so a confirm proves that this browser still reaches the firewall.
5. Without a confirm, or if the helper or the machine stops, the last confirmed version comes back.

A change to only the DNS filter, activity, records or the page for blocked sites cannot take away the way to the firewall, so the engine
confirms it itself. If its services do not start, it still goes back. `fwctl apply` always waits for a confirm.

## Addresses of the network ports

A port can keep its settings from Ubuntu, or get a fixed or automatic address from the web page. The firewall writes
these as `/etc/systemd/network/05-fwcore-<port>.network`. It does not use Netplan for this, because Netplan adds up the
addresses from all of its files and so cannot replace one. For systemd-networkd the first matching file counts, so ours
wins over Netplan's, and deleting it brings the old settings back.

The addresses change 1.5 seconds after the answer to the browser, because the answer could not arrive otherwise. A
confirm counts only over a connection opened after that. If a port does not get its address, the change is undone at
once. The boot service writes the files of the confirmed version before the network starts.

## Static routes

A route names a network and the router that leads there. That router must be in the network of a port with a fixed
address of ours, because the route goes into the file of that port. The rules do not change: they look at the port, so
traffic to the network behind the router is traffic to the zone of the port. If devices and the router share one
network, set the route on the devices too. Otherwise the answers of the router go directly to them, past the firewall,
and connections can break.

## Versions and logs

Every applied change is a version, kept or undone. When and by whom comes from the audit log. Bringing one back is a
normal change with a countdown. The page compares versions with `diff.py`, also before a change is applied.

The traffic log is the kernel log of the machine, so its age depends on the limits of the system journal. The page
shows the entries since the last start and fetches up to 5,000 older ones when asked. Search and export use the lines
as they are shown.

## VLANs

A VLAN is an interface on a port, named after both, such as `eth2.20`. It gets a zone, an address, and DHCP and DNS like
any port. The port needs an address set on the page, because only then does it have a file of ours that can name its
VLANs. systemd-networkd creates VLANs from our `.netdev` files but does not remove them, so the helper does that.

The rules look at the interface, so two VLANs in the same zone are still separate: traffic between them needs a rule
from that zone to itself.

`device_vlans` names the VLAN of a device by its hardware address. With `by: firewall`, the helper adds traffic control
filters (`tc`, flower and mirred): what the port receives from this address without a tag goes on as if the VLAN
interface had received it, and what the VLAN interface sends to it leaves without a tag. Announcements of the VLAN leave
both ways. So rules, DHCP, limits and templates need nothing special. `follow_devices` checks the filters every
30 seconds and after each change. If they are missing, nftables drops the traffic of these devices on the port, so they
never end up in the main network. An address of another network is dropped too, except to ask for a new one.

With `by: switch`, `fwcore-vlans` answers the switches in `vlan_switches` (RADIUS over UDP, `vlanserver.py`). It is a
service and a user of its own, without rights. The rules let in only the addresses of the switches. Their secrets are
made from `/etc/fwcore/vlans.key` and the address of the switch, so versions and backups do not hold them. Every answer
is signed, with the signature first, and unsigned questions are refused unless the admin allows them for a switch
(Blast-RADIUS, CVE-2024-3596). It understands PAP, CHAP and EAP-MD5, which is what switches use for MAC authentication.

## Users and roles

The web app keeps the users in `/var/lib/fwcore-web/users.json`, with a role for each: Admin, Operator or Auditor. The
table of requests in `web.py` names the least role for every request, so a request without a role cannot be added by
accident. Nobody sees or sets the password of someone else: an admin makes a login link, and the user chooses the
password and connects a phone. Admins cannot change or delete themselves, so one always remains. `fwctl setup-code` on
the console makes a link for an admin when nobody can sign in.

## VPN

WireGuard runs in the kernel as the interface `vpn0`, in a zone of its own. networkd creates it from our `.netdev` file.
It does not change one that is running, so for a new or deleted device the helper calls `wg set`. The other devices stay
connected, and a deleted device is out at once. The networkd of Ubuntu 26.04 does read its changed file, and sets every key again: there, the other devices have to connect anew, which the app does by itself. Its devices are filtered like any others, also between each other, and
they use the DNS of the firewall.

The private key of the firewall is in `/etc/fwcore/vpn.key`, readable by root and networkd. It is made the first time
the VPN is applied or a device is added. Versions and backups hold only public keys. The web app makes the key of a new
device, shows it once inside the settings file and QR code, and keeps no copy.

A key (`vpn_devices`) can belong to a user (`vpn_users`), and users are in user groups (`vpn_groups`). WireGuard accepts only the address of the key from each key, so the source address proves the user.
The names of users and user groups therefore resolve to the addresses of their keys, wherever a rule can name an address. A user or group without a key resolves to 0.0.0.0, which no device can have, and never to "any".
What a user group allows becomes accept rules after the rules of the admin and before the final drop. The keys of a user who is turned off are not given to WireGuard at all.

## DHCP and DNS

For each inside port with a fixed address, the firewall can answer name lookups and give devices an address. It writes
`/etc/fwcore/dnsmasq.conf`, and `fwcore-dns.service` runs dnsmasq with it, without root rights. Ubuntu's own
`dnsmasq` package is not used, because its service would compete with Ubuntu's resolver.

These settings are part of a version, so they are applied and undone together with the rules and addresses. If
dnsmasq does not start, the change is undone at once. The rules open the two ports only where the service is on.
Guests may use it. Isolated devices may still ask for an address, but nothing else.

## Schedules

A rule with a schedule is in nftables only while it is on. `fwcore-helper` looks at the clock at every full minute and loads the rules again, in one
step, when a schedule starts or ends. If that ends access, the connection table is emptied, so that open connections are checked again. The local
time of the machine counts, so daylight saving time needs nothing special. If `fwcore-helper` does not run, the rules stay as they are.

## Friction Mode

The rules drop everything from and to the addresses in a set, before established connections are accepted. `fwcore-helper` puts a device in
the set and takes it out again. Each time is the chosen one, half shorter to half longer, at random. The rules themselves are not loaded again
for this. When `fwcore-helper` stops, it lets all of them back.

For chosen apps and sites only, nftables leads the DNS lookups of these devices to `fwcore-filter`, which notes the addresses that each device got
for the chosen names. The list is in `/run`, so only in memory, and an address leaves it 12 hours after the last lookup. During a stop,
`fwcore-helper` reads it every second and puts pairs of device and address in a set, so another device, or another address, is not touched. Firewalls see
addresses and not names, so another site at the same address is held back too, on that device. For this reason YouTube counts only as
`googlevideo.com`, where the videos are; its pages come from servers that Google uses for everything.

## Speed limits

nftables counts the bytes of each device, or of all devices of a limit together, before it accepts open connections, and drops what goes over the speed. TCP
then slows down. Nothing is queued, so there is no wait and no service that must run, but a line that is full for other reasons does not get fairer. A hardware
address does not show in what comes back from the internet, so a set remembers for an hour which IP addresses these devices send from.

A limit for a network counts what goes to and from its port. A device in several limits gets the lowest one.

## Network templates

Each template with rules about names has a dnsmasq of its own, on port 5320 and up, in `fwcore-filter`. nftables sends the lookups of a device to the one of its template: first the
templates of single devices, then of groups and ranges, then of networks. With "only these", no name has a server except the allowed ones, and a few that phones and PCs use to test the internet.
Blocking VPNs is a list of names, plus rules for their protocols: WireGuard's first packet by its shape on any port, OpenVPN, IPsec, L2TP and PPTP by port.

## VPN services

A VPN service is a WireGuard interface `vpnout-…`, made by networkd from our file. Its private key is in `/etc/fwcore`, never in a version. A mark on each new connection of the chosen devices
selects a routing table with the default route through it; our own networks go first. A rule in nftables rejects marked traffic that would leave through any other internet port, so it cannot leak when the interface
or the route is gone. The interface counts as WAN for all other rules.

## Terminal

The commands are a fixed table in `terminal.py`, never a shell. Each word is checked, and each command has its own number of words. Those that only ask other machines run in the web app without root, the others in the helper, which checks the table again.

## Traffic through a chosen internet port

nftables marks a new connection, before anything else, with the number of the port that was chosen for it, and later packets follow the first. A routing
rule sends a mark to a table of its own (881 or 882), where the only route is the default one through that port. A rule before it looks at our own networks and
static routes, so these stay reachable. `fwcore-helper` keeps the tables up to date every 5 seconds, from the same measurements that decide about the backup.
Without internet on the port, its table is empty and the traffic goes the normal way. When any of this changes, the connection table is emptied. The port accepts
answers although it is not the main one, because its `rp_filter` is set to 2 (loose) if it was 1.

## DNS filter

`fwcore-filter.service` runs a second dnsmasq on port 5300, as a user of its own. nftables sends every DNS lookup of the filtered networks there,
whatever server it was meant for. The names to block are a file that dnsmasq reads again without a gap when a list changes. Everything else goes
on to the normal DNS service. If the filter fails, the change that turned it on is undone, like any other.
The lists come from the HaGeZi project. A failed download keeps the previous list. The package itself holds no lists.
For safe search, dnsmasq asks a small DNS server in the same service (127.0.0.1, port 5303) about these names. It answers with the address of the strict server,
such as `forcesafesearch.google.com`, and with a failure if it can't find that one, never with the normal address.
Port 853 and the well-known public DNS servers on port 443 are refused for these networks.

## Encrypted DNS to the internet

dnsmasq cannot encrypt its lookups. With this on, its only server is `fwcore-secure-dns.service` on 127.0.0.1, port 5304, which keeps one TLS connection to port 853 of the
chosen company, checks the certificate, and sends all lookups through it. It has two addresses for each company and takes the other one when the first does not answer. It has no rights and
no fixed user. The engine asks it for a name after a change that turns it on, and undoes the change without an answer. It gives "server failure" when nothing works, never an unencrypted lookup.

## Measurements and activity

`fwcore-monitor.service` only watches. It has no part in the traffic, so nothing breaks if it stops. It runs without root, with the two rights to send pings and to read counters.

- Every 3 seconds it reads the counters of the internet port, and every 10 seconds it pings three well-known sites. Sums go into a SQLite file:
  per minute for 26 hours, per 10 minutes for 35 days. The web app can only read that file.
- With activity on, a DNS service on port 5301, or the filter, tells it which address belongs to which name for a device. It reads the byte counters of
  the kernel's connection list every 10 seconds, and of each connection when it ends, and adds them up per hour, device and site.

- Alerts are rows in the same file, kept for 30 days. The first look at the network records every device without an alert.

## Countries

`fwcore-monitor` downloads the monthly DB-IP list, only if a country is chosen or the log should show them. `fwcore-helper` puts the ranges of the blocked
countries into one nftables set, and looks every 10 seconds if there is a newer list. Until the first download is done, nothing is blocked by country.
A failed download keeps the previous list.

## Allowed sites for some devices

Devices with allowed sites of their own get a dnsmasq of their own, on port 5310 and up, with the same names except those. nftables sends their lookups
there, by IP address or by hardware address, before the rule for everyone else. Devices with the same sites share one. If one device matches both by its
IP address and by its hardware address, it gets the sites of both. Ten are allowed, because each holds all names in memory (about 28 MB for 300,000).

## Decoys

A decoy is one more address on the firewall's own port. The rules answer its pings, log every other packet to it and drop it, before
anything else could allow it.

## Page for blocked sites

`fwcore-page` answers blocked visits with a small page. It is a service and a user of its own, without rights, because every device inside
can talk to it. A blocked app, site or list for people (not ads) gets the DNS answer 192.0.2.1, an address that belongs to nobody. A few
lines in `fwcore-filter` give that answer, because dnsmasq can only forward a list of names. nftables sends port 80 for that address to the
service. Port 443 is refused at once, so that a browser tries http. Visits to other addresses go through the chain `blocked_80`, which
repeats the order of the forward chain and sends to the page only what that chain would block. A device that comes in over the VPN may not
send 192.0.2.1 through it, so with the filter on for the VPN, names do not exist as before.

With https turned on, the service makes an authority once, in `/var/lib/fwcore-page`, and a certificate for each blocked name that a device
asks for. Only `fwcore-page` can read the key.

## Records of what was blocked

`fwcore-monitor` keeps them. The DNS filter tells it each blocked name with the reason, and it follows the lines that nftables writes to the
kernel log. An address gets the name that the same device looked up before. Tries within 10 minutes are one row.

## Second internet connection

Both WAN ports have a default route, the backup with a higher metric, so Ubuntu alone never uses it while the first one has an address. `fwcore-monitor` pings three
well-known addresses through each port every 5 seconds; three rounds with the same result change its opinion. `fwcore-helper` reads that, and
adds a third default route (protocol 88, metric 50) through the backup, or removes it. It then empties the connection table, because the open connections belong to the
address of the other port. If neither works, or nobody measures, the route stays where it is.

## Services that use other programs

`fwcore-pppoe` (pppd), `fwcore-port-login` (wpa_supplicant), `fwcore-ipsec` (strongSwan), `fwcore-routing` (FRRouting) and `fwcore-intrusion` (Suricata) work alike: the helper writes one JSON file to `/etc/fwcore`, the unit
starts only if the file is there, and our program writes the settings of the other one, starts it, watches it, and writes `status.json` for the page. The services that come with those packages are switched off.
IPsec goes through an interface, `ipsec0` (xfrm), so the rules see it like any port, and a route to the other site never leads into the open. Learned routes have a lower rank than those of a WAN port.
Suricata sits behind the rules: nftables queues the packets that were already allowed (`queue ... bypass`), and only while a connection has moved less than 2 MB. Names that devices look up go through it on the way in.
Two firewalls: `fwcore-pair` runs keepalived with one heartbeat (VRRP) on every shared network and one on the cable. All are in one group, so the second one takes over only when it hears nothing anywhere, or when it has more working ports.
conntrackd copies the open connections. If it stops by itself, only it starts again and exchanges everything anew; the addresses do not move. The kernel must not give connections times then (`nf_conntrack_timestamp`): on Ubuntu 26.04, the library of conntrackd (libnetfilter_conntrack 1.1.1) cannot copy the time of an event and ends the program. So this is on only for records of connections, and never with a pair. Every 3 seconds the first one sends its confirmed settings, made for the second one (`pair.for_second`), with the passwords they need, locked with the common secret (Fernet, and a number that works once).
The second one applies them like any change: if the first one does not reach it again over a new connection within 90 seconds, they go back. The one that waits does not answer DHCP or mDNS; it holds the list of addresses that the other one gave out.

`fwcore-websites` runs Caddy without rights, on ports 5382 and 5383; nftables sends ports 80 and 443 of the internet side there. The certificates are in `/var/lib/fwcore-websites`.
`fwcore-openvpn` runs OpenVPN with one right (CAP_NET_ADMIN), on port 5384; nftables sends the chosen port there. There is no certificate authority: the server has the fingerprints of the certificates that may come in, and each one gets its fixed address,
so the rules know the user by the address, as with WireGuard. In the settings, a key with `openvpn` belongs to it, and `vpn0` in a list of networks means both (`ovpn0` is added in `model.parse`). Its private key is `/etc/fwcore/openvpn.key`.
`fwcore-openvpn-sites` (`ovpnsites.py`) runs one OpenVPN client for each site with a file, with no right at all: networkd makes the interface (`ovs-` and the start of the name of the file, owned by the user `fwcore-openvpn`) and its routes, and OpenVPN may set neither. The routes stay when the other side is gone, so nothing goes into the open.
`fwcore-ipsec` also serves the VPN that is built into phones and Macs (`ike.py`). strongSwan gets one connection for each key, with its certificate and its one address, on the interface `ike0`; the networks of the key are what goes through. In the settings, a key with `ike` belongs to it, and `ike0` is added wherever `vpn0` is named, like `ovpn0`.
The authority in `/etc/fwcore/ike.key` signs only the certificate of the firewall, which is made at every start. The certificates of the devices sign themselves; the settings hold them, and never their keys.

A group of ports is a bridge or a bond that networkd makes (`05-fwcore-sw-NAME.netdev`, `05-fwcore-lag-NAME.netdev`); the files of its ports only name the group. networkd puts ports in but never takes them out, so `kernel._free_ports` does that before a reload. A rule for traffic between the ports of one switch exists only because Docker can make the kernel send that traffic through the firewall.
`fwcore-flows` reads the connections from the kernel (conntrack, over netlink) and writes NetFlow 9 or IPFIX itself. The check of a password by RADIUS is in `signin.py`, and the helper does it, because only the helper can read the secret.

IPv6 has two chains of its own, `ipv6_input` and `ipv6_forward`. A device gets in there by port and hardware address, only if the firewall knows it from IPv4 and nothing is set for it alone (`ipv6.py`).

Other firewalls are asked by `fwcore-report` (`others.py`) every 30 seconds, at `/api/watched` of their web page, which takes a token instead of a login. The answers are in `/run/fwcore-report/others.json`. After four looks without an answer it is a notice.
Some settings can come from one of them (`shared.py`): its web page gives the chosen parts at `/api/shared`, for the same token. `fwcore-report` writes them unchecked to `/run/fwcore-report/settings.json`. The helper takes only the chosen parts, only fields that fit everywhere, checks the result like any settings, and applies it only if it is a change that cannot lock anyone out.

Devices without IPv4 reach IPv4 servers through `fwcore-nat64` (`nat64.py`). It runs one TAYGA for each network, each with an interface of its own (`nat64-0`, made by networkd), a prefix in `fd6e:a35b:91c4::/48` and a part of 198.18.0.0/15 for the devices.
`compile_config` works on the settings as `nat64.behind` returns them: the interface has the zone of its network, and what covers the whole network also covers those addresses. So everything that comes out of the translator meets the rules for IPv4 like the network itself.
nftables sends the lookups that devices make over IPv6 to port 5305. There a name without an IPv6 address gets one that leads into the translator (RFC 6147), unless the device has proved an IPv4 address within the last hour. The answer behind it comes from the DNS filter of the network, so blocked names stay blocked.
The well-known prefix 64:ff9b::/96 is not used, because it must not lead to private addresses, and TAYGA 0.9.2 refuses 64:ff9b:1::/48.

## Package

`build-deb.sh` puts the program in `/usr/share/fwcore`, the command in `/usr/sbin/fwctl` and its services in one `.deb`.
Installing or updating restarts the helper and the web app, and never touches the rules. Before the package is removed,
it deletes our table and the VPN interface, and sets packet forwarding back to what it was before the first installation.
Settings live in `/var/lib/fwcore`, users in `/var/lib/fwcore-web`; only `apt purge` deletes them.

## Order of checks in the rules

IPv6 (rules of its own, or blocked), isolated devices, decoys, Friction Mode, speed limits, open connections, blocked countries, DHCP and DNS of the firewall, guest networks, your rules from top to bottom, port forwards,
then block and log. Isolation comes before open connections, so it cuts a running download.

## The certificate of the web page

`pagecert.py` belongs to the web app and needs no rights. `cert.pem` and `key.pem` in `/var/lib/fwcore-web` are from the installation and always stay. Another one is in `page.pem`, certificate and key in one file, so that they always fit together. It is tried before it replaces anything. If it cannot be loaded at a start, the first one is used and the journal says so.

## Updates and power

`updates.py`. New versions come from the folder `download/` on the branch `main` of this project on GitHub: `latest.json` names the version, the archive and its SHA-256 (`build-release.sh` writes it). Earlier archives stay there, because a firewall can offer a version that it found up to a day ago.
The service reads it with each look for updates, and downloads the archive only when an admin installs it. `FWCORE_SOURCE` in the environment of `fwcore-update.service` names another folder.
Without GitHub, the web app hands the file of a new version to the helper, which unpacks only the package, compares its checksum with the list in the archive, and keeps it in `/var/lib/fwcore/updates`.
The page then names the checksum that it showed, so nothing else can be installed. `fwcore-update.service` does the work (`fwctl update`), because the helper and the web app restart in the middle, and because apt must be able to write everywhere.
While it works, it holds a lock on the file `lock` there. That is how the page and the power button know that an update is running: `systemctl` does not always answer while an update replaces its libraries.
For the system it is `apt-get upgrade --with-new-pkgs`, with the package `fwcore` held meanwhile. A file of the firewall needs a password and phone code from the last five minutes; packages of the system and the power button need the role Admin.
The files are not signed yet: the checksum is from the same place as the file, so it finds damage but not somebody who took over the project on GitHub. Whoever is admin and has the phone can therefore run anything on the machine as root.

## Older versions of the program

Before an update, `packaging/preinst` makes a package again from the installed files and puts it into `/var/lib/fwcore/programs`, with a copy of the settings in use.
Files that somebody changed are not kept. To go back, the helper writes down the wish and starts `fwcore-go-back.service`, which goes on while everything else restarts
(`programs.py`): it keeps the present program, brings back the old settings with it, so that newer features stop, installs the older package, lets that one read
the settings, and asks its web page. If one step fails, it installs the present program again.

## Rules inside a network

Section `inside_rules`, compiled by `_inside` in `compiler.py`. For the ports of a switch that is made here they are in a table of the family `bridge`, which sees every
frame between two ports and to the firewall. For other networks, a chain at the very beginning of our table (`prerouting`, priority `raw`) sees IP, and a table of the family `arp` the rest that matters.
Both extra tables exist only while such rules do, and are loaded together with ours, all or nothing.
