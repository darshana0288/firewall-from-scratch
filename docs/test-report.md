# Test report

Lab: Ubuntu Server 24.04 on Hyper-V with three adapters (WAN, MGMT, LAN) and a Windows client on a private LAN switch.

## Automated tests

`sudo sh vm-test.sh` on the lab VM, 2026-12-29: 102 of 102 passed, and the VM's own network was unchanged. The tests
build separate networks inside the VM and send real traffic through the real rules.

2026-12-30, with the addresses of the network ports: 112 of 112 passed, and the VM's own network was unchanged.

2026-12-30, with DHCP and DNS: 118 of 118 passed, and the VM's own network was unchanged.

## Smoke tests with a real client

2026-12-29. The numbers are those in [smoke-tests.md](smoke-tests.md).

| # | Test | Result |
| --- | --- | --- |
| 1 | Automated tests | Passed |
| 2 | Sign in | Passed |
| 3 | Client without rules | Passed. DNS and web traffic blocked and listed in the log |
| 4 | Internet for the client | Passed |
| 5 | Closing the port of the page | Passed. Refused with an explanation |
| 6 | Lockout | Passed. The old rules came back after 90 seconds. See finding 1 |
| 7 | Isolation during a download | Passed. From about 36 MB per second to zero within about a second |
| 8 | End the isolation | Passed. The client was online again |
| 9 | Backup and restore | Passed. The deleted rule was back and the client online again |
| 10 | Restart | Passed. The firewall and the client's internet came back without help. That the rules load before the network was checked in an earlier restart the same day, not again in this one |

## Addresses of the network ports

2026-12-30, on the lab VM from the command line: the LAN port went from 192.168.50.1 to 192.168.60.1. Nobody confirmed
within the 20 seconds set for the test, and the firewall brought 192.168.50.1 back. The other ports kept their
addresses. Later the fixed address for the LAN port was also set and kept from the web page. Still open: moving the
address of the page itself (step 11 of the smoke tests).

## DHCP and DNS

2026-12-30, on the lab VM from the command line: both were turned on for the LAN port. The service started without root
rights and looked up a name on the internet. Nobody confirmed within the 20 seconds set for the test, and the firewall
turned both off again.

The same evening Darshana turned both on from the web page and kept the change. The Windows client, set to automatic
addresses, got 192.168.50.194 from the firewall and appeared in the list of devices with its name.

## VLANs

2026-12-30, on the lab VM: all 121 tests pass, among them a simulated device that gets its address inside a VLAN over
tagged traffic and reaches its former neighbour only after a rule allows it. The first run had 11 failures. All came
from the tests, not from the firewall: see finding 3, and a simulated device that dropped the DHCP answer because of a
default of Ubuntu.

The same evening Darshana applied and kept VLAN 20 on the LAN port from the web page, with DHCP. Hyper-V put the Windows
client in that VLAN. It got 192.168.60.194 from the firewall, and the log showed its connections to the internet
leaving under the rule for the LAN zone.

## VPN

2026-12-29, 21:00 New York time, on the lab VM: all 125 tests pass, among them a real WireGuard connection between
network namespaces. The first run had one failure: the test gave a WireGuard client 8 seconds to notice that its old
connection was gone, and WireGuard takes 15.

The same evening Darshana set up the VPN from the web page and connected the laptop that hosts the lab with the
WireGuard app for Windows. The firewall listed it as connected, DNS answers came through the VPN, and the log showed its
pings to the Windows client allowed under the rule from VPN to LAN. At first the client did not answer, because Windows
blocks ping by default. After Darshana allowed ping on the client, all four pings from the laptop were answered.

## Users, versions, static routes, log search and the sign-in screen

2026-12-29, 21:50 New York time, on the lab VM: all 138 tests pass. The update kept the login: `fwadmin` became the first
user, with the role Admin. On the live page, the search for 10.8.0.2 in the log found the 13 pings of the VPN laptop, and
"What changed" for version 23 listed exactly the VPN, its device and its rule. Roles were tested by sending every request
as each role: an auditor and an operator get a refusal for each one above their role.

## Package

2026-12-29, in virtual machines with a clean Ubuntu 24.04 and 26.04 (`tests/package/run.sh`), with real restarts:

- Installing changes no rules and leaves routing alone. A configuration with a port address, DHCP, DNS, a static route and
  the VPN is applied and kept. After a restart everything is back, and the rules load before the network starts.
- Removing takes away the rules, services, program and VPN, and routing is as before. Installing again brings the settings
  back when asked. After `apt purge` and a restart, the machine is as it was before the first installation.
- An MVP with a login and rules is upgraded in place: the same rules and version stay in use, also after a restart, the
  login becomes an admin, and no file of the old installation is left.

On the lab VM, 23:05 New York time: the package replaced the installation made by `install.sh`. The rules did not change,
version 23 stayed in use, and all four services run.

2026-12-30, version 1.1.0~rc3: all checks passed again on clean Ubuntu 24.04 and 26.04, including the upgrade from the MVP.

## New look

2026-12-29: Darshana did not like the first sign-in screen, with a dark background and a drawing. It is now a plain light form,
and all pages have the same light, simple look. The browser tests of every page passed again, on wide and phone screens.

## Version 1.1

2026-12-30, on the lab VM from the command line, with changes that nobody confirmed. Each time the firewall went back to version 23 by itself.

| What | Result |
| --- | --- |
| Rule at set times | On at 00:11:00 and off at 00:13:00, to the second |
| Ad blocking on the test network | Names on the list get no answer. |
| Blocked app | youtube.com gets no answer, google.com does |
| Country blocking | The list was downloaded, and 10,113 ranges for two countries were loaded. The largest choice tried, 66,000 ranges, loads in 0.4 seconds |
| Decoy | The address is there after applying, and gone after the rollback |
| Activity | The Windows client appears with its data. It was idle, so no list of sites was checked against real use |
| Backup connection | The first port got a router that does not exist. The firewall moved to the other port, and sites opened again. A real second provider was not tried |
| Speed test | Runs. The upload measured 1 to 2 Mbps, which was not compared with another tool |

`vm-test.sh` ran the 35 network tests on the VM: all passed, none skipped, and the VM's own network was unchanged. They cover countries, decoys,
Friction Mode, the DNS filter, activity records, and moving to the backup connection and back. The other tests, 159 in all, passed on the development machine.

The new pages were checked in a browser with sample data, on wide and phone screens. Nobody has used them on the VM yet.

2026-12-30, 1.2.0~rc1, with the page for blocked sites, the records and the internet ports:

- Unit and web tests: 181 of 181 passed.
- Network tests on the lab VM: 56 of 56 passed, and the VM's own network was unchanged. Earlier runs on the VM left out the tests of the
  DNS filter and of the activity records, because its copy of the test files was old. They ran only in the build environment until now.
- Package test on clean Ubuntu 24.04 and 26.04: all checks passed. A device behind the firewall got the page for a blocked name, for an
  address that no rule allows, and over https with the certificate, and both were in the records with the right reason.
- Chromium: tiktok.com and netflix.com, typed as http, show the page. www.youtube.com, facebook.com and https://www.tiktok.com show it only
  with https turned on and the certificate installed. Without the certificate they show an error.
- The new pages were checked in a browser with sample data, wide and phone. This version has not been installed on the lab VM yet.

2026-12-30, 1.2.0~rc2, with allowed sites for some devices, groups, lists of devices and smoother pages:

- Unit and web tests: 183 of 183 passed.
- Network tests on the lab VM: 58 of 58 passed, among them a site allowed for one device and for a group by hardware address. The settings of
  the VM changed once during the run: the contact for the block page was saved on the web page at that time.
- Package test on clean Ubuntu 24.04 and 26.04: all checks passed. In the first full run one new check failed, because it wanted a real internet address
  for the allowed site and the test machine has no internet. It now checks that the device does not get the page, and stage 1 was repeated.
- The changed pages were checked in a browser with sample data, wide and phone: choosing devices with check boxes, by IP and by hardware
  address, groups, allowing and blocking again, search suggestions, the back button, reloading, and "Back to top".
- The lab VM and the build environment built the same package file from the same source.

2026-12-30, 1.2.0~rc3, with Friction Mode for groups and for chosen apps and sites:

- Unit and web tests: 185 of 185 passed.
- Network tests on the lab VM: 64 of 64 passed, and the VM's own network was unchanged.
- Package test on clean Ubuntu 24.04 and 26.04: all checks passed.
- During a stop, an open connection to the chosen app ends, while another connection of the same device, and the same app on another device, go on.
- The new form was checked in a browser with sample data, wide and phone. Not tried yet with the real YouTube or TikTok.

2026-12-30, 1.2.0~rc6, with traffic for a chosen internet port (rc4), safe search (rc5) and speed limits:

- Unit and web tests: 189 of 189 passed.
- Network tests on the lab VM: 69 of 69 passed, and the VM's own network was unchanged.
- Package test on clean Ubuntu 24.04 and 26.04: all checks passed on both. New in it: Friction Mode for one site, safe search and a speed limit, through the installed services and their real rights.
- With two simulated internet connections, a chosen device used the second one, moved to the first when the second had no internet, and moved back.
  Another device stayed on the first one all the time. Not tried with a second real provider: the lab VM has one internet connection.
- On the lab VM, the real strict servers of Google, Bing, DuckDuckGo, Brave and YouTube were found. What a browser then shows was not checked.
- Speed limits, measured in the simulated network: with 10 Mbit/s down for each device, two devices got 9.8 and 9.5 at the same time; with 4 up, 3.9 and 3.9.
  A device without a limit was not slowed. Not measured on a real internet connection.
- Fixed: since 1.2.0~rc2, ticking two apps or two lists one after the other on Ad blocking kept only the second one. The browser test now ticks several.

2026-12-30, 1.2.0~rc8, with encrypted DNS to the internet:

- Unit and web tests: 196 of 196 passed.
- Network tests on the lab VM: 69 of 69 passed, and the VM's own network was unchanged.
- Package test on clean Ubuntu 24.04 and 26.04: all checks passed on both. New in it: a change to encrypted DNS is undone when nobody answers, stays when the server answers, and
  the service has no user of its own.
- With the real servers, from the lab VM: Cloudflare, Quad9 and Google all answered. One lookup took 5 to 47 ms, ten at the same time 15 to 64 ms. Certificates were checked, TLS 1.3. This ran the service's code as a normal user. The installed service has not used a real server yet.
- Fixed: in 1.2.0~rc7 (never installed) the service asked for sudo and did not start; the change was undone, as it should be. A test now starts every service as its own user.

2026-12-30, 1.3.0~rc1, with network templates, VPN services, the new Devices page and the terminal:

- Unit and web tests: 206 of 206 passed.
- Network tests on the lab VM: 72 of 72 passed. The comparison of the VM before and after showed one difference: addresses that Friction Mode had noted, because the Windows client was
  watching videos during the test. The rules, addresses, files and services were the same. `vm-test.sh` now leaves out what is in such sets.
- New in them: one device with a template goes out through a VPN service (WireGuard) and another one does not. When the VPN stops answering, or its port is gone, the first device has no internet and nothing goes out next to the VPN.
  A template with only some sites, a template that blocks VPNs, a speed limit for a whole network, and a template with a speed of its own.
- Package test on clean Ubuntu 24.04 and 26.04: all checks passed on both. New in it: a template with only one site, the terminal in the installed services, and a restart of the machine from the terminal.
- In a browser, against the real web app with a simulated kernel: a change was kept by the page itself in less than a second. When the page was cut off from the firewall, the old settings came back and the page said so. Undo of one change before applying, and of the last change after it, work.
- Fixed before the installation: the terminal's ping did not work on Ubuntu, because normal users may not send one there. It now runs in the helper. The package test found it.
- Not tried yet: a real VPN service, the speed limits on a real internet connection, and what each real device says about itself when it asks for an address (for its picture).

2026-12-30, 1.3.0~rc2 (not installed yet): the page loads itself again after signing in, because a tab that was open during an update still showed the old page.
Unit and web tests: 206 of 206 passed, and the browser test against the real web app. The script that notes what a device says about itself is now tested with the real dnsmasq.

## Findings

1. During the lockout, the page did not say that it had lost contact and still offered the change as "not applied yet".
   Fixed: the page now keeps the countdown and explains what happens. Checked in a browser test that cuts the
   connection right after a change.
2. Announcements that devices send to everyone filled the log. Fixed: they are blocked without being listed.
3. On 2026-12-30 the test suite itself deleted the live DHCP and DNS settings file of the lab VM: network namespaces
   separate the network, not files. The services kept running, and the file was written again from the confirmed
   version. Fixed: the tests use folders of their own, and `vm-test.sh` compares the live files and services before and
   after.

4. The settings file for a VPN device also sent traffic for the admin network into the VPN. A laptop on that network
   would have lost the web page. Found before the first real device; fixed: that network is only included if a rule
   lets VPN devices in.
5. The internet address of the lab VM changed while the VPN was being applied, because Ubuntu renewed it and Hyper-V
   hands out a new one each time. The laptop then could not connect. The VPN page now says when that has happened.
6. On 2026-12-30 a speed test on the Windows client failed during the upload. The rules were not the reason: the lab VM itself had the same problem without the client,
   with 306 Mbit/s down and about 1 Mbit/s up. Large blocks that Hyper-V cuts into packets (TSO) lost many of them (156 sent again in 6 seconds), single packets lost none.
   With TSO off on the internet port the same measurement gave 84 to 153 Mbit/s up (and 18.6 when the program sent small pieces of 1,300 bytes).
   Fixed in 1.3.0~rc2: the firewall turns it off itself on internet ports of Hyper-V, and only there.
   1.3.0~rc2: 207 unit and web tests, 3 internet connection tests, 72 network tests on the lab VM, and the package on clean Ubuntu 24.04 and 26.04, all passed.
   Installed on the lab VM. Not seen yet: the firewall turning it off after a real restart of a Hyper-V machine, because it was already off there.
7. 1.3.0~rc3 (2026-12-30) adds only one form for a new VLAN on the web page. 207 unit and web tests passed, and in a browser: suggestions, an address and a number already in use,
   a wrong number, and a VLAN without DHCP. The package tests were not run again, because nothing outside the web page changed since rc2.
8. On 2026-12-30 the DNS of the networks with the ad filter stopped after larger lists (adult, gambling, threats) were turned on together with the page for blocked sites, and one update waited 90 seconds for the filter.
   The names that lead to the page were given to dnsmasq as servers, and it compares each new server with all the others: 40,000 names took 3 seconds, 400,000 took longer than the test waited. Fixed in 1.3.0~rc4: they are given as addresses.
   A new test loads 300,000 names, changes a list while the filter runs, and stops it. The filter also gets at most 10 seconds to stop now. The package passed on clean Ubuntu 24.04 and 26.04.
9. 1.3.0~rc5 deletes things together with what needs them, after one question. Tested in a browser with a VLAN that a rule, group, template, speed limit, port forward, decoy, reservation and Friction Mode depended on: the firewall accepted every result.
10. 1.3.0~rc6 chooses the VLAN of a device on the firewall. On the kernel of the lab VM, a device that sends without a VLAN number got an address and DNS of its VLAN, was held by the rules of the VLAN and not by those of
   the port, could not use an address of the main network, reached nothing until the firewall moved it, and came back into the main network afterwards. The answers for switches were checked with the test programs of FreeRADIUS
   (`radclient`) and hostapd (`eapol_test`): PAP, CHAP and EAP-MD5, wrong secrets, unsigned questions and unknown switches.
   214 unit and web tests, 73 network tests on the lab VM, the whole flow in a browser, and the package on clean Ubuntu 24.04 and 26.04, where it also moved a device and answered a switch, all passed.
   Not tried: a real switch or access point, and many devices with much traffic.
   On the lab VM, Darshana moved a real virtual machine from the main network into two VLANs one after the other. It got the addresses of these VLANs without any change in Hyper-V.
11. 1.3.0~rc7: devices in new VLANs were missing under Activity, because only chosen networks are recorded. The form for a new VLAN now suggests recording and ad blocking when its port has them, and Activity names the networks
   that are not recorded. The page also warns about addresses of the public internet. 214 unit and web tests and a browser test passed. The package tests were not run again, because only the web page changed since rc6.
12. 1.3.0~rc8 (2026-12-30): a full test of rc7 on the lab VM through the web page in Chrome. All 19 pages opened without an error. 20 kinds of settings were added, applied together, reordered, renamed and
   deleted, undone, brought back from the history and opened from a backup. The settings of before were restored and compared: equal. Users, roles and the admin commands of the terminal were tested in a second copy.
   Two problems were found and fixed: a device appeared twice for a while after it moved to its VLAN, and the page DHCP and DNS listed devices of a network that was deleted.
   A review of the code led to these changes: a limit of failed logins and of connections for one address, protection against DNS rebinding, `sudo fwctl` no longer loads Python files from the folder it is run in,
   unexpected errors of the web app are logged and answered, an update brings its new settings for DHCP and DNS into use at once, and tighter limits for every service. 222 unit and web tests, a browser test, 78 network tests on the lab VM, and the package on clean Ubuntu 24.04 and 26.04, all passed.
   Not tried: a real switch or access point, many devices with much traffic, and an attack by someone from outside the project.
13. 1.3.0~rc9 shows the next steps for a new VPN and for a VPN service, with a button for each step that is missing. The whole flow was tested in a browser with a stand-in for the kernel, and 30 web and service tests passed. The VPN page and its menu entry also show green, yellow or red, and link to the connected devices; every state was tested in the same way. New too: light, dark or system look, and colors for the terminal. All 19 pages were looked at in the dark look. Only the web page changed, with one more file to serve.
14. 1.3.0~rc10 offers known devices and whole groups when devices are added to the VPN, and makes a group from the same window. Tested in a browser against the real web service, with a list of sample devices: a group with a member that was never seen, two devices with the same name, a group that was added before, and wrong input. Only the web page changed.
15. 1.3.0~rc11 manages the VPN by people: users with labelled keys, and user groups that say what they reach. 224 unit and web tests passed, a new network test sends real traffic of three users and a key without a user through the rules, and the whole flow was tested in a browser: adding, renaming, turning off and deleting users and groups, and giving an old key to a user.
   The same evening the first user connected to the lab VM with the WireGuard app for Windows, in a user group that reaches only the LAN. No phone has connected yet.
16. 2026-12-30, the first runs on GitHub, on clean Ubuntu 24.04 and 26.04. The archive for a new machine passed: its installer finds a machine ready, refuses damaged files and a machine with another firewall switched on,
   installs, prints the link for the first admin, and the package then passes restart, update, removal and the upgrade from the MVP.
   Three things were found. On Ubuntu 26.04, a change to the VPN makes connected users connect anew, because systemd-networkd sets all keys again; on 24.04 it does not. This is now in the guide. The tests of the page for blocked sites needed `curl`,
   which was missing there. And the login prompt of the test machine cut off the last results of the package test, which now have a serial port of their own.
17. 1.3.0~rc12 shows about a minute after a VPN user disconnected that they are gone; before, it took up to three. The owner noticed it on the lab VM. A unit test, and a test with real WireGuard on GitHub: a device that turns its VPN off counts as gone, and as connected again when it is back.
18. The same version has a search above the menu. In a browser: finding pages, settings, devices, rules and groups by name, address and other words; mouse and keyboard; typing while the page refreshes itself; light, dark and phone size; and an auditor, who gets no pages or forms that are not for them. A new test compares the search with the pages, so that no part is forgotten. 227 unit and web tests passed.

19. 1.4.0~rc1, 31 December 2026: the first part of the features that pfSense has. Each one has unit tests and a test with real traffic in network namespaces: 1:1 NAT, port forwards from inside, protection against false senders,
   load balancing (new connections use both lines, and one line if the other stops), line speed, address lists, the time server (asked with a real NTP packet), mDNS between two networks, and own names. Notifications, dynamic DNS and backups were sent to stand-ins, not to the real services.
20. 1.4.0~rc2, the same day: the second part, tested with the real programs in a small virtual machine with the kernel of Ubuntu 24.04. 307 unit and web tests passed.
   - **IPv6:** a provider that announces itself and hands out a prefix, a device that makes its address from it, rules, an open port, and a device that gets settings of its own while its connection is open: the connection ends.
   - **PPPoE:** a provider with a user name; a wrong password is refused and named, the right one leads to the internet.
   - **WireGuard between two sites** and **IPsec with a second strongSwan:** traffic in both directions, a wrong key that the page names, and nothing in the open after the tunnel is gone.
   - **OSPF and BGP with a second FRRouting:** both sides learn the networks of the other one, a wrong OSPF key brings nothing, and the learned ways go away when it stops.
   - **Intrusion prevention with a real Suricata:** without it the traffic passes; an attack in a web request and a suspicious name are reported; with blocking on, the attack gets no answer and other pages do; an ignored rule stays quiet.
   - **Sign-in page for guests:** no internet before, internet after the button or a code, an end on time, and a number of devices for each code.
   - **Two firewalls with real keepalived and conntrackd:** the first one loses all its cables in the middle of a connection, and the same connection goes on after 3.4 seconds. When the first one is back, nothing moves. A cable pulled out of the one that works, and a normal stop, also lead to the other one.
   What the tests found: FRRouting could not start in the installed service, because its folder belonged to root. IPv6 addresses stayed on a port after IPv6 was turned off with the networkd of Ubuntu 26.04, and a stopped PPPoE left a file that broke later changes. The FRRouting of Ubuntu 26.04 needs one program more, which takes no settings file; without that, dynamic routing did not start there.
21. 1.4.0~rc3, the same day: the third part. 325 unit and web tests passed.
   - **Websites:** a real certificate authority (a second Caddy) on the internet side checked the name and gave the certificate. Visitors from the internet and from inside got the page over https, and the server saw their address. The real Let's Encrypt was not asked.
   - **Sign-in through RADIUS:** a real FreeRADIUS said yes, no, and nothing with a wrong secret.
   - **OpenVPN with the real program on both sides,** over UDP and TCP: the user reaches the network of the user group and no other, a certificate that the server does not know is refused, and the page sees when somebody leaves.
   - **Records of connections:** NetFlow 9 and IPFIX arrived and were read, with the right sizes.
   What the tests found: OpenVPN over TCP did not start, because one setting is only for UDP. The usual exporter, softflowd, saw no packets on Ubuntu 24.04, so the firewall has its own. On Ubuntu 24.04, the page could not read when a certificate ends, because the library there is older, and it could not read the state of the websites and of OpenVPN at all. OpenVPN did not start before the first key was made. These three were found by the package tests on clean machines.
22. 1.4.0~rc4, the same day: rules for single networks and internet ports of a zone, sign-in through LDAP, and the priority of a VLAN. 332 unit and web tests passed.
   - **Rules for a part of a zone:** with two networks in one zone and a rule for one of them, traffic from the other one stayed blocked.
   - **LDAP with a real OpenLDAP:** yes for the right password, no for a wrong one, an empty one and an unknown person. A server with a certificate that is not trusted, or made for another name, gets no password.
   - **Priority of a VLAN:** set, read back and taken away again in a real kernel. No provider that needs it was asked.
23. 1.4.0~rc5, the same day: one rule for several zones, and the VPN that is built into iPhone, iPad and Mac. 338 unit and web tests passed.
   - **IKEv2 with a real strongSwan that plays the phone,** on Ubuntu 24.04 and 26.04: it asks for the same encryption as Apple's client, gets its own address, reaches the network of its user group and nothing else. It comes back from another internet address without having said goodbye. A certificate with the same name that the firewall did not make is refused. A user without a user group connects and reaches nothing.
   - The profile for Apple devices and the file for the strongSwan app were checked for their content. No real iPhone, Mac or Android phone has used them yet.
24. 1.4.0~rc6, the same day: OpenVPN to other sites, several ports as one, sign-in at a port, and RIP. 355 unit and web tests passed.
   - **OpenVPN with a real server** that has its own certificates, like the one of a pfSense: both sides reach each other. What the server tries to set (routes, DNS) is ignored, and the client runs without any rights.
   - **Ports with a real systemd-networkd:** two devices at two ports reach each other in a switch, and only the firewall when the ports are kept apart. One line with a spare and LACP take both ports in. Afterwards each port works on its own again. No switch of another maker was at the other end.
   - **802.1X with a real hostapd** that plays the switch: a wrong password is refused, the right one and a certificate open the port. A switch with another certificate than the chosen one does not get the password.
   - **RIP with a real FRRouting** on the other side: both learn the other's network. A wrong key brings nothing, and the page says so.
   - On Ubuntu 24.04, ports did not go back into a line when only its kind changed, from a spare to LACP or back. The firewall now puts them in itself.
   - The network tests of rc5 on GitHub had one failure: a test had left a folder behind that the next one needed. The firewall itself was not affected, and the tests clean up now.

25. 1.4.0~rc7, the same day: devices without IPv4 (NAT64 and DNS64). 373 unit and web tests passed.
   - **With a real networkd, dnsmasq and TAYGA:** a device that has only IPv6 looks up a server that has only IPv4, over UDP and TCP, and through another DNS server too. It opens its page and loads 200 KB. Rules that deny the server, the device or everything stop it. Once the device has IPv4 too, it gets no translated names.
   - **Found while building it:** in a network with both IPv6 and a sign-in page for guests, guests who had not signed in could use the internet over IPv6. Such a network now stays on IPv4. This was so since 1.4.0~rc2.

26. 1.4.0~rc8, the same day: several servers behind one website, and other firewalls on one page. 375 unit and web tests passed.
   - **Servers with a real Caddy:** 20 visitors were shared between two servers, and each stayed at the same one. When one server stopped, all visitors got the page from the other one. As a spare, the second server got nobody until the first one failed.
   - **Other firewalls:** one asked the real web page of another. A wrong code is refused, and the code does not go to a machine with another certificate. One message comes when a firewall is gone, and one when it is back, also after a restart in between.
   - The installation test of rc7 failed at its last new step, because the test had already removed the port that it needed. The test makes the port again now.

27. 1.4.0~rc9, the same day: older versions of the firewall itself. 380 unit and web tests passed.
   - The package made again from an installed one has the same files and the same rights as the original. When somebody changed a file, it is not kept, and the update goes on.
   - **On a clean Ubuntu:** see the installation test (`tests/package/guest.sh`). It goes to an older version, changes the settings there, and comes back from the web page with the settings from before. A version whose web page does not start is replaced by the present one again.
   - This test found a mistake: for a package that was fully set up, dpkg adds a line that a package must not have, so nothing was kept. The update itself was not affected.

28. 1.4.0~rc10, the same day: rules inside one network.
   - **With real traffic between three devices at one switch, and one at a port of its own:** one device does not reach another, but still the third one and the firewall. With "only known devices", an unknown one gets no answer at all, not even to ARP. Rules for a VLAN count only there, also when both networks use the same cable.
   - Found while testing the page: in dialogs with a list of devices, the first click on "Save to draft" was lost, because closing the list moved the button. This is fixed for all dialogs.

29. 1.4.0~rc11, the same day: the certificate of the firewall's page.
   - **In the web tests:** a new one, one with a chain in the wrong order, a key that does not fit, files that are no certificate, and the way back. New connections get the new certificate at once. With a broken file, the page starts with the first one.
   - **In a browser:** bring one, look at it, and go back.
   - Found on the way: with rules inside a network, the dashboard took the firewall's own table for another firewall. This is fixed.

30. 1.4.0~rc12, the same day: several firewalls take over chosen settings from one of them.
   - **In the tests:** the settings of a real web page are read with the code, and not with a wrong one. Only the chosen parts arrive, whatever else the other firewall sends. Nonsense changes nothing and is said on the page.
   - **In a browser:** a change that arrives keeps what you are just changing yourself.
   - Found on the way: the page kept the old settings in the draft when somebody else changed them, so the next apply would have undone that. This is fixed, also for two people at work and for a pair of firewalls.

31. 1.4.0~rc13, the same day: a map of the network on the page Devices. Tested in a browser with 19 devices in three networks, a VPN site and a small screen.

32. 1.4.0~rc14, the same day: a fault in a pair of firewalls on Ubuntu 26.04.
   - The package test failed three times in many runs, because the service of the pair had started again. The cause is in Ubuntu's library, not in our code, but a setting of ours set it off: when the kernel gives connections times, each change of a connection ends conntrackd. With real traffic, a pair on Ubuntu 26.04 would have started again and again, and its addresses would have moved. Ubuntu 24.04 is not affected.
   - Repeated in a virtual machine with Ubuntu 26.04: with times, a ping was enough. Without times, everything goes on. Connections that were opened with times can still end conntrackd once when they close, after an update.
   - **Two firewalls with real keepalived and conntrackd:** conntrackd is ended by force. The addresses stay, it starts again, the same connection goes on, and it still goes on when the first firewall loses all its cables afterwards. The connection went on after 3.3 or 6.8 seconds, with and without this fault: that depends on when the device tries again.
   - Not found: once in many runs, an address stayed on a port in the test with systemd-networkd, and all later tests failed. It did not come back in 5,000 quick changes and about 60 repeats of the test before it. The test now shows what networkd said.
   - **All tests, without GitHub:** 121 checks on a clean Ubuntu 24.04 and 121 on 26.04, the unit tests, and the network tests on 24.04. One test looked at a number before it was written; the test waits for it now.

33. 1.4.0~rc15, the same day: the firewall installs on Debian 13.
   - **On a real Debian machine, by the guide, word for word:** rc14 refused, because it knew only Ubuntu and wanted systemd-networkd, and changed nothing. With rc15, one port of ifupdown and one of NetworkManager moved to systemd-networkd and kept their addresses. A change with a new LAN address applied and went back by itself after 60 seconds. After a restart, the page, SSH and Cockpit answered at the same address.
   - **The first settings of the guide, on its web page:** zones, LAN address, rule, translation and access applied, and the page stayed reachable. DHCP was left out, because nobody had said which network the third port is on. Found: the dashboard showed no internet address before the first settings. This is fixed.
   - Found there: the Cockpit window lost its connection during the installation, which went on. So the installer writes into a file now and shows that file. The test closes the window on purpose.
   - **On a clean Debian 13, without GitHub (`tests/package/debian.sh`):** the same steps as on Ubuntu. They passed with rc16, the next version, which has everything of this one. When a port gets no address, everything of Debian's network comes back.
   - **On clean Ubuntu 24.04 and 26.04:** also with rc16. 385 unit and web tests passed.

34. 1.4.0~rc16, the night to 1 January 2027: a power button, and updates from the web page, also from the project on GitHub.
   - **In a browser:** a wrong file, the password in between, a version that fails, an update of the system, and the restart.
   - **In the package test:** the page restarts the machine and shuts it down. An update of the system is found and installed, and the firewall itself stays as it is. A new version whose web page does not start goes away again, and one that works is found, fetched and installed with the same settings and rules. A folder on the disk stood in for GitHub there.
   - **Result, without GitHub's machines:** 140 checks on a clean Debian 13, 135 on Ubuntu 24.04 and 135 on 26.04, all passed. 502 unit and network tests: one could not run here, because the test machine has no WireGuard and no IPv6, and one was wrong, for it did not know that the service for updates needs all rights of `apt`.
   - Found on both Ubuntus: an update of the system replaced the libraries that `systemctl` uses, so it did not answer, and the page thought that nothing was running. Now the service holds a lock while it works, and the page and the power button look at that.
   - Before the project became public: its whole history, the pictures, the archives and the logs of GitHub were searched for passwords, keys, mail addresses and names of devices at home. There were none.

35. 1.4.0~rc17, 1 January 2027: only a shorter text on the page Terminal. The unit tests of the web page and the updates passed; the package tests were not repeated.

36. 1.4.0~rc18, 1 January 2027: shorter texts on all pages. Every page was opened in a browser without an error, and the unit tests of the web page and the updates passed; the package tests were not repeated.

37. 1.4.0~rc19, 1 January 2027: an icon bar with the other pages in groups under Settings, and no scroll bars.
   - All 23 pages were opened in a browser in two sizes, for a computer and a phone: no scroll bar, nothing wider than the screen, no error. Also the dark look, the names next to the icons and the search.
   - Found: since 1.4.0~rc12 the search showed nothing, because one of its sections is not a list. Two new tests check that, and that every page is in the menu.
   - The package tests were not repeated, because only the web page changed.

38. 1.4.0~rc20, 1 January 2027: **Check for updates** at the top of the page Updates.
   - Found on the lab firewall: it still offered rc17, which was no longer on GitHub, and the installation stopped with "404". Nothing was changed. Earlier versions now stay there, and the firewall looks for the newest one itself. A new test checks that.

## Known limits

- A device with rules, limits or a template of its own uses only IPv4. DHCPv6 for devices is not there; they make their own IPv6 addresses.
- Intrusion prevention knows your networks by their IPv4 addresses, so most of its rules do not match IPv6 traffic.
- Devices on the same network reach each other without passing the firewall, so isolation does not cover that traffic.
- Right after "End existing connections", late replies from the internet can appear in the log as blocked.
