# Security design and threat model

## What is protected

The rules on the machine, the logins, and access from one zone to another.

## Threats and answers

| Threat | Answer | What remains |
| --- | --- | --- |
| Guessing the login | Argon2id password, single-use phone codes, 15-minute lock per user after 5 failures, and per address after 20. A name that does not exist gets the same answers | Someone on LAN or MGMT can lock a user out on purpose. `sudo fwctl unlock` ends the lock of the users. The one of an address ends by itself, or with `sudo systemctl restart fwcore-web`. |
| One device keeps the page busy, so nobody else gets in | At most 24 of the 64 connections for one address. After 20 failed logins its tries are refused without checking a password or writing to the history | Several devices together can still do it |
| A site on the internet leads a browser to a device inside (DNS rebinding) | The DNS server gives no answers from the internet that name a private address. Exception: Plex | Off when you chose a DNS server with a private address, because it may name your own devices |
| A mistake in one service is used against the machine | Each service runs with the fewest rights it needs: its own user, no new rights, a read-only system, no other kinds of system calls, no kernel settings | The privileged helper has to run as root, with only the rights for the network |
| Another website sends changes through the admin's browser | Origin check, separate token per session, `SameSite=Strict` cookie, JSON only | None known |
| Script injected through a name | Names have a narrow pattern, the page never builds HTML from text, strict Content-Security-Policy | None known |
| Text smuggled into the ruleset | Every value is parsed to a number or checked against a pattern before it is compiled | None known |
| The web app is taken over | It has no root rights and reaches the helper only through a fixed list of requests | The attacker can change and confirm rules while the machine runs. They cannot edit the audit log, but can add false login entries to it. |
| A user does more than they should | Every request has a role it needs, checked on the server and read again each time. An auditor cannot change anything, an operator cannot manage users. The history shows who did what | An operator can change every rule, also to the harm of others |
| Someone uses an admin's open browser | Sessions end after 30 idle minutes. New users and login links are recorded | They can add an admin of their own. Check the Users page |
| Someone uses the terminal on the page to take over the machine | A fixed list of commands, no shell, words checked against a pattern. Commands that interrupt something need Admin, the password and phone code again, and a yes. Wrong tries lock the user like at the sign-in. The history shows it | The admin commands stay open for 5 minutes in that browser. Whoever takes over the web app can run them without the password |
| A bad rule locks the admin out | Automatic rollback in the privileged service | The page confirms by itself when it still reaches the firewall. A rule that cuts off only other admins is therefore kept |
| Another firewall on the machine drops allowed traffic | Detected and shown as a warning, never changed | The admin has to resolve it |
| Reading the traffic to the page | TLS 1.2 or newer | The certificate is self-signed. Check it on the first visit, or use your own (page Network, Certificate of this page). Only an Admin can change it, and the history shows it. |

## Limits by design

- The role is checked by the web app, not by the privileged helper. Whoever takes over the web app has every role.
- A login link is a key: whoever opens it first gets the login. It works once, for 24 hours, and only from a network that can reach the page. A new link for the same user ends the old one.
- Devices on the same network talk directly. Isolation cannot stop that.
- The helper may write to `/etc/systemd/network`, to set port addresses. It writes only `05-fwcore-*` files, from checked values. In `/etc/fwcore` it writes the settings for DHCP and DNS.
- The helper also has the right to send pings, for the terminal.
- A VLAN separates devices only if the switch assigns the numbers. On a port that accepts tagged traffic from devices, a device can choose its VLAN.
- The VLAN of a device that was chosen on the page follows its hardware address, which a device can fake. When the firewall itself moves the devices, those on one cable still reach each other directly.
- RADIUS is an old protocol with weak encryption (MD5). Keep the switches and the firewall on a network that others cannot listen to, such as MGMT. The service knows hardware addresses only, no passwords of people.
- Whoever holds the settings file of a VPN key gets in as its user: there is no password or phone code on top. If a phone or laptop is lost, delete its key; if in doubt, turn the user off. A key can also be made by the device itself, and then its private key never leaves it.
- The certificate for the page for blocked sites is off by default. Its key could sign for any site, and a device that trusts it would believe that. A constraint to blocked names is not possible, because the names change. So only the service `fwcore-page` can read the key, no backup holds it, and it should be installed only on your own devices.
- The records of what was blocked show what people tried to open. They are off by default, only admins see them, and they are deleted after the chosen time.
- A backup does not hold the private keys of the VPN. After a restore on a new machine, every VPN user needs a new key.
- WireGuard does not answer strangers, so its open port shows nothing to a port scan.
- DHCP trusts what a device says about itself. A device can copy the hardware address of another one and so get its reserved address.
- A device chooses its own name in the list of devices, except `wpad`, which browsers use to find a proxy. Do not rely on names.
- Network templates recognize apps and sites by name. They help with children and guests, and do not stop an attacker.
- A VPN service sees where the traffic of the chosen devices goes, instead of the internet provider.
- Name lookups to the internet are encrypted only if you turn that on.
- A device is known by its IP address. If it changes the address, isolation no longer applies.
- The ad filter works by name. A device with a VPN of its own, or an app with its own encrypted DNS at an unknown address, goes around it.
- Blocking a country goes by a public list. It can be wrong, and an attacker can use a server in another country.
- A decoy has the same hardware address as the firewall, so a careful attacker can recognise it.
- Notifications go out only if you add one on the page Alerts, and only while the firewall has internet.
- Activity records say which sites a person uses. They are off by default, visible to admins only, deleted on time, and not part of a backup. Someone with
  root on the machine can read them. The file is overwritten on deletion, but a snapshot of a virtual machine keeps old copies.
- The speed test exchanges empty test data with Cloudflare, and the response times come from pings to Google, Cloudflare and Microsoft. They learn your internet address, nothing else. With a backup connection, Quad9 is asked too. The list of countries is downloaded from DB-IP, which learns the same.
- IPv6 is blocked until you turn it on. Then a device needs an address and settings that the firewall can check for both kinds; if it has rules or limits of its own, it stays on IPv4. So does a network with a sign-in page for guests, because that page works only with IPv4.
- A device without IPv4 passes the rules twice: as IPv6 into the translator, where its network and its hardware address count, and as IPv4 out of it, with the rules of its network. If something is set for a single IPv4 address in a network, no device there gets in without IPv4.
- The code for another firewall (page Other firewalls) can only read: works or not, version, load, traffic, and the number of devices, warnings and changes that wait. No names, addresses or settings. The settings keep only its hash. The firewall that asks knows the other one by the fingerprint of its certificate, and sends the code only after that fits.
- If you tick something under "Settings for other firewalls", whoever has the code can read that too, but still change nothing. A firewall that takes settings from another one trusts it for these parts: whoever controls the first one decides what is blocked and which names the other one answers. It cannot change rules, networks, logins or anything else there.
- TAYGA, which translates, and the program that answers those lookups run without any rights (`fwcore-nat64`).
- Four services use large programs written in C and stay root with few rights: strongSwan (IPsec), FRRouting (dynamic routing), pppd (PPPoE) and wpa_supplicant (802.1X). They run only if you set them up. Suricata, the sign-in page for guests and everything that downloads something have users of their own.
- A website that you add on the page NAT is open to everybody on the internet. Its traffic ends in the firewall (Caddy, a program without rights) and starts anew to your server, so the rules between zones and the intrusion prevention do not see it.
- Sign-in through RADIUS sends the password with weak encryption (MD5). Keep that server in a network that others cannot listen to. The firewall accepts only answers that are signed (Message-Authenticator), and always asks for the phone code itself.
- Sign-in through LDAP is always encrypted, and the firewall checks the certificate and the name of the server. It sends the password only to that server and never keeps it. An empty password is refused here, because LDAP servers say yes to it.
- An OpenVPN file works like a WireGuard key: whoever has it gets in as its user. The server stays silent for everybody without the key that is in every file, and takes only certificates whose fingerprint it knows.
- The file for an iPhone, iPad or Mac holds its key and the password for it, so it works like a WireGuard key. Delete it after you installed it. The firewall takes only the certificates it knows, each with its own address.
  The authority that signs the certificate of the firewall is in `/etc/fwcore/ike.key`, only for root. Whoever steals it could pretend to be your firewall towards these devices, but could not get in. The device trusts it as long as the profile is installed.
- The file of another site with OpenVPN can contain orders to run programs or to change the ways to the internet. The firewall takes over only the settings it knows, refuses the rest, and runs OpenVPN for sites without any rights. The other side reaches only the networks you choose, and cannot take your internet traffic.
- Records of connections go out without encryption, as NetFlow always does. Send them only inside your own network.
- Intrusion prevention looks at the first 2 MB of each connection. If Suricata stops, traffic passes without it, and all other rules still count. It cannot look into encrypted traffic.
- The sign-in page for guests goes by the hardware address of a device. Somebody close by can copy the one of a guest who signed in.
- The `.deb` file is not signed. Get it from a place you trust, or build it yourself. On the page Updates, the firewall trusts this project on GitHub: whoever can change its branch `main` can offer a new version, and an admin still has to install it. `fwcore-update.service`, which installs it, runs as root without the limits of the other services, because `apt` needs that.
- Removing the package removes the protection: after that, nothing is filtered.
- Someone with root on the machine, or access to its disk, controls the firewall.
- A backup holds no login, phone secret or private key, but it does show your network layout. Keep it private.
