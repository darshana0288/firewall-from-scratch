# Admin guide

This guide goes from a fresh Ubuntu or Debian machine to a working network, and then covers daily use and trouble.

## Before you start

- A machine only for this job, with Ubuntu Server 24.04 or 26.04, or Debian 13, and at least two network ports: one to the internet, one to your devices.
- A keyboard and screen on it, or the console of your virtual machine. You need that if you ever lock yourself out.
- An authenticator app on your phone, such as Google Authenticator or Microsoft Authenticator.

## 1. Install and sign in

    sudo apt install ./fwcore_*_all.deb

At the end it prints one link for every address of the machine. Copy the whole link for the network your computer is in, and
open it in your browser. The browser warns about the certificate, because the firewall made it itself. Then choose a password and scan the code with your phone.

Nothing is filtered yet. The rules start with the first change you apply.

## 2. Give each port a zone

A zone says what is behind a port:

| Zone | What belongs there |
| --- | --- |
| WAN | the internet |
| LAN | your devices |
| DMZ | servers that people on the internet may reach |
| MGMT | the network you manage the firewall from |
| VPN | your phones and laptops elsewhere; it exists once the VPN is on |

On **Network**, under **Interfaces**, choose a zone for each port, and give the inside ports a fixed address such as
`192.168.50.1/24`. Leave the WAN port on DHCP if your internet router gives it an address.

Under **Access to the firewall itself**, tick the zone your own computer is in and keep port 443 open. The firewall refuses a change that would
close its own page to everyone, but it cannot know which zone you sit in.

## 3. Apply, and undo

Changes collect in a draft until you choose **Review and apply**. The page then shows what changes, with **Undo** next to each change, and the exact rules.

After you apply, the change is in use. The page checks by itself that it still reaches the firewall. If a mistake cut it off, the previous settings come
back after 90 seconds without you. If the change moves the firewall to another address, open the link that the page shows.

**Undo this change** stays on the page after that, and takes your last change back.

## 4. Let your devices on the internet

Two things are needed, because one allows the traffic and the other shares the address:

1. **Rules**, **Add rule**: from LAN to WAN, allow.
2. **NAT**, **Add outbound translation**: traffic from LAN, out through WAN.

A rule can work **only at set times**, for example block the children's devices every day from 21:00 to 07:00. The times follow the clock of the firewall.
When a block starts or a permission ends, open connections end as well.

Everything that no rule allows is blocked. The first rule that matches decides, so put exceptions above the general rule.

## 5. Addresses and names for your devices

On **DHCP and DNS**, choose **Change** next to an inside port and turn on DHCP. Devices then get an address, and use the firewall for name
lookups. **Always this address** next to a device reserves its address, which you need for rules about that device.

## More networks

- **VLANs** (Network, **Add VLAN**): several separate networks on one cable. One form asks for the name, number, port, zone and address, and can turn on DHCP and DNS. If ad blocking or Activity is on for the port, the form suggests it for the VLAN too.
- **Which device is in which VLAN**: choose it in the panel of the device (Devices, **VLAN**), or many at once with **Choose devices** next to the VLAN (Network). The firewall remembers the device by its hardware address. The
  device gets its new address when it connects again: turn its network off and on, or restart it. **Take out** brings it back. There are two ways it gets there; see "VLANs for devices" below.
- **Deleting** something that other settings need, such as a VLAN, the VPN or a group: one window lists everything that changes with it, and one click does it. A rule that was only for the deleted thing is deleted too,
  because an empty rule would count for everyone. What is set for the devices of a VLAN goes along to the main network on the same port. Devices that you put into it here go back by themselves. Where a switch, WiFi or virtual machine sets the number, take it away there.
- **Second internet connection** (Network, **Internet (WAN)**): the list shows the ports that lead to the internet. Under **Add another internet port**, choose a port to turn it into a WAN, and set its address. With two, choose the **Main internet port**. The other one is then the backup.
  The firewall checks both every 5 seconds. It moves over after about 15 seconds without an answer, and back when the first one works again.
  Open downloads and calls break at that moment. People outside, such as your VPN devices, must use the address of the connection that works.
- **Traffic for a chosen internet port** (Network, with two internet ports): send some devices, services or addresses through the port you choose, for example the TV or a backup to the cloud through the second line. If that line has no internet, this traffic uses the other one until it is back. Open connections break at such a move.
- **Static routes** (Network): only if another router inside leads to more networks.
- **Network templates** (Templates): one set of rules for networks, groups and devices. See below.
- **Guest network** (Templates): internet only, no access to your other zones.
- **Isolate a device** (Templates, or the Log): cuts one device or one group off at once, also its open connections. It can still reach devices on its own network.
- **Friction Mode** (Templates): makes connections drop again and again, for the devices and groups you choose. It can hit everything on the device, or only the apps and sites you tick, such as TikTok or roblox.com, while the rest keeps working; always or only at set times. For devices that you are responsible for, such as a child's tablet at bedtime.
  For apps and sites, the devices must use DNS from this firewall, which it makes sure of itself once DNS is on for their network. It starts when the app next looks up its servers, which can take a few minutes. For YouTube only the videos stop, because its pages share servers with Google. Other sites on a shared server can be slowed down too, for example some behind Cloudflare. An app with its own encrypted lookups or a VPN can escape.
- **Speed limits** (Templates): a download and an upload speed for devices, groups, or whole networks and VLANs, for each device or for all of them together, always or at set times. Only
  internet traffic counts. A speed is reached within a second or two, because the firewall drops what comes too fast and the sender then slows down. Traffic to the firewall itself is not limited.
- **Rules for a part of a zone** (Rules): under **Only from these networks** and **Only to these networks**, tick for example one VLAN and one internet port. Nothing ticked means the whole zone.
- **One rule for several zones** (Rules): choose **All your zones** (every zone except the internet) or **Everywhere** (also the internet) under **From** or **To**. A rule that blocks something for everybody goes to the top of the list. Be careful with **Allow** and **From: Everywhere**: it also lets the internet in.
- **Rules at set times** (Rules): give a rule days and hours, for example no internet for the game console from 22:00 to 7:00.
- **Port forwards** (NAT): let people on the internet reach one port of one server. Put that server in the DMZ.

## New in 1.4

All of it is off until you turn it on. What works and what is missing compared with pfSense is in the [feature list](features.md).

### The internet line (page Network)

- **PPPoE**: choose **Address** next to the internet port, then **With a user name (PPPoE)**. Your provider gave you the name and the password.
- **Load balancing**: with two internet ports, new connections go out through both, in the share you choose. If one stops, all go through the other.
- **Speed of the internet line**: enter the speed that a speed test shows without other traffic. The firewall then sends a little slower than the line, so nothing queues in the modem, and calls stay clear during uploads. **What goes first** puts devices or services in front.
- **Protection of the internet ports**: blocks senders with false addresses. Leave **private and reserved addresses** off if the firewall is behind another router or on a lab network.
- **IPv6**: **Automatic** asks the provider for a prefix, and each network you tick gets a part of it. Devices then have addresses of their own on the internet, but nobody can start a connection to them. To reach a server, choose **Open a port** there.
  A device with rules, limits or a template of its own stays on IPv4, so nothing gets around them.
- **Devices without IPv4** (in the part IPv6): lets devices that have only IPv6 reach servers that have only IPv4. Tick the network. To run it without IPv4, also turn DHCP off there and leave DNS on.
  Rules, limits and blocking for single devices there must name them by hardware address, because an IPv4 address cannot say which device it is. Such devices do not show on the page Devices, and the sites they use are not in the records.
- **Sign-in at a port (802.1X)**: a few providers, and switches in some companies, let nothing through before a sign-in. Enter the user name, and the password or the certificate with its key, as they gave them to you. With a password, also choose the certificate of the other side. Without it, whoever is at the other end of the cable can ask for the password.
- **Dynamic routing**: only with several routers that speak OSPF, BGP or RIP. RIP is old and slow; use it only if the other router has nothing else. Choose which of your networks they learn. Set a key, or any device there could send wrong ways.

### Several ports as one (page Network)

A firewall box often has four or more network ports. **Put ports together** makes one interface of 2 to 16 of them:

- **A switch** (`sw-` and the name): devices at every port are in one network, with one address of the firewall and one DHCP range. The firewall does not check traffic between two of these ports. **Keep the
  ports apart** stops it completely: then the devices reach only the firewall and what the rules allow behind it. It holds for the whole group, not for single devices.
- **One faster line** (LACP, `lag-` and the name): two or more cables to the same switch. Set up LACP on the same ports there too; UniFi calls it aggregation. One download still uses one cable.
- **One line with a spare cable** (`lag-` and the name): one cable works, and the next one takes over when it fails. The other side needs no setting.

If one of the ports is in use, its zone, address, DHCP, VLANs and rules move to the group. When you delete the group, they go to its first port. A port in a group has no zone of its own, and VLANs can sit on the group.
On a group, only a switch or access point can put a single device into a VLAN, not the firewall itself. A pair of firewalls does not work with it.

For virtual machines: a switch passes on the hardware addresses of other devices, and Hyper-V blocks that until you allow **MAC address spoofing** in the advanced settings of each of these network adapters. A real firewall box needs no such step.

### Rules inside one network (page Rules)

Normal rules decide what goes from one zone to another. **Rules inside a network** look at the hardware addresses, before everything else. The first one that matches decides. Without a match, everything goes on as before.

- **Only known devices:** make a group with the hardware addresses of your devices (Objects, Groups). Add a rule that allows this group in the network, and below it one that blocks everyone. An unknown device then gets no address and no answer.
  Put your own computer into the group first. If you forget it, the change goes back by itself.
- **Two devices that must not see each other:** block one as "From" and the other one as "To". This works only when they are at different ports of a switch that this firewall makes. An outside switch or an access point passes the traffic on without asking.

A device can fake its hardware address, and phones use a random one. So this keeps devices in order, but it does not stop an attacker.

### The certificate of the firewall's page (page Network)

The firewall makes a certificate for its page when it is installed. Nobody signed it, so the browser warns. In the part **Certificate of this page**, **Change** offers:

- **Use my own**: the certificate from the authority of your company, or one that you bought, with its private key. Two files in the PEM format. Then open the page by a name that is in the certificate, and the warning is gone.
- **Make a new one**: a new one of the firewall itself, for its name and its present addresses.
- **Back to the first one**: the one from the installation.

It is used at once. The dashboard warns 30 days before it ends. The private key stays on the firewall and is not in backups. Firewalls that watch this one need a new code afterwards.

### Two firewalls (page Network)

If the first firewall breaks, the second one takes over after 3 to 4 seconds. Downloads and calls go on, some of them only after 7 seconds: that depends on when a device tries again. You need a second machine with the same number of ports and the same port names, a switch for each network, and a cable directly between the two.

1. Install the firewall on the second machine. On both, give the port for the cable the zone MGMT and an address: `10.9.0.1/30` on the first one, `10.9.0.2/30` on the second one.
2. On the second one: **Two firewalls**, **This is the second one**. Enter `10.9.0.1` and a secret, and apply.
3. On the first one: **This is the first one**. The page suggests the addresses: devices keep using the present one, which now belongs to both, and each machine gets one of its own. Enter the same secret, and apply.
4. Connect the ports of the second one to the same networks. The page shows **The second one is there and has the same settings**.
5. Try it: turn the first one off while a video call runs.

Change settings only on the first one. The second one gets them within seconds. Users who sign in to the web page are separate on both. When the first one is back, it waits, so nothing moves twice. If the one that works loses a cable, the other one takes over.
Some things do not work together with a pair yet; the page says which when you apply.

### VPN to other places (page VPN)

- **Other sites**: a second firewall of this kind, or anything with WireGuard. The page gives you the settings for the other side.
- **Firewalls of other brands (IPsec)**: enter the internet address of the other side, its networks, yours, and one shared key. Both sides must name the same networks. The page says what is wrong if they do not agree, for example a different key.

- **Firewalls that only know OpenVPN**: the other firewall must be the OpenVPN server, with certificates. Make a client for this firewall there and export its file with everything inside (`.ovpn`, often called inline). Choose **Add site**, add the file, then enter the networks there and yours.
  The other side must know which networks are here. On pfSense, that is **VPN**, **OpenVPN**, **Client Specific Overrides**, **IPv4 Remote Networks**. If it does not connect, the page says why, for example a wrong password. Where you can choose, take WireGuard or IPsec: both are faster.
- **Built into iPhone, iPad and Mac**: these devices connect without an app (IKEv2). Choose **Set up**. Then add a user or a key as always, and choose **Nothing to install: iPhone, iPad or Mac**. Download the file and bring it to the device, for example with AirDrop.
  On an iPhone or iPad, open the file, then **Settings**, **Profile Downloaded**, **Install**. On a Mac, open it, then **System Settings**, **General**, **Device Management**. The device says that the profile is not signed; that is normal for a file you made yourself. After that, the VPN is in the settings under **VPN**.
  On an Android phone, install the free strongSwan app, open the file with it, and enter the password that the page shows. On Windows, use WireGuard.
  If another router is in front of the firewall, forward the UDP ports 500 and 4500 there. Every device needs a new file if the internet address or name of the firewall changes, so use a name from a dynamic DNS service.
  A new key, or a change for a user, restarts this VPN: connected devices are back after a moment. It does not work together with a pair of two firewalls.
- **OpenVPN**: for devices that cannot use WireGuard, and for places that block it. Choose **Set up**. UDP 1194 is usual, TCP 443 gets through most hotel and office networks. Then add a user or a key as always, and choose **OpenVPN** as the app.
  Download the file, bring it to the device and import it into OpenVPN Connect. Users, user groups and what they reach are the same as with WireGuard. If another router is in front of the firewall, forward the port there too.
  A new key, or a change for a user, restarts the server: connected devices are back after a few seconds.

### Websites on your own servers (page NAT)

**Add website** leads a name such as `cloud.duckdns.org` to a server inside. Several names can share your one internet address. The firewall gets a free certificate from Let's Encrypt and renews it. Visitors always use https.

1. The name must lead to your internet address. Dynamic DNS on the page Network services can take care of that.
2. TCP ports 80 and 443 must arrive at this firewall. If another router is in front of it, forward both there.
3. Enter the address and the port of the server, and apply. After about a minute, the list shows until when the certificate is good, or what is wrong.

If several servers have the same website, enter the addresses of the others under **More servers with the same website**. They can share the visitors, or wait until the first one fails. A visitor stays at the same server. A server that does not answer is left out, and gets visitors again when it is back.

Everybody on the internet can open such a website, so keep the program on that server up to date. The server sees the address of the visitor in the header `X-Forwarded-For`.

### Several firewalls on one page (page Other firewalls)

One firewall can show how your firewalls at other places are, and tell you when one does not answer.

1. On the firewall at the other place, open **Other firewalls**, choose **Make a code**, copy the code, and apply.
2. On the firewall where you want to see it, open the same page, choose **Add a firewall**, enter its address and paste the code. Apply.
3. For a message, open **Alerts**, edit your notification, and tick "Another firewall does not answer, or answers again".

The one that asks must be allowed to reach the page of the other one. The best way is a VPN between the two. Do not open the page to the internet for this. The code only lets the other firewall read a few numbers. To end it, choose **Stop** on the firewall that is watched.

**The same settings on several firewalls.** Set them once, on one firewall:

1. On that firewall, open **Other firewalls**, tick under **Settings for other firewalls** what it gives, and apply. Whoever has its code can then read these settings too.
2. On each of the others, add that firewall as above. Then choose it under **Settings from another firewall**, tick what to take over, and apply.

A change on the first one arrives within a minute. It replaces what the others had there, and **History** shows it. What can be shared: what ad blocking blocks, encrypted DNS, your own names, and whom to contact on the page for blocked sites. Networks, devices, rules and addresses always stay as they are. Ad blocking and the page for blocked sites must be turned on in each place first.

### Intrusion prevention

It compares the traffic with a public list of known attacks and malware. It needs about 500 MB of memory, so give the machine 1.5 GB or more. Choose the networks, start with **Only tell me**, and look after a week what it found. **Ignore** turns off a rule that is wrong for you.
Then choose **Block serious threats**. It reads what is not encrypted, the names that devices look up, and who talks to whom.

### Network services

- **Sign-in page for guests**: visitors see your page first, and press a button or type a code. Make a code for each visitor or event, with an end and a number of devices. The list shows who is signed in. Do not choose the network that you use yourself.
- **Name on the internet (dynamic DNS)**, **Time server**, and **Find printers, TVs and speakers in other networks**.

### Being told, and backups

- **Notifications** (Alerts): by email, Telegram, Pushover or a web address, when the internet is gone, a new device is there, the machine is too hot, or intrusion prevention found something serious. **Send a test** sends one now.
- **Send the log to another machine** (Alerts): syslog, for example to a NAS.
- **Automatic backups** (Backup): after every change, encrypted with a passphrase, to a WebDAV folder or by email. Keep the passphrase somewhere else. Without it, nobody can read the files. **Restore a backup** reads them.
- **Users**: a login can end on a day, for example for a contractor.

- **Send records of connections to another machine** (page Alerts): for programs such as ntopng or Elastiflow, as NetFlow 9 or IPFIX. The other machine learns who talked to whom, when, and how much, for the networks you choose. On a pair of firewalls, a connection counts from when the records first see it, not from when it began.
- **Passwords on another server** (page Users): a RADIUS server, such as Windows NPS or FreeRADIUS, or a directory with LDAP, such as a Windows domain or OpenLDAP, checks the password of the users you choose. Their role, their last day and the code from the phone stay on this firewall.
  For RADIUS, enter this firewall there as a client, with the same secret. For LDAP, enter the name of the server as it stands in its certificate, how an account is written there (for Windows `{user}@office.lan` with your own domain), and the certificate of your own authority.
  Keep at least one admin with a password on this firewall. If the server is off, the others cannot sign in.

### Objects, DHCP and DNS, and the terminal

- **Address lists** (Objects): a list from the internet, updated every day, for use in rules. **1:1 NAT** and **Port forwards also work from inside** are on the page NAT.
- **Your own names** and **Check signed answers (DNSSEC)** are on the page DHCP and DNS.
- In the terminal: `capture eth2 443` shows packets, `connections` the open connections, and `reach google.com 443` whether a port answers.
- **Speed inside your network**: start `iperf3 -s` on a device, then type `iperf` and its address in the terminal, for example `iperf 192.168.50.10`.

## The menu

The icon bar on the left has the pages for every day: Dashboard, Devices, Activity, Blocked, Log and Alerts, and at the bottom Settings and Terminal. Point at an icon to see its name. **Settings** opens all other pages in three groups:

- **Connection:** Network, DHCP and DNS, Network services, VPN
- **Security:** Rules, NAT, Objects, Templates, Ad blocking, Countries, Intrusion prevention
- **System:** Users, Backup, Updates, History, Other firewalls

There are no scroll bars. Lists and pages still scroll with the wheel, the keyboard or a finger; a soft edge shows that there is more.

## Search

The search field is at the top. While you type, it suggests pages and settings, and also what is yours: devices by name, IP or hardware
address, rules, groups, VLANs, VPN users and everything else with a name. It knows other words too: "whitelist" finds **Allowed sites**. Choose a
suggestion, and the page opens at that place, with a frame around it. "add rule" or "add vlan" opens the form for a new one.

![Suggestions while typing, with sample data](images/search.png)

On the keyboard: **/** or Ctrl+K goes to the search, the arrow keys choose, Enter opens, Esc closes it. The search runs in your
browser; what you type is not sent anywhere.

## Dashboard

The first page shows the firewall at a glance: its internet address, the speed at this moment, how fast well-known sites answer, and a
**speed test**. The graph shows traffic, response time, packet loss or open connections over an hour, a day, a week or a month. The bar below it is
red where the internet was gone. The firewall keeps these figures for 35 days, on its own disk.

Next to the graph's totals you see in percent how long the internet worked. If you have a backup connection, the page says which one is used.

Below are the devices that are online, the kinds of devices, the latest alerts, what was blocked, and, if **Activity** is on, which devices, apps and sites use the most data.

## Devices

**Devices** lists everything the firewall has seen in your networks, with a picture of what it is: a Windows PC, a Mac, an iPhone, a TV and so on. The picture
is a guess, from the name of the device, its maker, and what it says when it asks for an address. If **Activity** is on, you also see its speed at this moment and its
data in the last 24 hours. The labels on the right show what is set for it.

**Map**, at the top right, shows the same as a picture: the internet ports, the firewall, every network with its devices, and the places and people that are connected by VPN.

Choose a device to open its panel. It shows every setting that counts for this device, where it comes from (the device itself, a group, or its network), and next to it
the button that changes it or takes it back: block, fixed IP address, Friction Mode, speed limit, network template, ad blocking, allowed sites and groups.
**Name and picture** gives it a name of your own, and another picture if the guess is wrong.

A device has one entry for Friction Mode and one for a speed limit. To change it, change that entry.

## Network templates

A network template (page **Templates**) holds in one place what a network, a group or a device may do:

- which apps and sites are blocked, or the other way round: only the ones you choose work,
- lists such as ads, adult sites or gambling, and safe search,
- whether VPN apps on the devices work, are blocked, or reach only the servers you enter,
- whether their traffic goes through a VPN service (see VPN),
- the speed.

Start from an example such as **Kids** or **Guests**, or from an empty one. Give it to networks, groups and devices in the template itself, on the panel of a device, or next to a
group on **Objects**. If several match, the one of the device itself counts, then the one of its group, then the one of its network. A template with rules about apps, sites, lists
or VPNs replaces the settings of the page Ad blocking for its devices.

The devices must use DNS from this firewall, so DNS must be on for their network. Apps and sites are recognized by their names: a device that uses the address of a server
directly gets around that. The well-known VPN services and protocols are blocked, but a VPN that looks like a normal website can still get through. "Only these sites" needs some patience, because many sites
use further names. The page **Blocked** shows them, with a button that adds them to the template.

## Alerts and decoys

**Alerts** shows, for 30 days: the internet or one of two connections gone or back, a device that was never here before, a network that has no free addresses left,
and who touched a decoy. The page shows them; the firewall sends no email or phone message.

A **decoy** is an address in your network where nothing is. No honest device has a reason to connect to it, so whoever does is looking around, for example a
computer with malware. Choose a free address that is not in the DHCP range, for example 192.168.60.250.

## Groups of devices

On **Objects**, a group puts devices together, for example kids or cameras. Choose the members from the list of devices on your network, or type an
address, a network or a range. You can also open a device on **Devices** and choose **Add to a group**. A group works in rules, for isolating, for
allowed sites and for devices without the ad filter. A hardware (MAC) address in a group works for the source of a rule, not for the destination.
Friction Mode takes groups and hardware addresses too. Fixed addresses are for single devices.

## Countries

On **Countries** you can block all traffic from or to countries that you choose, and show the country next to each address in the log.
Your own rules cannot allow an address that is blocked this way. The list comes from DB-IP and is updated every month. An address can be listed under the wrong country,
and an attacker can use a server in another one, so this keeps out noise, not a determined person.

## Block ads and trackers

1. The network needs DNS from the firewall. That is on if it has DHCP on the page **DHCP and DNS**.
2. On **Ad blocking**, turn on the network and apply. Every device in it is covered at once, with nothing to install.
3. If a site or app breaks, look under **Last blocked** and choose **Allow** next to the name it needed. You then choose who may open it: only
   some devices or groups, or every device.

**Allowed sites** lists every exception: the site, for whom it is, and what blocks it without the exception. **Change** opens the choice again,
and **Block again** ends the exception. A device can need a few minutes and a new browser window to notice. An exception opens that one name and
everything under it, for example www.tiktok.com. The other names that the app uses stay blocked.

A device can be chosen by its IP address or by its hardware (MAC) address. An IP address from DHCP can go to another device later, so give the device
a fixed address, or use the hardware address. Phones can invent a new hardware address for each network; the owner can turn that off for yours.
There can be 10 different mixes of allowed sites, because each one is a filter of its own in memory. Devices in one group share one.

**Block apps** on the same page stops an app, such as YouTube or TikTok, for the same networks. An app that is open can go on for a few minutes.

**Safe search** on the same page makes Google, Bing, DuckDuckGo and Brave Search leave out adult results, and turns on the Restricted Mode of YouTube, for the same
networks. The firewall gives the devices the address of the strict servers that these companies offer for schools and families, so the settings of a browser
cannot turn it off. Other search engines are not covered; block them under **Always blocked** if you need to. **Devices without the filter** are left out, for example those of the parents.

The lists update themselves every day. A device that asks another DNS server gets its answers from the firewall too, and well-known encrypted DNS
services are refused, so that the browser goes back to the normal way. A device with a VPN of its own goes around the filter.

YouTube, Facebook and Instagram send ads from the same servers as their videos and posts. No firewall can block those by name. For a Windows PC,
the page has a file that installs the free blocker uBlock Origin Lite in Chrome and Edge, and one that removes it. It does not work in the apps on phones and TVs.

## Encrypted DNS

Normally your internet provider can read which names your devices look up. On **DHCP and DNS**, under **Where the firewall looks up names**, choose Cloudflare,
Quad9 or Google, and the firewall asks that company over an encrypted connection. It replaces the DNS servers that you typed. The provider still sees which servers your devices
connect to, and often their names. It covers the networks with DNS from the firewall, and not the lookups of the firewall machine itself, for example for its updates.
When you apply it, the firewall asks for a name as a test, and goes back if no answer comes, for example because TCP port 853 is blocked. If the encrypted way fails later,
names are not looked up at all until it works again or you turn it off here: the firewall never goes back to the open way by itself.

## Activity of devices

On **Activity**, an admin can turn on, for each network, a record of which sites each device uses, when, and how much data. It is off until you turn it on. If a network is missing, the page says so and offers to record it too.
Tell the people who use the network; in many places you must. Records are deleted after 1, 7 or 30 days, as you choose, and only admins see them.

- It shows sites, not pages, searches or messages, because those are encrypted. Apps are guessed from the sites they use.
- "Not known" is traffic to a server whose name the device did not ask the firewall for, for example through a VPN of its own.
- The firewall counts traffic with the internet, not between your own networks.

## What was blocked, and a page that says so

On **Blocked**, an admin can turn on records of what the firewall blocked for the devices inside: when, which device, which site or
address, and why. The reason is a link to the rule, list or country behind it. Search, choose a period, or export the list. The records
are off until you turn them on, and are deleted after 1, 7 or 30 days. Tell the people who use your networks. For https, the firewall
sees the name of a site, not the full address of the page. If it does not know the name, it shows the IP address.

**Show a page for blocked sites** answers the browser with "This site is blocked" and the contact that you enter, instead of "can't reach
this page". It works for http, and for https sites where the browser tries http by itself. Sites that insist on https, such as YouTube
and Facebook, still show an error. So do most apps. Blocked ads just stay away.

**Show it for https sites too** needs a certificate from this firewall on every device. Install it only on your own devices. Whoever
steals its key from the firewall could imitate any site for them. A device without it shows a security warning instead of the page.
To make a new certificate, run `sudo rm /var/lib/fwcore-page/ca.pem` and `sudo systemctl restart fwcore-page`, and install it again.

## VPN

1. On **VPN**, choose **Set up the VPN**. The internet address is the one that phones and laptops use to find your firewall. If it changes often, use a name from a dynamic DNS service.
   If the firewall is behind another router, forward UDP port 51820 on that router.
2. **Add user group**, for example `family`, and tick what its users may reach: networks, single devices such as one server, and the internet through this firewall. You can limit it to some services. No rule or NAT is needed for this.
3. **Add user**: the name of the person, their user groups, and a label for the first key, such as `phone`. The page then shows a code to scan with the WireGuard app, and a file for a computer. Give it only to that person.
   It is shown once and works like a password.
4. **Review and apply**, then connect.

The page shows these as **Next steps**, says which are done, and has a button for each one that is missing.

**Example: one user on a Windows laptop.** This is how the first user was set up on the lab machine.

1. **VPN**, **Set up the VPN**. Check the internet address, leave the port 51820 and the address 10.8.0.1/24, and choose **Save to draft**.
2. **Add a user group**: name `home-users`, tick **LAN**, **Save to draft**.
3. **Review and apply**, **Apply**. The VPN now runs, and nobody can connect yet.
4. **Add a user**: name `darshana`, tick `home-users`, label `laptop`, **Add and make the key**.
5. **Download file**, then **Done**. The file is shown only this once.
6. **Review and apply**, **Apply**. The key works from now on.
7. On the laptop, in the WireGuard app: **Import tunnel(s) from file**, choose `darshana-laptop.conf`, **Activate**.
8. The page VPN shows the user as **Connected**.

For the next person, only steps 4 to 8 are needed.

**Users and keys.** A key belongs to one user and works on one device at a time, because WireGuard has no user names or passwords. A person with a phone and a laptop gets two keys: choose **Add key** next to the user.
Every key carries the name of its user, so you see who is connected and when each key was last used.

- Somebody leaves for a while: **Turn off** next to the user. All their keys stop when you apply.
- A phone or laptop is lost: delete its key. The other keys of the user stay.
- Somebody leaves for good: delete the user. Their keys go too.

**User groups.** A user in several groups reaches what any of them allows. A user without a group connects but reaches nothing. Rules on the page **Rules** count first, so a block rule there wins over a group,
and a rule that lets the whole zone VPN in counts for every user, whatever their group says. The page points at such a rule. Users and user groups can also be named in rules, network templates, speed limits and address groups.
Taking a user out of a group counts for new connections; tick **End open connections** when you apply to cut open ones too.

On Ubuntu 26.04, a change to the VPN or its users interrupts everyone who is connected, for up to about half a minute. The app connects again by itself. On 24.04 the others stay connected.

Keys from before version 1.3.0~rc11 have no user and keep working through your rules. Choose **Edit** next to a key to give it to a user.

Next to the title, and as a dot in the menu, the page shows the state: green **Live** or **Ready**, yellow while something is not applied or only reachable nearby, and red when nobody can get in yet. While users are connected, it shows how many, with a small link to each key.
WireGuard does not say goodbye, so after somebody disconnects, it takes about a minute until the page shows it.

### Send traffic through a VPN service

1. At a service that offers WireGuard, such as Proton VPN or Mullvad, make a WireGuard file and download it.
2. On **VPN**, choose **Add a VPN service** and select the file.
3. In a network template, choose it under **Send their internet traffic through**, and apply. The page VPN then shows **Connected**.

If the service does not answer, the internet of these devices stops, so nothing goes around it. The names of sites are still looked up through your normal connection. Turn on
encrypted DNS to hide them from your internet provider. The private key stays on the firewall and is not in a backup, so keep the file.

## Users

On **Users**, an admin adds people and gives each a role:

| Role | May |
| --- | --- |
| Admin | do everything |
| Operator | change the firewall, but not the users |
| Auditor | see everything except the users, and change nothing |

**Add user** shows a link that works once, for 24 hours. Send it privately. The person chooses their own password and connects their own phone.
You cannot change your own role or delete yourself, so one admin always remains.

## Light or dark

The round button at the top right switches the pages between **Light** and **Dark**. **System** follows the setting of your computer or phone. Each browser remembers its own choice, so it does not change the pages for other users.

## Terminal

**Terminal** has a small set of commands to look at the network and the firewall, such as `ping google.com`, `trace google.com`, `lookup google.com`, `interfaces` and `log 50`. `help` lists them all.
It is not a full command line. The few commands that can interrupt something, such as `restart dns` or `reboot`, need the role Admin, your password and phone code again (they
then stay open for 5 minutes), and a yes each time. The history shows who used them.

For the full command line of the machine, open Cockpit (`https://` and the address of the firewall, port 9090) or connect with SSH, sign in with the account of the machine, and type `sudo -i`. The web login of the firewall does not work there, on purpose. Nothing that you do there is undone by itself.

Under **Colors**, choose a ready set, such as Green and white or Windows CMD, or your own colors for the background, the text and the commands. Your browser remembers them.

## History, log and backup

- **History** lists every version. **What changed** compares two of them, **Bring back** returns to one, with the same check as any change.
- **Log** shows blocked traffic, and allowed traffic of rules with "Write matches to the log". The country is shown if you turned that on under **Countries**. Every word in the search must match, for example `192.168.50.20 443`.
  **Include older entries** goes back before the last restart. **Export** saves what you see as a file for a spreadsheet.
- **Backup** saves all settings in one file. Make one before every update, and keep it somewhere else. It holds no logins and no private keys.

## Updates

The page **Updates** has two parts. Only admins can install.

- **The firewall itself:** when there is a new version in this project on GitHub, the page shows it with **Install**, and the firewall downloads and installs it. Nothing is installed without your click.
  Without the internet, choose the file `fwcore-VERSION.tar.gz` instead, the same one as for a new machine. Because a new version can change everything on the machine, it asks for your password and phone code again.
  The rules stay active during the installation, and everyone must sign in again. If the page of the new version does not answer, the version before it comes back by itself. To go back later, use the page **History**.
- **The operating system:** the packages of Ubuntu or Debian, and the programs that the firewall uses. **Install all** removes nothing and keeps settings files that somebody changed. There is no way back to older packages.
  Restart the machine afterwards; the page reminds you.

The page looks for both when an admin opens it, at most once a day, or with **Check for updates**. It asks GitHub over an encrypted connection and compares the checksum of the file with the one in the project.
The files are not signed yet, so the firewall trusts whoever can change this project on GitHub. Protect that account with a passkey or a phone code.

## Restart or shut down

The power button at the top right is for admins. It restarts the whole machine, or shuts it down, with the operating system. After a shutdown, somebody must press the power button of the machine or start the virtual machine; the page cannot do that.
While a change still waits for its confirm, or an update is running, the firewall refuses.

## When something is wrong

| What you see | What to do |
| --- | --- |
| The page does not load after a change | Wait 90 seconds. The previous rules come back. |
| It still does not load | On the console: `sudo fwctl status`, then `sudo fwctl recover` to load the last confirmed version. |
| You confirmed a change that locks you out | On the console: `sudo fwctl restore`. Then open the link it prints, or use the last resort below. |
| Last resort | On the console: `sudo fwctl recover --disable`. This removes all rules and stops routing. **The machine is then unprotected.** Bring back a good version from History. |
| "Too many failed logins" | Wait 15 minutes, or on the console: `sudo fwctl unlock`. If it says "from" and an address: `sudo systemctl restart fwcore-web`. |
| A name on the internet for a device inside gives no address | On purpose: such answers can be used to attack devices inside (DNS rebinding). Enter the DNS server that knows the name as your own DNS server, or reserve the address, and use the name with `.lan`. |
| Lost phone or password | Another admin makes a **New login link** for you. If there is none, on the console: `sudo fwctl setup-code`. It makes a new admin, or replaces your login if you enter your own name. |
| A device has no internet | Look in the **Log** for its address. "No rule allows it" means step 4 is missing. If nothing is listed, check its address and gateway. |
| One site or app stopped working | Look on **Ad blocking**, under **Last blocked**, and choose **Allow**. To undo it, choose **Block again** under **Allowed sites**. |
| A site abroad does not open | Look in the **Log** for a blocked country, and take that country off the page **Countries**. |
| The upload is very slow or fails, the download is fine, and the firewall is a Hyper-V machine | Hyper-V can lose the packets that it cuts from large blocks. From version 1.3.0~rc2 on, the firewall turns that off on internet ports by itself, within a minute after a start. To check it in Ubuntu: `ethtool -k eth0 \| grep tcp-seg`, with the name of your internet port, shows `off`. On an older version: `sudo ethtool -K eth0 tso off`, which counts until the next restart. |
| A VPN device does not connect | Check the internet address on the VPN page. The page warns when it has moved. |

What the services did: `journalctl -u fwcore-helper -u fwcore-web -u fwcore-dns -u fwcore-filter -u fwcore-page -u fwcore-secure-dns -u fwcore-vlans -u fwcore-monitor -u fwcore-boot`.
What is in use: `sudo fwctl show`, or `sudo fwctl show devices`, `dns_filter`, `dashboard` or `activity`.

## VLANs for devices

**The firewall moves the device itself.** This needs nothing on the switch, the WiFi or a virtual machine, and works with simple switches. The device gets an address, the rules, the limits and the filter of the VLAN, and until it is
there it reaches nothing. Two limits: devices on the same cable or the same simple switch still reach each other directly, because that traffic never comes to the firewall, and all of them hear announcements of the VLAN. And the
device must send without a VLAN number. If a virtual switch gives it one already, take that away there once.

**The switch or access point puts it there.** Managed switches and access points can ask a server for the VLAN of each device (RADIUS with MAC authentication). This firewall can be that server. Then the devices are really apart, also
on one cable.

1. Network, **Add switch or access point**: a name and its IP address. Apply.
2. **Set up** shows the server, the port (1812) and the shared secret. Enter them there as a RADIUS server for authentication.
3. Turn on there: MAC authentication for the WiFi network or the ports, and VLANs from RADIUS. The cable to the firewall must carry the VLANs as tagged.
4. Choose the VLAN of a device. With a switch in the list, the page asks who puts the device there.
5. The status shows when the switch asked last, or what is wrong, such as a different secret.

Try it with one port or one WiFi network first. If the firewall is off, such a switch lets no new device in, unless you set up a fallback there. Restoring a backup on another machine gives new secrets.

In both ways the hardware address decides, and a device can fake it. So this keeps devices in order, but it does not stop an attacker who knows the address of another device. Phones use a different hardware address for each WiFi network;
turn "private address" off for your network if a phone keeps changing it.

## What it does not do

- Devices on the same network talk to each other directly. No firewall between networks can stop that, so put devices you do not trust in a VLAN of their own.
- It does not manage WiFi. Your access point does that.
- It looks at addresses, ports and the names that devices look up, not at the content of web pages.
