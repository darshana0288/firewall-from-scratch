# Admin guide

This guide goes from a fresh Ubuntu machine to a working network, and then covers daily use and trouble.

## Before you start

- A machine only for this job, with Ubuntu Server 24.04 or 26.04 and at least two network ports: one to the internet, one to your devices.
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

## 3. Apply, and keep

Changes collect in a draft until you choose **Review and apply**. The page then shows what changes and the exact rules.

After you apply, you have 90 seconds to press **Keep the new rules**. If you do nothing, or the page no longer loads, the previous
rules come back by themselves. So the way to undo a mistake is to wait.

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

- **VLANs** (Network): several separate networks on one cable. Your switch or access point must use the same numbers.
- **Static routes** (Network): only if another router inside leads to more networks.
- **Guest network** (Templates): internet only, no access to your other zones.
- **Isolate a device** (Templates, or the Log): cuts one device off at once, also its open connections. It can still reach devices on its own network.
- **Friction Mode** (Templates): makes the connection of one device drop again and again, also only at set times. For devices that you are responsible for, such as a child's tablet at bedtime.
- **Port forwards** (NAT): let people on the internet reach one port of one server. Put that server in the DMZ.

## Dashboard

The first page shows the firewall at a glance: its internet address, the speed at this moment, how fast well-known sites answer, and a
**speed test**. The graph shows traffic, response time, packet loss or open connections over an hour, a day, a week or a month. The bar below it is
red where the internet was gone. The firewall keeps these figures for 35 days, on its own disk.

Below are the devices that are online, what was blocked, and, if **Activity** is on, which devices, apps and sites use the most data.

## Block ads and trackers

1. The network needs DNS from the firewall. That is on if it has DHCP on the page **DHCP and DNS**.
2. On **Ad blocking**, turn on the network and apply. Every device in it is covered at once, with nothing to install.
3. If a site or app breaks, look under **Last blocked** and choose **Allow** next to the name it needed.

The lists update themselves every day. A device that asks another DNS server gets its answers from the firewall too, and well-known encrypted DNS
services are refused, so that the browser goes back to the normal way. A device with a VPN of its own goes around the filter.

YouTube, Facebook and Instagram send ads from the same servers as their videos and posts. No firewall can block those by name. For a Windows PC,
the page has a file that installs the free blocker uBlock Origin Lite in Chrome and Edge, and one that removes it. It does not work in the apps on phones and TVs.

## Activity of devices

On **Activity**, an admin can turn on, for each network, a record of which sites each device uses, when, and how much data. It is off until you turn it on.
Tell the people who use the network; in many places you must. Records are deleted after 1, 7 or 30 days, as you choose, and only admins see them.

- It shows sites, not pages, searches or messages, because those are encrypted. Apps are guessed from the sites they use.
- "Not known" is traffic to a server whose name the device did not ask the firewall for, for example through a VPN of its own.
- The firewall counts traffic with the internet, not between your own networks.

## VPN

1. On **VPN**, choose **Set up the VPN**. The internet address is the one that phones and laptops use to find your firewall. If it changes often, use a name from a dynamic DNS service.
   If the firewall is behind another router, forward UDP port 51820 on that router.
2. **Add device**, then open the settings in the WireGuard app: scan the code with a phone, or import the file on a laptop. It is shown only once and works like a key.
3. Add a rule from VPN to LAN. Without one, a device connects but reaches nothing.

If a phone or laptop is lost, delete the device on this page and apply.

## Users

On **Users**, an admin adds people and gives each a role:

| Role | May |
| --- | --- |
| Admin | do everything |
| Operator | change the firewall, but not the users |
| Auditor | see everything except the users, and change nothing |

**Add user** shows a link that works once, for 24 hours. Send it privately. The person chooses their own password and connects their own phone.
You cannot change your own role or delete yourself, so one admin always remains.

## History, log and backup

- **History** lists every version. **What changed** compares two of them, **Bring back** returns to one, with the same 90 seconds.
- **Log** shows blocked traffic, and allowed traffic of rules with "Write matches to the log". Every word in the search must match, for example `192.168.50.20 443`.
  **Include older entries** goes back before the last restart. **Export** saves what you see as a file for a spreadsheet.
- **Backup** saves all settings in one file. Make one before every update, and keep it somewhere else. It holds no logins and no private keys.

## When something is wrong

| What you see | What to do |
| --- | --- |
| The page does not load after a change | Wait 90 seconds. The previous rules come back. |
| It still does not load | On the console: `sudo fwctl status`, then `sudo fwctl recover` to load the last confirmed version. |
| You confirmed a change that locks you out | On the console: `sudo fwctl restore`. Then open the link it prints, or use the last resort below. |
| Last resort | On the console: `sudo fwctl recover --disable`. This removes all rules and stops routing. **The machine is then unprotected.** Bring back a good version from History. |
| "Too many failed logins" | Wait 15 minutes, or on the console: `sudo fwctl unlock`. |
| Lost phone or password | Another admin makes a **New login link** for you. If there is none, on the console: `sudo fwctl setup-code`. It makes a new admin, or replaces your login if you enter your own name. |
| A device has no internet | Look in the **Log** for its address. "No rule allows it" means step 4 is missing. If nothing is listed, check its address and gateway. |
| One site or app stopped working | Look on **Ad blocking**, under **Last blocked**, and choose **Allow**. |
| A VPN device does not connect | Check the internet address on the VPN page. The page warns when it has moved. |

What the services did: `journalctl -u fwcore-helper -u fwcore-web -u fwcore-dns -u fwcore-filter -u fwcore-monitor -u fwcore-boot`.
What is in use: `sudo fwctl show`, or `sudo fwctl show devices`, `dns_filter`, `dashboard` or `activity`.

## What it does not do

- Devices on the same network talk to each other directly. No firewall between networks can stop that, so put devices you do not trust in a VLAN of their own.
- IPv6 is blocked, not filtered.
- It looks at addresses, ports and the names that devices look up, not at the content of web pages.
