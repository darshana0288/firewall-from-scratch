# Admin guide

This guide goes from a fresh Ubuntu machine to a working network, and then covers daily use and trouble.

## Before you start

- A machine only for this job, with Ubuntu Server 24.04 or 26.04 and at least two network ports: one to the internet, one to your devices.
- A keyboard and screen on it, or the console of your virtual machine. You need that if you ever lock yourself out.
- An authenticator app on your phone, such as Google Authenticator or Microsoft Authenticator.

## 1. Install and sign in

    sudo apt install ./fwcore_1.0.0~rc2_all.deb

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

On **Overview**, under **Interfaces**, choose a zone for each port, and give the inside ports a fixed address such as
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

Everything that no rule allows is blocked. The first rule that matches decides, so put exceptions above the general rule.

## 5. Addresses and names for your devices

On **DHCP and DNS**, choose **Change** next to an inside port and turn on DHCP. Devices then get an address, and use the firewall for name
lookups. **Always this address** next to a device reserves its address, which you need for rules about that device.

## More networks

- **VLANs** (Overview): several separate networks on one cable. Your switch or access point must use the same numbers.
- **Static routes** (Overview): only if another router inside leads to more networks.
- **Guest network** (Templates): internet only, no access to your other zones.
- **Isolate a device** (Templates, or the Log): cuts one device off at once, also its open connections. It can still reach devices on its own network.
- **Port forwards** (NAT): let people on the internet reach one port of one server. Put that server in the DMZ.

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
| A VPN device does not connect | Check the internet address on the VPN page. The page warns when it has moved. |

What the services did: `journalctl -u fwcore-helper -u fwcore-web -u fwcore-dns -u fwcore-boot`.

## What it does not do

- Devices on the same network talk to each other directly. No firewall between networks can stop that, so put devices you do not trust in a VLAN of their own.
- IPv6 is blocked, not filtered.
- It looks at addresses and ports, not at the content of web pages.
