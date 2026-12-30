# Security design and threat model

## What is protected

The rules on the machine, the admin login, and access from one zone to another.

## Threats and answers

| Threat | Answer | What remains |
| --- | --- | --- |
| Guessing the login | Argon2id password, single-use phone codes, 15-minute lock after 5 failures | Someone on LAN or MGMT can lock the admin out on purpose. `sudo fwctl unlock` ends it. |
| Another website sends changes through the admin's browser | Origin check, separate token per session, `SameSite=Strict` cookie, JSON only | None known |
| Script injected through a name | Names have a narrow pattern, the page never builds HTML from text, strict Content-Security-Policy | None known |
| Text smuggled into the ruleset | Every value is parsed to a number or checked against a pattern before it is compiled | None known |
| The web app is taken over | It has no root rights and reaches the helper only through a fixed list of requests | The attacker can change and confirm rules while the machine runs. They cannot edit the audit log, but can add false login entries to it. |
| A bad rule locks the admin out | Automatic rollback in the privileged service | None, as long as nobody confirms it |
| Another firewall on the machine drops allowed traffic | Detected and shown as a warning, never changed | The admin has to resolve it |
| Reading the traffic to the page | TLS 1.2 or newer | The certificate is self-signed. Check it on the first visit, or replace `cert.pem` and `key.pem` in `/var/lib/fwcore-web`. |

## Limits by design

- Devices on the same network talk directly. Isolation cannot stop that.
- The helper may write to `/etc/systemd/network`, to set port addresses. It writes only `05-fwcore-*.network` files, from checked values. In `/etc/fwcore` it writes the settings for DHCP and DNS.
- A VLAN separates devices only if the switch assigns the numbers. On a port that accepts tagged traffic from devices, a device can choose its VLAN.
- Who holds the settings file of a VPN device is that device. Delete the device on the page if a phone or laptop is lost. A device can also be added with a key it made itself, and then its private key never leaves it.
- A backup does not hold the private key of the VPN. After a restore on a new machine, every VPN device needs new settings.
- WireGuard does not answer strangers, so its open port shows nothing to a port scan.
- DHCP trusts what a device says about itself. A device can copy the hardware address of another one and so get its reserved address.
- A device chooses its own name in the list of devices, except `wpad`, which browsers use to find a proxy. Do not rely on names.
- Name lookups to the internet are not encrypted.
- A device is known by its IP address. If it changes the address, isolation no longer applies.
- IPv6 is blocked, not filtered.
- Someone with root on the machine, or access to its disk, controls the firewall.
- A backup holds no login, phone secret or private key, but it does show your network layout. Keep it private.
