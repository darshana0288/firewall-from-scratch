# Smoke tests on Hyper-V

For the final check on real virtual machines. You need the firewall VM with WAN, MGMT and LAN adapters, one small
client VM on the LAN switch, and a Hyper-V checkpoint taken before you start.

| # | Do this | Expect |
| --- | --- | --- |
| 1 | Run `sudo sh vm-test.sh` on the firewall | Two times `OK`, then `VM network unchanged` |
| 2 | Open `https://<MGMT address>` and sign in | The overview, with "IPv6: blocked" |
| 3 | Without rules, open a website on the client | It does not load. The log lists the client as blocked |
| 4 | Add an outbound translation and an allow rule from LAN to WAN, apply | The website loads |
| 5 | Remove port 443 from the open ports and apply | Refused with an explanation |
| 6 | Change the zone of the MGMT adapter to DMZ and apply | The page stops answering, and comes back within 90 seconds |
| 7 | Start a large download on the client, then isolate the client and apply | The download stops at once |
| 8 | Delete the isolated device, apply | The client is online again |
| 9 | Download a backup, delete a rule, apply, then restore the backup | The rule is back |
| 10 | Set a fixed address for the LAN port on the page, apply | The client is online. `networkctl status` on the firewall shows our file |
| 11 | Change the address of the MGMT port and apply. Do not open the new address | The old address answers again within 90 seconds |
| 12 | On "DHCP and DNS", turn on both for the LAN port, apply. Set the client to automatic addresses | The client is in the list of devices and online |
| 13 | Add a VLAN to the LAN port with a zone, an address and DHCP, apply. Put the client in that VLAN on the virtual switch | The client gets an address of the VLAN. It reaches another zone only if a rule allows it |
| 14 | On the VPN page, set up the VPN, add a user group that reaches the LAN and a user with a key, apply. Import the file on a computer on the internet side | The user shows "Connected". It reaches the LAN, and nothing else |
| 15 | On the Users page, add a user as Auditor and open the link in a private browser window | The user signs in with their own password and phone code, sees all pages except Backup and Users, and finds nothing to change |
| 16 | On the History page, open "What changed" for the newest version, then bring back the one before | It lists exactly what you changed. After "Bring back", the old settings are in use |
| 17 | On the Log page, search for the address of the client and export | The file holds the same lines as the page |
| 18 | Restart the firewall VM | The confirmed version is active before the network starts |
| 19 | On Templates, make a network template that blocks one app and sets a speed, give it to the client, apply | The app stops, and a speed test on the client shows about that speed |
| 20 | On Devices, open the client and take the template away, apply. Then choose "Undo this change" | Without it the app works. After the undo it is blocked again |
| 21 | On Terminal, run `ping google.com`, then `rules` | The first one answers. The second one asks for your password, a phone code and a yes |
| 22 | Run a speed test on the client, in both directions | Both work. If only the upload fails, see "The upload is very slow" in the admin guide |
| 23 | On Devices, open a client that sends without a VLAN number, choose a VLAN, apply, and renew its address (Windows: `ipconfig /release`, then `ipconfig /renew`) | It has an address of the VLAN and follows its rules. After "Take out" and another renewal it is back |
