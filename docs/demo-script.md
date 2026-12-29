# Demo script

About four minutes. You need the lab from [smoke-tests.md](smoke-tests.md) with the client online through the
firewall. Show the firewall page and the client side by side.

| Time | Show | Say |
| --- | --- | --- |
| 0:00 | Overview, the "Who can reach what" table | Everything is blocked until a rule allows it. Here only the LAN may reach the internet |
| 0:30 | Rules, then Review and apply with the generated nftables rules open | The page writes normal nftables rules, and I can read them before I apply them |
| 1:00 | Start a large download on the client. Log, Isolate, Apply, Keep these rules | One click cuts off a suspicious device, and the running download stops too |
| 1:50 | Templates, delete the isolated device, apply, keep | Removing it removes exactly what it added |
| 2:15 | Change the zone of the MGMT adapter to DMZ and apply | I just locked myself out on purpose |
| 2:30 | The countdown and "The firewall does not answer". Cut the waiting time from the video | Nobody confirmed, so the old rules come back after 90 seconds |
| 3:10 | History | Every login, change and rollback is recorded |
| 3:30 | Architecture diagram | The web page runs without root rights. A small helper checks and applies every change |
