# Install the firewall on a new machine

From an empty computer to a working firewall, step by step. Allow about an hour. It also works in a virtual machine.

If the machine already runs Ubuntu Server 24.04 or 26.04, or Debian 13, start at [step 3](#3-connect-your-computer-to-the-lan-port).
If you want Debian on an empty computer, read [With Debian 13](#with-debian-13-instead) in place of step 2.

## 1. What you need

| | |
| --- | --- |
| A computer only for the firewall | 64-bit Intel or AMD. 2 processor cores, 2 GB of memory and 16 GB of disk are enough. Everything on its disk is erased. |
| Two network ports | One to the internet (WAN), one to your devices (LAN). Two USB sticks with a network port are slower but fine for a try. |
| A keyboard and a screen | For the installation, and later if you lock yourself out. For a virtual machine, its console window. |
| A USB stick, 8 GB or more | For Ubuntu or Debian. Everything on it is erased. |
| A phone with an authenticator app | Google Authenticator or Microsoft Authenticator, for signing in. |
| A second computer | To open the web page of the firewall. |
| A switch or a WiFi access point | Behind the firewall, for more than one device. Your old WiFi router works if it has a mode called "access point" or "bridge". |

**Check these first. The firewall does not have them:**

- **WiFi of its own.** You need an access point.
- **ARM machines** such as a Raspberry Pi. The package has no parts that are only for Intel or AMD, but nobody has tried it there.

Keep your old router until everything works. To go back, plug its cables in again.

## 2. Install Ubuntu Server

1. On another computer, download **Ubuntu Server 24.04 LTS** from <https://ubuntu.com/download/server>. Take the server version, not the desktop version.
2. Write it to the USB stick with [balenaEtcher](https://etcher.balena.io) or [Rufus](https://rufus.ie).
3. Connect the cables: the WAN port of the new machine to your present router, and nothing in the LAN port yet. The installation needs the internet.
4. Start the machine from the stick. The key for the start menu is often F12, F11, F10 or Esc.
5. Go through the installer. Keep what it suggests, except:

   | Screen | What to choose |
   | --- | --- |
   | Network configuration | The port with an address, such as `192.168.1.57`, is your **WAN port**. Leave it on automatic. The other one is your **LAN port**: see below. **Write down both names**, for example `enp1s0` and `enp2s0`. |
   | Storage | Use an entire disk |
   | Profile | A user name and a strong password. You need them on the console. |
   | SSH | Tick **Install OpenSSH server** |
   | Featured snaps | None. Do not add Docker or other servers to this machine. |

   For the **LAN port**, choose it, then **Edit IPv4**, **Manual**, and enter:

   | Field | Value |
   | --- | --- |
   | Subnet | `192.168.50.0/24` |
   | Address | `192.168.50.1` |
   | Gateway, name servers, search domains | leave empty |

   If your present network already uses 192.168.50, take another one, such as `192.168.60.0/24` and `192.168.60.1`, and use it everywhere below.

6. Restart, take the stick out, and sign in on the console.
7. Bring Ubuntu up to date:

       sudo apt update && sudo apt upgrade -y && sudo reboot

**In a virtual machine:** give it two network adapters, one in a network with internet access and one in a network that only your test devices use.
In Hyper-V, use a Generation 2 machine with the Secure Boot template "Microsoft UEFI Certificate Authority".

### With Debian 13 instead

1. Download the small installer ("netinst", for amd64) from <https://www.debian.org/download>, and write it to the stick in the same way.
2. In the installer:

   | Screen | What to choose |
   | --- | --- |
   | Primary network interface | Your **WAN port**, the one with the internet |
   | Root password | **Leave it empty.** Then your own user may use `sudo`. With a root password, Debian does not install `sudo`: become root with `su -` and leave out the word `sudo` in all commands of this guide. |
   | Partitioning | Guided, use the entire disk |
   | Software selection | Only **SSH server** and **standard system utilities**. No desktop. |

3. Restart, sign in on the console, and look at the names of the ports with `ip -br link`.
4. Debian has set up only the WAN port. Give the LAN port its address, with its own name in place of `enp2s0`, twice:

       printf '\nauto enp2s0\niface enp2s0 inet static\n  address 192.168.50.1/24\n' | sudo tee -a /etc/network/interfaces
       sudo ifup enp2s0

5. Bring Debian up to date, and let it install security updates on its own. Ubuntu does that already, Debian does not:

       sudo apt update && sudo apt upgrade -y && sudo apt install -y unattended-upgrades && sudo reboot

Debian runs its ports with other programs (ifupdown or NetworkManager) than the firewall needs (systemd-networkd). The installer of the firewall moves the ports over in step 4, with the addresses that they have.
VLANs, bridges, bonds and WiFi with an address in Debian's settings are not moved; the installer stops and says so. Remove them first, and set them up on the page of the firewall later.

## 3. Connect your computer to the LAN port

Do this before the installation. After your first change, the web page no longer answers on the internet side, so you must sit on the LAN side.

1. Plug your computer into the LAN port of the firewall, directly or through a switch.
2. Give the computer a fixed address for now, because the firewall does not hand out addresses yet. In Windows: **Settings**, **Network & internet**, **Ethernet**, **IP assignment**, **Edit**, **Manual**, **IPv4** on:

   | Field | Value |
   | --- | --- |
   | IP address | `192.168.50.10` |
   | Subnet mask | `255.255.255.0` |
   | Gateway | `192.168.50.1` |
   | Preferred DNS | `192.168.50.1` |

3. Test it in a command window: `ping 192.168.50.1` gets answers. The computer has no internet over this cable yet. That is normal.

## 4. Install the firewall

1. Download the file `fwcore-VERSION.tar.gz` from the folder [download](https://github.com/darshana0288/firewall-from-scratch/tree/main/download) of this project: choose the newest file, then the button **Download raw file**.
2. Copy it to the firewall. In a command window on your computer, in the folder with the file, with the user name you chose in step 2 in place of `admin`:

       scp fwcore-*.tar.gz admin@192.168.50.1:

   Windows does not fill in the `*`: type `scp fwcore-` and press the Tab key, and it completes the name. Without a network, use a USB stick.
3. Sign in to the firewall, on its console or with `ssh admin@192.168.50.1`, and run:

       tar xf fwcore-*.tar.gz
       cd fwcore-*/
       sudo sh install.sh

The installer first checks the machine: the version of Ubuntu or Debian, the network ports, the memory, other firewalls, and whether the files are complete. If it finds a problem, it says what to do and changes nothing.
`sudo sh install.sh --check` only checks. Then it installs the package `fwcore` and, from the servers of Ubuntu or Debian, the programs that it needs.

**On Debian**, it moves the network ports first, and the network stops for some seconds. It asks for the same addresses again. If a port has none after a minute, everything goes back to how it was, and the firewall is not installed.
Do this on the console if you can. Over SSH or Cockpit, the window can freeze or say "Disconnected". The installation goes on without it. Wait five minutes and connect again. If the machine does not answer, look at its address on the console with `ip -br addr`.
`sudo sh install.sh --network` does only this part. What happened is in `/var/log/fwcore-network.log`, and Debian's old settings are in `/etc/network/interfaces.before-firewall`.

It takes 2 to 5 minutes. A machine with little memory needs longest.

Near the end it prints links like this one, one for each network of the machine. A few lines of the system can follow, so scroll up a little:

    https://192.168.50.1/#setup=...

4. Copy the whole link with `192.168.50.1` and open it in the browser of your computer. Nobody else may see it: it makes the first admin. It works once, for 24 hours. `sudo fwctl setup-code` prints a new one.
5. The browser warns about the certificate, because the firewall made it itself. Go on to the page.
6. Choose a password, scan the code with your authenticator app, and type the six digits.

Nothing is filtered yet. That starts with your first change.

## 5. First settings

All of this collects in a draft. Nothing changes until **Review and apply**.

1. **Network**, **Interfaces**: zone **WAN** for the port to the internet, zone **LAN** for the port to your devices.
2. Still there, set the address of the LAN port: fixed, `192.168.50.1/24`. Leave the WAN port on automatic.
3. **Access to the firewall itself**: tick **LAN**, and keep port 443 open. Add 22 if you want to use SSH from the LAN, and 9090 if you use Cockpit, because applying closes every port that is not listed.
   Does the computer you use now reach the firewall over a third port, for example in your present network? Give that port the zone **MGMT**, and keep **MGMT** ticked.
4. **Rules**, **Add rule**: from LAN to WAN, allow.
5. **NAT**, **Add outbound translation**: from LAN, out through WAN.
6. **DHCP and DNS**: **Change** next to the LAN port, and turn on DHCP and DNS. Only if no other DHCP server is on that network: in a virtual machine, look which virtual switch the port is on.
7. **Review and apply**. The page checks by itself that it still reaches the firewall. If a mistake cut it off, the old settings come back after 90 seconds.

Now set your computer back to an automatic address (**IP assignment**, **Automatic**), and open a website. Then connect the switch or the access point to the LAN port, and your other devices to it.

## 6. Put it in the place of your old router

1. Save a backup: page **Backup**. Keep the file outside the firewall.
2. Switch off the old router. Connect the WAN port to the modem or to the box of your provider. Many modems remember the last router: switch the modem off for a minute.
3. If the old router was also your WiFi, set it to access point mode first, or switch off its DHCP server and use only its LAN ports. Two DHCP servers in one network give trouble.
4. On the **Dashboard**, check that the internet address is there. If your provider's box stays a router, you have two routers in a row. Browsing works; for a VPN or a port forward, forward the port on that box as well.

## 7. Check it

| Check | Expected |
| --- | --- |
| Open a website on a device | It loads |
| Restart the firewall: `sudo reboot` | After two or three minutes everything works again without you |
| **Devices** | Your devices are listed |
| **Log** | Blocked traffic from the internet appears after a while, if the WAN port has a public address |
| On the console: `sudo fwctl status` | A confirmed version, and `"pending": null` |

## 8. What next

- More networks, ad blocking, VPN for users, templates and limits: see the [admin guide](https://github.com/darshana0288/firewall-from-scratch/blob/main/docs/admin-guide.md).
- **Update**: take a backup, then choose the new archive on the page **Updates**. Or copy it to the firewall and run its `install.sh` in the same way. Settings, users and history stay.
- **Move to another machine**: save a backup on the old one, install the new one with this guide, and open the backup on its page **Backup**. The network ports can have other names there, so check **Network** before you apply. Users are not in the backup, and VPN users need new keys.
- **Keep Ubuntu or Debian itself up to date**, on the page **Updates**. Ubuntu installs security updates on its own, Debian only with the package `unattended-upgrades`. Choose a time when a short interruption is fine.
- **Remove**: `sudo apt remove fwcore`, or `sudo apt purge fwcore` to delete the settings too. **From then on nothing is filtered.**

## If something goes wrong

| What you see | What to do |
| --- | --- |
| `apt cannot reach the servers of Ubuntu` (or Debian) | The WAN port has no internet. Check the cable, and `ip -br addr`: the WAN port needs an address. |
| `NetworkManager runs the network ports` | This is Ubuntu Desktop. Install Ubuntu Server. |
| The window closed during the installation | It went on. Connect again, and get a new link with `sudo fwctl setup-code`. |
| `sudo: command not found` | Debian with a root password. Use `su -`, then the same commands without `sudo`. |
| `The network is as before` | Debian's ports could not be moved, and nothing was lost. The reason is in `/var/log/fwcore-network.log`. |
| The link does not open | Is the computer on the LAN port with the address `192.168.50.10`? Does the link start with `https://`? |
| The link is too old | On the console: `sudo fwctl setup-code` |
| The page is gone after a change | Wait 90 seconds. Then on the console: `sudo fwctl recover` |
| Nothing helps | `sudo fwctl recover --disable` on the console removes all rules. The machine then protects nothing. |

More in the [admin guide](https://github.com/darshana0288/firewall-from-scratch/blob/main/docs/admin-guide.md#when-something-is-wrong).
