# Upgrading and removing

## Upgrade

1. On the web page, open **Backup** and save a backup. Keep the file and its password outside the firewall.
2. Copy the new `.deb` file to the firewall and install it there:

       sudo apt install ./fwcore_1.0.0~rc2_all.deb

3. Sign in again. Updating restarts the web page, so everyone is signed out.

The rules keep working during the update, and open connections stay open. A change that still waits for "Keep the new
rules" is undone, so finish that first.

Your settings, versions, users and history stay. The new program reads the settings of every version since the MVP;
nothing has to be edited.

### From the MVP (installed with `install.sh`)

The same command replaces the old installation and removes its files. Two things are different afterwards:

- The admin login becomes the first user, with the role Admin. The name, password and phone code stay the same.
- There is no `install.sh` or `uninstall.sh` any more. `apt` does both.

### Good to know

An installation makes Ubuntu read its network settings again. If the WAN port gets its address from another router (DHCP),
it can get a different one at the next change. If a VPN is on, its page then says that the internet address has moved.

## Go back

- **To older settings:** open **History**, then **Bring back** next to the version. You have 90 seconds to confirm.
- **To an older program:** `sudo apt install --allow-downgrades ./` and the older `.deb` file. An older program refuses settings it does not know,
  so first bring back a version from before you used the new features.
- **If the web page is out of reach:** on the console of the machine, `sudo fwctl recover` loads the last confirmed version again.

## Remove

    sudo apt remove fwcore    # stops the firewall, keeps the settings
    sudo apt purge fwcore     # also deletes the settings, users, history and VPN keys

Both remove the services, all our rules and the VPN, and set routing back to what it was before the first installation.
**From then on nothing is filtered**, and the networks behind the machine lose their internet access, DHCP and DNS.

After `remove`, the network addresses that you set on the web page stay, so you do not lose your connection. After `purge` they end at the next
restart, and the settings in `/etc/netplan` count again.

After a `remove`, installing the package again does not switch the old rules on by itself. Use `sudo fwctl restore`, or **Bring back** on the page.
