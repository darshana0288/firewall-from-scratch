# Upgrading and removing

## Upgrade

1. On the web page, open **Backup** and save a backup. Keep the file and its password outside the firewall.
2. On the page **Updates**, choose **Install version …** (since 1.4.0~rc16). The firewall downloads it from GitHub. Without the internet, choose the file `fwcore-VERSION.tar.gz` there. Without the web page, copy the new `.deb` file to the firewall and install it there:

       sudo apt install ./fwcore_*_all.deb

3. Sign in again, and press F5 once if the page still looks like the old version. Updating restarts the web page, so everyone is signed out.

The rules keep working during the update, and open connections stay open. A change that is still
being checked is undone, so wait until the page says "Your change is in use".
If the new program has better settings for DHCP, DNS or the filter, it uses them at once. Name lookups then pause for a few seconds.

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

- **To older settings:** open **History**, then **Bring back** next to the version. The page checks the connection by itself, as with every change.
- **To an older version of the firewall:** open **History**, part **Older versions of the firewall**, then **Go back**. It takes a minute or two, and everyone signs in again.
  Each update since 1.4.0~rc9 keeps the version before it, with the settings that were in use then; the last five stay. The older version gets its settings back,
  for it refuses settings it does not know. If its web page does not answer, the present version and its settings come back by themselves.
  A version before 1.4.0~rc9 does not have this part yet. To leave it again: `sudo dpkg -i /var/lib/fwcore/programs/` and the file with the newer version.
  On the console, the same is `sudo fwctl go-back` and the version. Users, passwords and history do not change. Ubuntu itself does not go back.
- **If the web page is out of reach:** on the console of the machine, `sudo fwctl recover` loads the last confirmed version again.

## Remove

    sudo apt remove fwcore    # stops the firewall, keeps the settings
    sudo apt purge fwcore     # also deletes the settings, users, history and VPN keys

Both remove the services, all our rules and the VPN, and set routing back to what it was before the first installation.
**From then on nothing is filtered**, and the networks behind the machine lose their internet access, DHCP and DNS.

After `remove`, the network addresses that you set on the web page stay, so you do not lose your connection. After `purge` they end at the next
restart, and the settings in `/etc/netplan` count again.

After a `remove`, installing the package again does not switch the old rules on by itself. Use `sudo fwctl restore`, or **Bring back** on the page.
