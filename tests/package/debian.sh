#!/bin/sh
# The package test of run.sh on a clean Debian 13, made here from Debian's own packages. One port is run by ifupdown, the others by NetworkManager.
# Usage: debian.sh FOLDER [REPOSITORY]     REPOSITORY: a folder with packages and an index, for a machine whose virtual machines do not reach the internet.
# Needs root, debootstrap, e2fsprogs, qemu-system-x86 and git. ROOT=FOLDER uses a Debian that is there already.
set -eu
work=$(realpath -m "$1"); repository=${2:-}
cd "$(dirname "$0")/../.."
mvp=5b0e418  # the last commit of the MVP
root=${ROOT:-$work.root}
[ -d "$root/boot" ] || debootstrap --variant=minbase --arch=amd64 --include=linux-image-amd64,systemd-sysv,udev,dbus,ifupdown,network-manager,dhcpcd-base,openssh-server,sudo,curl,ca-certificates,iproute2,iputils-ping,procps,kmod,python3 trixie "$root" https://deb.debian.org/debian
rm -rf "$work"; mkdir -p "$work/root"
cp -a "$root/." "$work/root/"
cp dist/fwcore_*_all.deb "$work/root/root/fwcore.deb"
cp dist/fwcore-*.tar.gz "$work/root/root/fwcore.tar.gz"
cp tests/package/guest.sh "$work/root/root/"
git archive -o "$work/root/root/mvp.tar" "$mvp"
echo 1 > "$work/root/root/stage"
echo firewall > "$work/root/etc/hostname"
echo "127.0.1.1 firewall" >> "$work/root/etc/hosts"
echo "/dev/vda / ext4 defaults 0 1" > "$work/root/etc/fstab"
printf 'source /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\nallow-hotplug enp0s2\niface enp0s2 inet dhcp\n' > "$work/root/etc/network/interfaces"
if [ -n "$repository" ]; then
    cp -r "$repository" "$work/root/root/repo"; chmod a+x "$work/root/root"; chmod -R a+rX "$work/root/root/repo"
    rm -f "$work/root/etc/apt/sources.list.d/"*; echo "deb [trusted=yes] file:/root/repo ./" > "$work/root/etc/apt/sources.list"
fi
cat > "$work/root/etc/systemd/system/zz-test.service" <<'END'
[Unit]
After=multi-user.target network-online.target
Wants=network-online.target
[Service]
ExecStart=/bin/bash /root/guest.sh
[Install]
WantedBy=graphical.target multi-user.target
END
ln -s ../zz-test.service "$work/root/etc/systemd/system/multi-user.target.wants/zz-test.service"
cp "$work"/root/boot/vmlinuz-* "$work/vmlinuz"; cp "$work"/root/boot/initrd.img-* "$work/initrd"
truncate -s 6G "$work/disk"; mkfs.ext4 -q -d "$work/root" "$work/disk"; rm -rf "$work/root"
accel=tcg,thread=multi; [ -w /dev/kvm ] && accel=kvm
exec qemu-system-x86_64 -M q35 -accel "$accel" -cpu max -smp 2 -m 2G -display none -serial "file:$work/console.txt" -serial "file:$work/log.txt" \
    -kernel "$work/vmlinuz" -initrd "$work/initrd" -append "root=/dev/vda rw console=ttyS0" -drive "file=$work/disk,if=virtio,format=raw" \
    -nic user,model=virtio-net-pci -nic user,model=virtio-net-pci,net=10.9.9.0/24,restrict=on
