#!/bin/sh
# Tests dist/fwcore_*.deb and the installer in dist/fwcore-*.tar.gz (from build-release.sh) on a clean Ubuntu in a virtual machine, with real restarts.
# Usage: run.sh IMAGE FOLDER [3]   3: only the upgrade from the MVP. IMAGE: a "minimal" cloud image from https://cloud-images.ubuntu.com/minimal/releases/
# REPOSITORY=FOLDER takes the packages from a folder with an index, for a machine whose virtual machines do not reach the internet.
# Needs qemu-system-x86, qemu-utils, xorriso and git. Takes 5 to 10 minutes without KVM.
set -eu
image=$(realpath "$1"); work=$(realpath -m "$2")
cd "$(dirname "$0")/../.."
stage=${3:-1}; repository=${REPOSITORY:-}
mvp=5b0e418  # the last commit of the MVP
rm -rf "$work"; mkdir -p "$work/seed"
cp dist/fwcore_*_all.deb "$work/seed/fwcore.deb"
cp dist/fwcore-*.tar.gz "$work/seed/fwcore.tar.gz"
cp tests/package/guest.sh "$work/seed/"
echo "$stage" > "$work/seed/stage"
git archive -o "$work/seed/mvp.tar" "$mvp"
[ -z "$repository" ] || cp -r "$repository" "$work/seed/repo"
echo "instance-id: test" > "$work/seed/meta-data"
cat > "$work/seed/user-data" <<'EOF'
#!/bin/sh
mount -o ro /dev/disk/by-label/cidata /mnt
cp /mnt/fwcore.deb /mnt/fwcore.tar.gz /mnt/guest.sh /mnt/mvp.tar /mnt/stage /root/
if [ -d /mnt/repo ]; then
    cp -r /mnt/repo /root/; chmod -R a+rX /root/repo; chmod a+x /root
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; echo "deb [trusted=yes] file:/root/repo ./" > /etc/apt/sources.list
fi
umount /mnt
cat > /etc/systemd/system/zz-test.service <<'END'
[Unit]
After=multi-user.target cloud-final.service network-online.target
Wants=network-online.target
[Service]
ExecStart=/bin/bash /root/guest.sh
[Install]
WantedBy=graphical.target multi-user.target
END
systemctl daemon-reload
systemctl enable zz-test.service
systemctl start --no-block zz-test.service
EOF
xorriso -as mkisofs -quiet -V cidata -J -r -o "$work/seed.iso" "$work/seed"
qemu-img create -q -f qcow2 -b "$image" -F qcow2 "$work/disk.qcow2" 8G
accel=tcg,thread=multi; [ -w /dev/kvm ] && accel=kvm
exec qemu-system-x86_64 -M q35 -accel "$accel" -cpu max -smp 2 -m 2G -display none -serial "file:$work/console.txt" -serial "file:$work/log.txt" \
    -drive "file=$work/disk.qcow2,if=virtio" -drive "file=$work/seed.iso,if=virtio,format=raw,readonly=on" \
    -nic user,model=virtio-net-pci -nic user,model=virtio-net-pci,net=10.9.9.0/24,restrict=on
