#!/bin/bash
# Runs inside the privileged container started by prepare-image.sh.
set -euo pipefail
umask 022
PYTHON=3.14.11
GROW_MIB=768
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends fdisk e2fsprogs qrencode >/dev/null

image=/work.img
root=/mnt/root
loop=
cleanup() {
  if mountpoint -q "$root"; then umount -R "$root"; fi
  if [[ -n $loop ]]; then losetup -d "$loop"; fi
}
trap cleanup EXIT

# Copy only up to the end of the root partition; anything after it is dropped.
[[ $(sfdisk -d /input.img | grep -c 'start=') == 1 ]]
read -r start size < <(sfdisk -d /input.img | sed -nE 's/.*start= *([0-9]+), size= *([0-9]+),.*/\1 \2/p')
new_size=$((size + GROW_MIB * 2048))
head -c $(((start + size) * 512)) /input.img > "$image"
truncate -s $(((start + new_size) * 512)) "$image"
echo "$start,$new_size" | sfdisk -q --no-reread --no-tell-kernel --wipe never -N 1 "$image"
# The bootloader surrounds the partition table and must be unchanged.
cmp -n 440 /input.img "$image"
cmp -i 512 -n $(((start - 1) * 512)) /input.img "$image"

loop=$(losetup -f --show -o $((start * 512)) --sizelimit $((new_size * 512)) "$image")
e2fsck -fy "$loop" || [[ $? == 1 ]]
resize2fs "$loop"
mkdir -p "$root"
mount "$loop" "$root"
. "$root/etc/os-release"
[[ $VERSION_CODENAME == trixie ]]
[[ $(chroot "$root" dpkg --print-architecture) == arm64 ]]
[[ ! -e $root/var/lib/cooldeck && ! -e $root/opt/cooldeck ]]

mount -t proc proc "$root/proc"
mount -t sysfs -o ro sysfs "$root/sys"
mount --rbind /dev "$root/dev"
mount --make-rslave "$root/dev"
mount -t tmpfs tmpfs "$root/run"
mount -t tmpfs tmpfs "$root/tmp"
# /etc/resolv.conf points into /run, so this never reaches the image.
mkdir -p "$root/run/systemd/resolve"
cp /etc/resolv.conf "$root/run/systemd/resolve/stub-resolv.conf"
[[ ! -e $root/usr/sbin/policy-rc.d ]]
printf '#!/bin/sh\nexit 101\n' > "$root/usr/sbin/policy-rc.d"
chmod 755 "$root/usr/sbin/policy-rc.d"
in_root() {
  chroot "$root" /usr/bin/env HOME=/root LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive "$@"
}

# Configure before installation, so NetworkManager never claims Ethernet.
install -Dm644 /src/deploy/image/cooldeck-networkmanager.conf "$root/etc/NetworkManager/conf.d/10-cooldeck.conf"
in_root apt-get update -qq
in_root apt-get install -y -qq --no-install-recommends \
  network-manager bluez polkitd dnsmasq-base rfkill
in_root apt-get clean

# Debian trixie ships Python 3.13. TLS PSK support needs a private Python 3.14.
cp "$(command -v uv)" "$root/tmp/uv"
cp -r /src/daemon "$root/tmp/daemon"
find "$root/tmp/daemon" -name __pycache__ -prune -exec rm -r {} +
uv_env=(UV_PYTHON_INSTALL_DIR=/opt/cooldeck/python UV_CACHE_DIR=/tmp/uv-cache UV_LINK_MODE=copy)
in_root "${uv_env[@]}" /tmp/uv python install --no-bin "$PYTHON"
in_root "${uv_env[@]}" /tmp/uv venv --managed-python --python "$PYTHON" /opt/cooldeck/venv
in_root "${uv_env[@]}" /tmp/uv pip install --python /opt/cooldeck/venv/bin/python /tmp/daemon

D=/src/deploy
install -Dm644 $D/openssl-psk.cnf "$root/etc/cooldeck/openssl-psk.cnf"
install -Dm644 $D/cooldeck-wifi.rules "$root/etc/polkit-1/rules.d/50-cooldeck-wifi.rules"
install -Dm644 $D/bluez-headless.conf "$root/etc/systemd/system/bluetooth.service.d/cooldeck-headless.conf"
install -Dm440 $D/cooldeck-recovery.sudoers "$root/etc/sudoers.d/cooldeck-recovery"
install -Dm644 $D/image/cooldeckd.sysusers "$root/etc/sysusers.d/cooldeckd.conf"
install -Dm644 $D/cooldeck-recovery.sysusers "$root/etc/sysusers.d/cooldeck-recovery.conf"
install -Dm644 $D/cooldeck-recovery.tmpfiles "$root/etc/tmpfiles.d/cooldeck-recovery.conf"
install -Dm644 $D/cooldeck-usb-recovery.tmpfiles "$root/etc/tmpfiles.d/cooldeck-usb-recovery.conf"
install -Dm644 $D/image/cooldeck-modules.conf "$root/etc/modules-load.d/cooldeck.conf"
install -m644 $D/*.service $D/*.socket "$root/etc/systemd/system/"
[[ -x $root/usr/libexec/bluetooth/bluetoothd ]]
[[ -x $root/usr/sbin/dnsmasq ]]
in_root test -x /usr/sbin/ip
in_root systemd-sysusers
in_root visudo -cf /etc/sudoers.d/cooldeck-recovery
in_root systemctl enable NetworkManager.service bluetooth.service cooldeckd.service \
  cooldeck-recovery-terminal.socket cooldeck-tailscale-install.socket \
  cooldeck-tailscale-login.socket cooldeck-usb-recovery.socket

# A fresh identity per run. Secret bytes are never printed.
in_root install -d -m 750 -o cooldeck -g cooldeck /var/lib/cooldeck
as_daemon() {
  in_root runuser -u cooldeck -- env OPENSSL_CONF=/etc/cooldeck/openssl-psk.cnf PYTHONDONTWRITEBYTECODE=1 "$@"
}
as_daemon /opt/cooldeck/venv/bin/cooldeckd tls-profile
as_daemon /opt/cooldeck/venv/bin/cooldeckd seed --directory /var/lib/cooldeck/identity --confirm generate-board-secret
as_daemon /opt/cooldeck/venv/bin/cooldeckd prepare-state --confirm prepare-owner-state

echo '== tests with the installed runtime'
cp -r /src/protocol "$root/tmp/protocol"
mkdir "$root/tmp/deploy"
cp $D/*.py $D/*.cnf "$root/tmp/deploy/"
in_root env -C /tmp OPENSSL_CONF=/etc/cooldeck/openssl-psk.cnf PYTHONPATH=/tmp/daemon \
  /opt/cooldeck/venv/bin/python -B -m unittest discover -s daemon/tests -p 'test_*.py' 2>&1 | tail -25
echo '== unit verification'
in_root systemd-analyze verify --man=no cooldeckd.service cooldeck-usb-dhcp.service \
  cooldeck-recovery-terminal.socket cooldeck-tailscale-install.socket \
  cooldeck-tailscale-login.socket cooldeck-usb-recovery.socket

mkdir /out/enrollment
cp "$root/var/lib/cooldeck/identity/bootstrap.json" /out/enrollment/bootstrap.json
tr -d '\n' < /out/enrollment/bootstrap.json | qrencode -l M -s 10 -m 4 -o /out/enrollment/qr.png

rm "$root/usr/sbin/policy-rc.d"
find "$root/var/lib/apt/lists" -type f -delete
df -h "$root" | tail -1
umount -R "$root"
e2fsck -fn "$loop"
losetup -d "$loop"
loop=
# macOS bind mounts reject hole punching, so write a plain file.
cp --sparse=never "$image" /out/image.img
cmp "$image" /out/image.img
sfdisk -l /out/image.img
echo BUILD_OK
