# CoolDeck image preparation

Builds a CoolDeck image from an Armbian Debian trixie arm64 image with a single
ext4 root partition. It has no board-specific settings. Needs Docker with
privileged arm64 containers (OrbStack works).

```sh
deploy/image/prepare-image.sh INPUT.img OUTPUT_DIRECTORY
```

The result is `OUTPUT_DIRECTORY/image.img`. The input image is never written.

## One image, one board

Every run creates a new board ID, bootstrap secret and board certificate. Flash
the result to one board only, then run the script again for the next one.
`enrollment/qr.png` is the recovery credential for that board. The image
contains the same secret, so keep both private.

## What changes in the image

- The root partition grows by 768 MiB. The bootloader area is verified unchanged.
- NetworkManager, BlueZ, polkit, dnsmasq-base and rfkill are installed.
- Python 3.14 lives in `/opt/cooldeck/python`, because trixie ships 3.13 and the
  daemon's TLS PSK support needs 3.14. The system Python is untouched.
- NetworkManager manages Wi-Fi only. Ethernet stays with netplan and networkd.
- `cooldeckd` and the recovery, Tailscale and USB sockets are enabled. The recovery
  account has passwordless sudo.

## Checks

The build runs the daemon tests with the installed runtime, `systemd-analyze
verify`, and fsck. The first image was also booted in QEMU with its own kernel
and a virtual Bluetooth controller: no failed units, and BLE advertising active.
Bluetooth, Wi-Fi and USB recovery have not been tested on a physical board.
