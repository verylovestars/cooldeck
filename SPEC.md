# CoolDeck system specification

This document describes how CoolDeck works today, part by part. It is not a plan. When behaviour changes, change this file in the same commit.

Exact wire fields, bounds and error codes live in `protocol/*.json`. If this file and a protocol profile disagree about the wire, the profile wins and this file needs a fix.

## 1. Purpose

CoolDeck manages a headless Linux board from an iPhone. The board needs no display, keyboard or serial cable. The system provides:

- ownership of a board, bound to a key on one iPhone
- Wi-Fi setup, Tailscale installation and Tailscale login over Bluetooth LE
- an SSH terminal with a pinned host key
- recovery through a Bluetooth administrator terminal or USB Ethernet

CoolDeck supports one owner per board. It has no cloud service, account system or sync.

## 2. Parts

| Part | Location | Runs as |
| --- | --- | --- |
| iPhone app | `ios/CoolDeck/` | iOS 16 or later, iPhone only |
| BLE daemon | `daemon/cooldeckd/` | unprivileged user `cooldeck` |
| Recovery terminal helper | `cooldeckd.terminal_helper` | user `cooldeck-admin`, passwordless sudo |
| Tailscale install helper | `cooldeckd.tailscale_install_helper` | root, one process per request |
| Tailscale login helper | `cooldeckd.tailscale_login_helper` | root, one process per request |
| USB recovery helper | `cooldeckd.usb_control_helper` | root, one process per request |
| USB DHCP server | `cooldeck-usb-dhcp.service` | dnsmasq, only while USB recovery is enabled |
| Wire contract | `protocol/` | shared data, fixtures and a reference codec |
| Image builder | `deploy/image/` | Docker on a workstation |

```mermaid
flowchart LR
    App[iPhone app] -->|TLS 1.3 over BLE| Daemon[cooldeckd]
    App -->|SSH, pinned host key| SSH[SSH server]
    Daemon -->|D-Bus| BlueZ
    Daemon -->|D-Bus| NM[NetworkManager]
    Daemon -->|Unix sockets| Helpers[Privileged helpers]
    Helpers --> TS[apt and tailscaled]
    Helpers --> USB[ConfigFS gadget and dnsmasq]
    Helpers --> PTY[Administrator shell]
```

## 3. Identities and trust

### 3.1 Board identity and QR record

Each board has a random 128-bit `board_id` (32 lowercase hex characters) and a random 256-bit `bootstrap_secret`. Both are in `/var/lib/cooldeck/identity/bootstrap.json`, and the same JSON is the QR code content:

```json
{"version":1,"board_id":"<32 hex>","bootstrap_secret":"<43 base64url characters>"}
```

`cooldeckd seed` creates this file once and never overwrites it. The daemon never creates an identity at startup.

The QR secret allows read-only status and ownership enrollment or recovery. It never allows management operations or a terminal. It cannot be revoked by changing owner, so anyone who holds it, including a former owner, can take the board back.

### 3.2 Board and owner certificates

The board and the owner each have a self-signed P-256 certificate, valid from 2020-01-01 to 2120-01-01 UTC. Both sides compare the peer's exact DER bytes with a stored copy, not just its key. Clocks must be inside the validity range.

`cooldeckd prepare-state` creates the board certificate and an unclaimed ownership record in `/var/lib/cooldeck/state`:

| File | Contents |
| --- | --- |
| `board.json` | board ID, board certificate and private key |
| `ownership.json` | owner epoch and current owner certificate |
| `ownership.lock` | permanent lock file, written last |

The directory must have mode 0700 and the files 0600, owned by the service user. Incomplete or invalid state stops the daemon. It is never repaired or reset to unclaimed automatically.

### 3.3 Ownership

A board is `unclaimed` at epoch 0, or `owned` at epoch 1 and above. Both changes need a QR-authenticated session and a signature from the proposed owner key:

- `owner.enroll` works only on an unclaimed board.
- `owner.recover` works only on an owned board and replaces the owner.

Each change raises the epoch by one, which invalidates the previous owner's certificate and any open sessions. The write is locked, synced to disk and atomic. If the result of a write is uncertain, the daemon stops serving and must restart and reload its state from disk.

The app saves a new key as *pending* in the Keychain before it sends the request. It promotes the key to *active* only after a new owner connection proves that the board accepted it. A lost reply therefore cannot lose the only valid key.

### 3.4 SSH host key

The daemon reads `/etc/ssh/ssh_host_ed25519_key.pub` locally and sends its SHA-256 fingerprint inside the owner's authenticated session. The app pins that value. It never learns a host key from the network and has no "trust anyway" action.

## 4. Bluetooth transport

The board advertises the local name `CoolDeck` and one GATT service. The name and address are not proof of identity.

| Item | Value |
| --- | --- |
| Service | `d47c0001-7d53-4b90-a0de-1c2b3e4f5061` |
| RX, phone to board | `d47c0002-…`, write with response |
| TX, board to phone | `d47c0003-…`, indications |
| Chunk size | up to 180 bytes, also limited by the MTU |
| Connections | one at a time |
| Handshake timeout | 30 seconds |
| Idle timeout | 120 seconds |
| Indication confirmation timeout | 10 seconds |
| Buffer per direction | 65,536 bytes |

The characteristics carry a raw TLS byte stream. The phone subscribes to TX before it starts TLS. A second connected device, a timeout, an overflow or a protocol error closes the session.

`bluez-headless.conf` turns off BlueZ's battery plugin, because its reads can trigger pairing on an iPhone and drop the connection.

## 5. Secure session

TLS 1.3 only, with `TLS_AES_128_GCM_SHA256` and X25519. Early data, tickets and resumption are off. Each connection uses one of two modes:

| Mode | Authentication | Allows |
| --- | --- | --- |
| `bootstrap-read-only` | QR secret as a pre-shared key | status, `owner.enroll`, `owner.recover` |
| `owner` | certificates on both sides, exact pins | status and all signed operations |

A failed owner connection never falls back to the QR secret. Using the QR again is an explicit action in the app.

Python cannot restrict TLS 1.3 ciphers by itself, so the daemon needs `OPENSSL_CONF` set to `openssl-psk.cnf` before it starts. Without it, startup fails with `tls_cipher_profile_unsupported`.

### 5.1 Messages

Messages are single-line JSON objects ending in LF, up to 32,768 bytes. Wi-Fi responses are limited to 16,384 bytes, Tailscale and USB responses to 4,096, and terminal frames to 2,048.

Requests carry an `id` that starts at 1 and rises by exactly one. Duplicate keys, unknown fields, wrong types and out-of-order IDs close the session.

### 5.2 Signed operations

Every owner operation except `status` carries a compact ES256 JWS. The signature covers the operation, its parameters, the board ID, the session challenge, the owner epoch, the request ID and the owner certificate digest. A request cannot be replayed, changed or moved to another session.

The daemon checks ownership again immediately before each side effect and before each reply.

| Operation | Parameters | Effect |
| --- | --- | --- |
| `status` (unsigned) | none | reads state |
| `wifi.scan` | interface | scans |
| `wifi.join` | interface, SSID, security, passphrase | creates and activates a profile |
| `wifi.saved` | none | lists saved Wi-Fi profiles |
| `wifi.forget` | profile UUID, SSID | deletes one profile |
| `tailscale.install` | none | installs the official package |
| `tailscale.login` | none | returns a browser approval link |
| `usb.enable` | controller, external power confirmed | starts USB Ethernet |
| `usb.status`, `usb.disable` | controller | reads or stops USB Ethernet |
| `terminal.open` | columns, rows | opens the recovery terminal |

### 5.3 Outcomes

A request being accepted is not success. Success is reported only after the resulting state is observed. If an operation was submitted but its result could not be observed, the outcome is `unknown`. Neither side retries automatically, and the app asks for fresh status first.

Errors are fixed codes. They never contain system messages, network names or secrets.

## 6. Status and capabilities

`status` returns ownership, capabilities, Wi-Fi, Tailscale and SSH information. A QR session receives `owner_required` instead of SSH details.

Each capability is `available`, `unavailable` or `unknown`, with a reason. Support is always probed, never guessed from a board name, model or connector count.

| Capability | Available when |
| --- | --- |
| `ble_peripheral` | a powered BlueZ adapter supports GATT and has a free advertising slot |
| `network_manager` | Wi-Fi is enabled and NetworkManager manages a usable Wi-Fi device |
| `tailscale` | the local Tailscale API answers |
| `openssh` | an OpenSSH banner is read from port 22 on localhost |
| `usb_recovery` | a USB device controller is free, ConfigFS gadgets are mounted, and `ip`, `dnsmasq` and `systemctl` exist |

After the first owner status, the daemon samples Wi-Fi about once a second and sends a `wifi.update` event when something changes. Events show progress only. They never complete an operation.

## 7. Wi-Fi

The daemon talks to NetworkManager over D-Bus and never runs a shell command. It finds Wi-Fi interfaces at runtime.

- SSIDs are handled as raw bytes, encoded as hex, because they may not be valid text.
- Supported security: open, `wpa-psk` (which also lets NetworkManager negotiate WPA3 where possible) and `sae`. WEP and enterprise networks are not supported.
- Scan returns up to 64 networks, strongest first, and says when the list was shortened.
- Join creates a new system-wide profile with autoconnect. It succeeds only when the requested interface is active on that profile and SSID and has an address. This does not prove internet access.
- NetworkManager keeps the profile and passphrase, even after a failed join, and may connect later. CoolDeck does not store the passphrase.
- Forget checks the UUID and SSID, deletes the profile, then disconnects only that profile. It succeeds only when both are observed gone.
- The daemon has 45 seconds per operation. The app waits 110 seconds.

`cooldeck-wifi.rules` gives the service user three NetworkManager permissions. They are broader than these four operations, so a compromised service account could change other connections.

## 8. Tailscale

**Install.** Works on the Debian and Ubuntu releases listed in `daemon/cooldeckd/tailscale.py`, including Armbian images based on them. The helper downloads the key and source list from `pkgs.tailscale.com` over HTTPS, then runs `apt-get update` and `apt-get install -y tailscale`. It changes nothing if the package is already installed, and stops if repository files already exist. The backend limit is 90 seconds.

**Login.** The helper asks the local Tailscale API for an interactive login and returns a link matching `https://login.tailscale.com/a/…`. The owner approves it in a browser. A node that is already configured is left unchanged, and custom control servers are rejected. The backend limit is 20 seconds.

CoolDeck never handles Tailscale auth keys. Opening the link is not success. Only a later status showing `connected` is.

## 9. SSH terminal

The owner's status lists the routes the board observed, with account `cooldeck-admin`, port 22 and the host-key fingerprint. The app picks the first route, preferring Tailscale and then Wi-Fi.

The app checks the host key before authenticating. It then offers SSH `none` authentication only, so the server must authorise the connection itself, as Tailscale SSH does. Ordinary OpenSSH over Wi-Fi normally rejects this. CoolDeck does not create SSH credentials or change the SSH server.

The terminal is `xterm-256color`, rendered by Ghostty. Connecting times out after 30 seconds. The session closes when the app leaves the foreground. It never reconnects by itself or switches to Bluetooth.

## 10. Bluetooth recovery terminal

This terminal works without any network. It opens an interactive Bash shell as `cooldeck-admin`, which has passwordless sudo, so **it is equivalent to root access**.

- It needs an owner session, a signed `terminal.open` and confirmation in the app.
- While it is open, the connection accepts no other operations. Closing it ends the Bluetooth session.
- Data moves in binary frames of up to 1,024 bytes with credit-based flow control.
- It closes after 120 seconds without input or output, and after one hour at most.
- On close, systemd stops the remaining processes in the session. Services started separately with sudo can survive.
- Commands and output are not logged.

It cannot help if Bluetooth or `cooldeckd` itself is not running.

## 11. USB Ethernet recovery

USB recovery needs a USB *device* controller, which the daemon finds in `/sys/class/udc`. Host-only ports never appear as options.

When enabled, the helper creates one ConfigFS gadget named `cooldeck-recovery` with an NCM Ethernet function:

| Item | Value |
| --- | --- |
| Board address | `192.168.77.1/30` |
| Phone address | `192.168.77.2`, by DHCP |
| Board MAC | `02:43:44:00:00:01` |
| Phone MAC | `02:43:44:00:00:02` |

These values belong to the protocol and are the same on every board. The network interface name is read from the kernel.

The link counts as `linked` only when the carrier is up, the board address is set and the phone's DHCP lease exists. Until then it is `waiting`. The helper never touches gadgets it did not create. The owner must confirm separate board power, because an iPhone may not be able to power the board.

USB changes only the route. SSH still needs the pinned host key.

## 12. Privileged helpers

The daemon has no root access. It reaches each helper through a Unix socket in `/run/cooldeck`, owned by `root:cooldeck` with mode 0660.

Each helper:

1. checks with `SO_PEERCRED` that the caller is the service user or root
2. accepts only its own fixed operations, never a command or path
3. validates the request and answers `ready`
4. acts only after a separate `commit`, which the daemon sends after checking ownership again

The install, login and USB helpers also take a lock, so only one request of each kind runs at a time. The terminal socket accepts one connection.

## 13. iPhone app

The app is SwiftUI with native navigation and controls.

| File | Responsibility |
| --- | --- |
| `CoolDeckApp.swift` | device list, device detail, recovery options and adding a device |
| `EnrollmentQR.swift`, `EnrollmentQRImage.swift`, `QRScanner.swift` | reading the QR record from camera, photo or text |
| `DeviceRegistry.swift` | saved devices and owner keys |
| `BoardConnection.swift` | Bluetooth connection, requests and deadlines |
| `CDTLS.c` | OpenSSL bridge for TLS, certificates and signatures |
| `AuthenticatedStatus.swift` | strict parsing of status |
| `WiFiProtocol.swift`, `WiFiManagement.swift` | Wi-Fi messages, state and screens |
| `TailscaleManagement.swift`, `USBRecovery.swift` | Tailscale and USB state and screens |
| `TerminalManagement.swift`, `RecoveryTerminalView.swift` | Bluetooth terminal |
| `SSHProfile.swift`, `SSHTransport.swift`, `TerminalPresentation.swift` | SSH terminal |

All saved data is one Keychain item, readable only while the phone is unlocked and never synced or moved to another device. It holds up to 100 devices. Damaged data is reported, not replaced.

Every action that changes the board needs confirmation for the current board, owner and session. Leaving the app clears confirmations, passphrases and login links. Controls that are unavailable say why. State is always given in text, not by colour alone, and controls have VoiceOver labels and support Dynamic Type.

Package versions are pinned: OpenSSL 3.6.3000, libghostty-spm 1.5.2 and swift-nio-ssh 0.15.0.

## 14. Board installation

| Path | Contents |
| --- | --- |
| `/opt/cooldeck/venv` | Python environment with `cooldeckd` |
| `/etc/cooldeck/openssl-psk.cnf` | TLS profile |
| `/var/lib/cooldeck/identity`, `/var/lib/cooldeck/state` | private identity and ownership |
| `/run/cooldeck` | helper sockets, locks and USB runtime state |

The board needs systemd, BlueZ, NetworkManager and Python 3.14 or later. `cooldeckd.service` uses the Bluetooth adapter `hci0`. Change `--adapter` in the unit for a different one.

The image builder takes a Debian trixie arm64 raw image with one ext4 partition and returns an image with CoolDeck installed and a new identity. It contains no board-specific settings. See [deploy/image/README.md](deploy/image/README.md).

`cooldeckd` is also a local command. `capabilities`, `wifi-status`, `tailscale-status`, `tailscale-install-plan` and `tls-profile` only read. `seed`, `prepare-state`, `wifi-scan`, `wifi-join`, `wifi-forget` and `tailscale-install` need an explicit `--confirm` value, and the last four also need root.

## 15. Rules that must always hold

1. No management data or action is available before authentication completes.
2. The QR secret never opens a terminal or runs a management operation.
3. Every management operation is signed by the current owner and tied to one session.
4. Ownership is checked again immediately before each side effect.
5. Success is reported only from observed state. Uncertain results are `unknown` and are not retried.
6. Network names, passphrases and terminal input are never placed in shell commands or logs.
7. A changed SSH host key blocks the connection before authentication.
8. The app never switches between SSH, Bluetooth and USB by itself.
9. Hardware support is probed, never inferred from the board model.
10. Invalid or uncertain saved state stops the operation. It is never silently reset.

## 16. Known limits

- The daemon does not report USB as an SSH route. The USB screen needs a saved SSH profile, and the app has no screen to create one, so SSH over USB works only for devices that already have a saved profile.
- The daemon looks for SSH only on port 22 and only offers an Ed25519 host key.
- Saved NetworkManager or Tailscale state can change outside CoolDeck at any time.
- There is no installer or upgrade path for an existing system.
- Physical USB recovery and VoiceOver use have not been fully tested.
