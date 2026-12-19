# CoolDeck

CoolDeck manages headless Linux boards from an iPhone, with no display, keyboard or serial cable. It sets up Wi-Fi and Tailscale over Bluetooth LE, opens SSH terminals with pinned host keys, and provides recovery access when the network is down.

> [!WARNING]
> CoolDeck is at version 0.1.0 and has been tried on one board, a Radxa Zero running Armbian. End-to-end acceptance on that board, physical USB recovery and VoiceOver testing are not finished. See the [known limits](SPEC.md#16-known-limits). Read [SECURITY.md](SECURITY.md) before installing it on a board you care about.

## Screenshots

| Devices | Device details | Wi-Fi | Bluetooth terminal |
| --- | --- | --- | --- |
| <img src="docs/screenshots/devices.png" width="200" alt="Device list with two saved boards"> | <img src="docs/screenshots/detail.png" width="200" alt="Connected board with its network status and terminal options"> | <img src="docs/screenshots/wifi.png" width="200" alt="Wi-Fi screen with the current network and scan button"> | <img src="docs/screenshots/terminal.png" width="200" alt="Bluetooth terminal running shell commands"> |

Captured in the iOS Simulator with sample data, not from a physical board.

## Features

- **Enrollment:** scan a per-board QR code, then bind the board to a key held in the iPhone Keychain.
- **Wi-Fi:** scan, join and forget networks through NetworkManager.
- **Tailscale:** install the package and approve login in a browser. CoolDeck never handles auth keys.
- **SSH terminal:** Ghostty-based, with host keys pinned through the owner-authenticated Bluetooth session and no trust on first use.
- **Recovery:** a Bluetooth administrator terminal, or USB Ethernet on boards with a device-capable USB controller.

## How it works

```mermaid
flowchart LR
    App[iPhone app] -->|TLS 1.3 over Bluetooth LE| Daemon[cooldeckd]
    App -->|SSH over Wi-Fi, Tailscale or USB| SSH[OpenSSH or Tailscale SSH]
    Daemon --> NM[NetworkManager]
    Daemon --> Helpers[Socket-activated helpers]
    Helpers --> TS[Tailscale]
    Helpers --> USB[USB Ethernet]
    Helpers --> PTY[Recovery terminal]
```

The QR secret only allows read-only status and ownership enrollment or recovery. Management operations need the owner's certificate and a signature on each request.

| Path | Contents |
| --- | --- |
| `ios/` | SwiftUI app and native verification programs |
| `daemon/` | `cooldeckd`, the Linux service, and its tests |
| `protocol/` | [Wire contract](protocol/README.md) and shared test fixtures |
| `deploy/` | systemd, polkit, sudoers and OpenSSL files, plus interop checks |
| `docs/screenshots/` | App screenshots used in this README |
| `design/` | Pencil source and previews |

[SPEC.md](SPEC.md) describes every part of the system in detail.

## Requirements

- **Board:** Linux with systemd, BlueZ, NetworkManager and Python 3.14 or later. Tailscale and USB recovery are optional.
- **App:** an iPhone with iOS 16 or later, and a Mac with Xcode to build it.

## Build the app

```sh
xcodebuild -project ios/CoolDeck.xcodeproj -scheme CoolDeck \
  -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath build/DerivedData build
```

Keep code signing enabled, because the app needs its entitlement to use the Keychain. To run on an iPhone, open `ios/CoolDeck.xcodeproj`, select your development team and change the bundle identifier if needed. The app is not on the App Store.

## Try the daemon

These commands only read state. They do not change the board:

```sh
python3.14 -m venv .venv
.venv/bin/pip install ./daemon
.venv/bin/cooldeckd capabilities
.venv/bin/cooldeckd wifi-status
.venv/bin/cooldeckd tailscale-status
```

## Deploy to a board

[deploy/image](deploy/image/README.md) builds a ready-to-flash Armbian trixie arm64 image with its own enrollment QR. Each image is for one board only. It has been booted in QEMU, but Bluetooth, Wi-Fi and USB recovery have not been tested on a physical board running it.

There is no installer for an existing system. Deploying to one means installing the files in `deploy/` by hand, creating the service account, and generating the board's identity and ownership state. [build-in-container.sh](deploy/image/build-in-container.sh) shows every file, its destination and the `seed` and `prepare-state` commands. Keep another way into the board while you do this.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for test commands and project rules.

## License

Licensed under the [Apache License 2.0](LICENSE).
