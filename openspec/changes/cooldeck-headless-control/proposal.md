## Why

Headless Linux boards need a safe local recovery path when no HDMI, UART, cable, Wi-Fi, or Tailscale route is available. CoolDeck starts with the current Radxa Zero and gives its owner an iPhone-first route to provision connectivity, retain device trust, and recover administrative access without making nearby BLE clients trusted by default.

## What Changes

- Add per-device QR-secret enrollment and a local known-device registry for trusted boards.
- Add authenticated BLE onboarding for Wi-Fi and short-lived Tailscale enrollment, with explicit hardware-capability reporting.
- Add verified SSH terminal access over Wi-Fi, Tailscale, or USB Ethernet, plus a separately authorized BLE recovery PTY.
- Add USB Ethernet recovery for every discovered USB device-capable controller; host-only ports remain unavailable as recovery paths.
- Add an iOS app designed in Pencil before implementation and implemented with Apple Human Interface Guidelines and accessibility requirements.
- Validate the full workflow on the current Radxa Zero before deploying on other board families.

## Capabilities

### New Capabilities

- `device-enrollment`: Per-device QR enrollment, secure local device records, and immutable board/SSH host identity binding.
- `headless-provisioning`: Authenticated BLE configuration of Wi-Fi and Tailscale plus board capability discovery and reporting.
- `secure-terminal-access`: Verified SSH terminal transport and authenticated, bounded BLE recovery PTY access.
- `usb-recovery`: USB Ethernet recovery through discovered USB gadget controllers.
- `ios-device-management-ui`: HIG-compliant iPhone known-device, onboarding, device-detail, and terminal surfaces designed first in Pencil.

### Modified Capabilities

- None.

## Impact

- New iOS SwiftUI application using a Ghostty-compatible terminal surface, CoreBluetooth, Keychain storage, and SSH transport.
- New portable Linux `cooldeckd` service using BlueZ, NetworkManager, Tailscale, OpenSSH, and USB ConfigFS where supported.
- Current Radxa Zero receives a generated enrollment secret and service deployment through its existing SSH route.
- Future image-preparation workflows generate unique device enrollment records; non-Radxa hardware support follows current-board validation.
