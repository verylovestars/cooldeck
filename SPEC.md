# CoolDeck

## §G Goal

Build an iPhone app that manages the current Radxa Zero headlessly: BLE onboarding and recovery, Wi-Fi and Tailscale configuration, a known-device list, and an authenticated terminal.

## §C Constraints

- First deployment target is `root@<board-address>`; validate there before deploying to other boards.
- Keep the control protocol and iOS device model hardware-neutral. Linux backends discover and report device capabilities; per-board adapters map physical ports and platform services to that capability model.
- The app must work without HDMI, display, UART, or attached cable.
- BLE is the local bootstrap and recovery transport. SSH over Wi-Fi/Tailscale is the normal terminal transport.
- The BLE fallback terminal must remain usable when Wi-Fi and Tailscale are unavailable.
- USB is an additional headless recovery transport. A device-capable USB port exposes a standard USB Ethernet gadget for provisioning and SSH when BLE or Wi-Fi is unsuitable.
- USB recovery must tolerate a separately powered board; it must not assume the connected iPhone can power the board.
- Existing board enrollment may be seeded over the current SSH session. The initial Armbian image path, and every future image-preparation path, must create a fresh per-device bootstrap secret.
- The device's QR enrollment record carries its unique high-entropy secret. Treat the QR record as a recovery credential.
- BLE pairing alone is insufficient authentication. Before any management action, phone and board must mutually authenticate with the device secret and establish a fresh encrypted session.
- Derive independent bootstrap and recovery credentials from the per-device secret; bootstrap access must not grant the BLE admin console.
- The app stores device records and secrets locally. Secrets, SSH keys, and host fingerprints belong in the iOS Keychain, never in the ordinary device-list store.
- Tailscale enrollment credentials must be short-lived, single-use, device-scoped, and erased after use. Do not bake a reusable Tailnet credential into an image.
- The BLE console is an authenticated admin PTY, not an unauthenticated shell bridge. It must have framing, flow control, session close, idle timeout, and audit metadata.
- The normal terminal uses a Ghostty-compatible iOS terminal view over a verified SSH PTY. The app must never accept a changed SSH host key silently.
- iOS UI follows Apple's Human Interface Guidelines: native navigation and controls, Dynamic Type, VoiceOver semantics, system colors/contrast, safe areas, and no color-only status.
- Defer multi-user sync, App Store distribution, and deployment testing on non-Radxa hardware until the current-board flow succeeds.

## §I Interfaces

| id | surface | contract |
| --- | --- | --- |
| I1 | iOS Known Devices | Lists locally enrolled boards with name, immutable board ID, BLE identity, SSH host-key fingerprint, Tailscale node/IP, onboarding state, and last-known status. |
| I2 | iOS BLE onboarding | Discovers CoolDeck services, QR-authenticates the board, scans Wi-Fi, joins/forgets networks, shows network/Tailscale state, and enrolls Tailscale. |
| I3 | iOS terminal | Uses Ghostty-compatible rendering for an SSH PTY when reachable and the authenticated BLE PTY for recovery. |
| I4 | `cooldeckd` | Portable Linux daemon exposing authenticated control services through discovered device capabilities. |
| I5 | image enrollment | Image-preparation step generates and stores one unique per-device secret and emits the matching QR enrollment record. |
| I6 | Radxa network backend | Performs Wi-Fi operations through NetworkManager and reports operation results without shell interpolation. |
| I7 | hardware capability backend | Reports supported BLE, network, Tailscale, SSH, and USB-gadget capabilities; maps physical recovery ports only where a device-capable USB controller exists. |
| I8 | USB recovery | A device-capable USB port presents USB Ethernet with deterministic local addressing; existing authenticated management and SSH surfaces run over that link. |

## §V Invariants

- V1: No BLE operation, Wi-Fi credential, Tailscale credential, or PTY byte is accepted before mutual QR-secret authentication completes for a fresh encrypted session.
- V2: A bootstrap-derived credential can perform provisioning only; a separately derived recovery credential is required before an admin PTY opens.
- V3: Wi-Fi network names, passwords, and Tailscale credentials are data passed to typed backends, never interpolated into shell commands or written to diagnostic logs.
- V4: Tailscale enrollment material is erased immediately after success or failure and never survives daemon restart.
- V5: A known-device entry is bound to immutable board identity and its SSH host key; a changed host key blocks terminal connection pending explicit re-enrollment.
- V6: The board advertises only non-secret BLE identity data and remains recoverable without HDMI/UART; failed authentication exposes no control state.
- V7: BLE recovery PTY traffic is framed, bounded, flow-controlled, idle-expiring, and terminates cleanly on disconnect.
- V8: Every successful Wi-Fi or Tailscale action returns the observed post-action state; the app does not claim success from request acceptance alone.
- V9: Current-board validation completes BLE onboarding, Wi-Fi reconfiguration, Tailscale enrollment, SSH terminal, and BLE fallback terminal end-to-end before hardware-generalization work begins.
- V10: A board reports unavailable hardware explicitly; the app must not infer support from a board name, USB connector count, or Radxa-only path.
- V11: USB recovery binds only to discovered device-capable USB controllers. Host-only connectors never appear as recovery targets.
- V12: USB recovery preserves QR authentication and SSH host-key verification; it never creates an unauthenticated management path.
- V13: Each core iOS flow works with Dynamic Type and VoiceOver, uses accessible labels and actions, respects safe areas, and does not convey essential state by color alone.

## §T Tasks

| id | status | task | cites |
| --- | --- | --- | --- |
| T1 | . | Define encrypted BLE and capability protocol | V1,V2,V6,V7,V10,V11,I2,I4,I7 |
| T2 | . | Implement Radxa provisioning daemon | V1,V3,V4,V6,V8,I4,I6 |
| T3 | . | Implement Radxa recovery PTY | V1,V2,V7,I4 |
| T4 | . | Create HIG known-device UI | V5,V6,V13,I1,I5 |
| T5 | . | Create HIG BLE provisioning UI | V1,V3,V4,V6,V8,V13,I2 |
| T6 | . | Create HIG terminal transports | V5,V7,V13,I3 |
| T7 | . | Seed and deploy current Radxa | V1,V2,V4,V6,I4,I5 |
| T8 | . | Verify current-board workflows | V1,V2,V3,V4,V5,V6,V7,V8,V9,V13 |
| T9 | . | Implement USB Ethernet recovery | V5,V8,V11,V12,I7,I8 |
| T10 | . | Verify USB fallback on current board | V9,V11,V12,I8 |

## §B Bugs

| id | date | cause | fix |
| --- | --- | --- | --- |
