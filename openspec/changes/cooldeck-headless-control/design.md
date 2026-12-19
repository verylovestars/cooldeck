## Context

CoolDeck manages headless Linux boards from an iPhone. Current validation target is the reachable Radxa Zero; later boards may differ in BLE, NetworkManager, USB gadget, Tailscale, and SSH capabilities. The board has working BlueZ, NetworkManager, Tailscale, OpenSSH, and one USB device controller. No primary flow may require HDMI or UART.

## Goals / Non-Goals

**Goals:**

- Give owner a trusted, cable-free first-connect path for Wi-Fi and Tailscale.
- Preserve a reliable SSH terminal over Wi-Fi, Tailscale, and USB Ethernet.
- Preserve a bounded BLE terminal when every network path and physical console is unavailable.
- Keep device protocol and iOS records hardware-neutral.
- Design iOS flows in Pencil before SwiftUI implementation; meet Apple HIG accessibility expectations.

**Non-Goals:**

- General arbitrary Bluetooth-device control.
- Multi-user/shared device records, cloud sync, App Store release, and non-Radxa deployment validation.
- Treating every USB connector as a gadget-capable recovery port.
- Persistent Tailnet credentials or an unauthenticated BLE shell.

## Decisions

### Trust model: bootstrap QR plus owner key

Image preparation generates a random 256-bit bootstrap/recovery secret and QR enrollment record. On first BLE connection, phone and board authenticate an encrypted session and bind an owner public key. The owner private key remains in the iOS Keychain. Normal management and BLE recovery PTY access require owner authentication. The saved QR additionally authorizes explicit ownership recovery after phone loss: confirm replacement, prove the new key, atomically replace authorization, and invalidate previous owner sessions.

The QR is an offline recovery master credential, not a direct console login. Anyone holding it can reclaim the board, including a former owner; keep it private. Normal owner status uses TLS 1.3 mutual certificate authentication with exact board and current-owner leaf pins and never presents the QR PSK. Enrollment/recovery use the existing TLS 1.3 external-PSK bootstrap plus a bounded ES256 JWS proof from the proposed owner key, tied to board ID, session challenge, operation, request ID, certificate digest and expected ownership epoch. `protocol/ownership-profile.json` defines the reviewed implementation contract; release still requires cross-platform cryptographic and lifecycle verification.

Alternative: Just Works pairing. Rejected: no owner authentication. Alternative: display-based passkey. Rejected: headless board. Alternative: cloud identity. Deferred: conflicts with offline recovery.

Ownership mutation uses a stable interprocess lock, expected-epoch comparison and atomic fsynced replacement. Ambiguous persistence failure fences the whole service, not merely the current session. The iPhone persists a pending identity before sending a claim or recovery request and retains its old active identity until fresh mutual-TLS status proves the new identity. A lost acknowledgment cannot discard the only usable private key. Existing board pins never change silently. Read-only status may use fresh TLS CertificateVerify; future management mutations and terminal setup still require their separately reviewed request-signature profile.

### Portable capability model

`cooldeckd` probes BlueZ peripheral support, NetworkManager, Tailscale, OpenSSH, and USB device controllers at startup and reports an explicit capability document. Per-board adapters map physical ports to controllers. Unsupported functions are unavailable, never guessed from model names or port count.

Alternative: Radxa-specific scripts. Rejected: blocks later boards and hides unsupported hardware.

### Transports

BLE provides onboarding and recovery. Wi-Fi/Tailscale and USB Ethernet carry ordinary SSH. The app selects SSH when a verified route exists; BLE PTY is fallback only. USB recovery uses standard USB Ethernet on a discovered device-capable controller. The current Radxa's USB 2.0 OTG/power port is eligible; its host-only port is not.

BLE PTY uses bounded binary frames, credit flow control, resize events, output sequence numbers, explicit close, disconnect cleanup, and idle expiration. It starts an admin account PTY, not a process that interpolates app input into shell commands. Board policy decides which privileged commands that account may run.

Alternative: BLE as normal SSH replacement. Rejected: lower bandwidth and weaker background behavior. Alternative: raw USB serial. Rejected: USB Ethernet reuses verified SSH host-key and terminal handling.

### Privileged operations

Provisioning is typed board API: Wi-Fi scan, Wi-Fi join/forget, current state, and Tailscale enrollment. `cooldeckd` calls NetworkManager through D-Bus and invokes no shell built from SSID or password strings. User selected Tailscale browser approval on 2026-09-06: no auth keys enter CoolDeck. `protocol/tailscale-profile.json` defines current-owner signed login, fixed socket-activated root helper, prepare/commit authority fence, same-process notification subscription and POST, bounded strict URL delivery, and native lifecycle handling. Existing nodes remain unchanged. Tailscale/browser may retain or reuse a URL for days; clearing app references does not revoke approval. Only authenticated observed connected state establishes success.

Wi-Fi scan/join use the reviewed `protocol/wifi-profile.json` ES256 JWS domain over the existing pinned owner TLS connection. Parameters exist only inside signed payload bytes. Sequence remains the shared UInt32 range; owner epoch remains Int32-bounded. Authority is checked again at NetworkManager submission after asynchronous discovery. One 45-second backend budget includes all prerequisites and observation; 16 KiB response bounds and a 110-second client deadline preserve existing BLE limits.

Join outcome is connected, failed or unknown. An accepted activation may complete after disconnect or timeout; no automatic retry or rollback promise. Native confirmation freezes interface, SSID bytes, security and connection identity. Password input is cleared on submit/cancel/background/disconnect, while NetworkManager explicitly retains the system-wide profile/password and may autoconnect later.

The dedicated cooldeck service user receives only the three named NetworkManager Polkit actions needed for scanning, activation and system-profile creation. These OS privileges are broader than Wi-Fi scan/join: compromise of that account can control other connections. The authenticated daemon operation allowlist supplies the narrower remote boundary. User-restricted profiles are unsuitable because NetworkManager requires an active logged-in user for nonempty connection.permissions.

### iPhone persistence and UI

The ordinary device store contains display state only: board ID, owner key reference, BLE identity, SSH host-key fingerprint, Tailnet node/IP, capabilities, and last-known state. Keychain holds bootstrap material, owner private key, and SSH credentials. Pencil supplies the approved interaction model for Known Devices, onboarding, device detail, and terminal before SwiftUI work. Views use native navigation, system controls/colors, Dynamic Type, VoiceOver labels/actions, and safe areas.

## Risks / Trade-offs

- [USB-C iPhone compatibility and power budget vary] → Verify USB Ethernet with target iPhone and a separately powered board before calling USB recovery complete.
- [QR record is a physical secret] → Treat label as recovery material; bind owner key during initial enrollment and require owner signatures thereafter.
- [BLE full-screen terminal is slow] → Keep SSH primary; frame, credit-limit, and expire BLE PTY.
- [Lost owner iPhone] → Use authenticated QR ownership recovery; no HDMI, UART, or existing IP route required.
- [NetworkManager or USB ConfigFS differs across boards] → Capability model reports unsupported functions; do not emulate unavailable hardware.

## Delivery slices and dependencies

Keep one OpenSpec change and the existing task groups. Slices reference those tasks rather than duplicate their checklists.

| Slice | Deliverable | Tasks | Prerequisites |
| --- | --- | --- | --- |
| A | Shared protocol and capability contract | 1.1–1.4 | None |
| B | Radxa daemon, provisioning, and BLE recovery PTY | 2.1–2.5 | A |
| C | Approved Pencil iOS design | 3.1–3.2 | None; reconcile capability and protocol details with A before approval |
| D | iOS management app and terminal | 4.1–4.5, 4.7 | A, B, approved C |
| E | USB Ethernet recovery, board and app | 2.6, 4.6 | A and capability layer in B; app integration uses D |
| F | Current-board deployment and end-to-end acceptance | 5.1–5.5 | B, D, E |

```mermaid
flowchart LR
    A[Protocol and capabilities] --> B[Radxa daemon]
    A --> D[iOS app]
    C[Pencil design] --> D
    B --> D
    A --> E[USB recovery]
    B -->|Capability layer ready| E
    D -->|App integration| E
    B --> F[Current-board acceptance]
    D --> F
    E --> F
```

- A and C can start independently. C must incorporate the final A contract before design approval.
- USB board work in E can run alongside D once A and B's capability layer are ready; only its app integration waits for D.
- Task-group order is not a global execution barrier. Follow the prerequisites above and check off each task only once.
- Deploy incrementally for hardware smoke checks; F completes only after all current-board acceptance paths pass.
- Keep shared wire formats, identity rules, and capability schemas owned by A. Changes to those contracts require updating affected slices before further integration.

## Migration Plan

1. Build and deploy `cooldeckd` to current Radxa through existing SSH.
2. Seed its bootstrap secret and generate/store current-board QR record.
3. Install development iPhone app, enroll board, and bind owner key.
4. Verify Wi-Fi change, Tailscale enrollment, verified SSH terminal, BLE PTY, and USB Ethernet recovery.
5. Remove legacy `SPEC.md` after OpenSpec artifacts pass validation; OpenSpec becomes planning source of truth.

Rollback: restore the prior daemon package/service configuration while preserving QR identity, board certificate, ownership epoch/record, iPhone Keychain credentials and existing NetworkManager profiles. Do not remove enrollment state or silently reset ownership. Any credential reset requires a separate explicitly confirmed recovery operation.

## Open Questions

- Which iPhone model/connector will validate USB Ethernet and external power injection?
- What exact privileged command policy belongs to the BLE admin account?
- Owner/recovery profile received independent board and iPhone security reviews; classification, exact-pin/self-signature verification, persistence fencing, pending-key lifecycle and final-indication acknowledgment requirements are captured in `protocol/ownership-profile.json`. Runtime release gates remain open until implementation verification.
