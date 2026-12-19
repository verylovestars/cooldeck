## ADDED Requirements

### Requirement: Device-capable USB recovery
The board SHALL expose USB recovery only through USB device controllers discovered at runtime. For each supported controller, it SHALL offer a standard USB Ethernet gadget with deterministic local addressing and report observed link/address state.

#### Scenario: Eligible OTG controller
- **WHEN** the board discovers an available USB device controller and a host connects
- **THEN** the board configures USB Ethernet and reports the observed interface and address state

#### Scenario: No eligible controller
- **WHEN** the board has no available USB device controller
- **THEN** the capability report marks USB recovery unavailable without changing BLE, Wi-Fi, or Tailscale state

### Requirement: USB transport preserves trust
USB Ethernet SHALL carry the existing authenticated management and verified SSH interfaces. USB connection alone SHALL NOT authorize device management, bypass owner signatures, or accept an unknown SSH host key.

#### Scenario: USB terminal connection
- **WHEN** the app reaches a known board over USB Ethernet
- **THEN** it applies the same pinned-host-key verification before opening SSH terminal access

### Requirement: Separate power awareness
The board SHALL report USB recovery readiness independently from board power state. The app SHALL present power insufficiency as a recovery-link failure and SHALL not claim a successful USB connection before Ethernet link state is observed.

#### Scenario: Underpowered USB host
- **WHEN** USB attachment does not produce a configured Ethernet link
- **THEN** the app reports USB recovery unavailable and retains all other transport state unchanged
