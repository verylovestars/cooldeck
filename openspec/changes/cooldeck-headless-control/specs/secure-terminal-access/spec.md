## ADDED Requirements

### Requirement: Verified SSH terminal
The app SHALL use SSH when the owner explicitly selects a verified Wi-Fi, Tailscale, or USB Ethernet SSH route. It SHALL render the remote PTY through a Ghostty-compatible terminal surface and SHALL verify the pinned SSH host key before opening the session. A saved SSH route SHALL NOT be required to select the direct Bluetooth terminal.

#### Scenario: Verified Tailscale terminal
- **WHEN** a known board has a reachable Tailscale address and presents its pinned host key
- **THEN** the app opens a remote SSH PTY in the terminal surface

### Requirement: Authorized direct Bluetooth PTY
The board SHALL open its Bluetooth PTY only on the existing mutually authenticated current-owner connection and after validating a fresh owner signature plus explicit foreground consent. The PTY SHALL use framed, bounded, flow-controlled input/output; explicit close; disconnect and background cleanup; and idle expiration. It SHALL remain directly discoverable from the device terminal controls without requiring an SSH endpoint, Wi-Fi, or Tailscale. A bootstrap or recovery-QR connection SHALL NOT open a terminal.

#### Scenario: Direct Bluetooth terminal
- **WHEN** the current owner has an authenticated Bluetooth connection and explicitly consents to root-equivalent access
- **THEN** the board opens the cooldeck-admin PTY on that connection and the app renders its framed output without SSH configuration

#### Scenario: BLE disconnect
- **WHEN** the authenticated Bluetooth connection disconnects
- **THEN** the board closes the PTY and releases its session resources

#### Scenario: Non-owner connection
- **WHEN** the app has no authenticated current-owner connection or is using a recovery QR
- **THEN** Bluetooth terminal opening remains disabled and no consent or terminal request is produced

#### Scenario: Shell startup fails
- **WHEN** the authorized shell cannot establish its working directory, controlling PTY, or execute its fixed shell binary
- **THEN** the board reports no successful terminal open and tears down the failed session

#### Scenario: Owner-approved administrator policy
- **WHEN** the owner confirms the direct Bluetooth terminal under the selected passwordless-sudo policy
- **THEN** the shell runs in a separate administrator account with unrestricted sudo, the app discloses root-equivalent authority, and no automatic command transcript is persisted

#### Scenario: Renderer or owner session is invalidated
- **WHEN** the terminal surface or owning authenticated session disappears while output is being parsed
- **THEN** the app issues no stale output credit, discards unsent input, and terminates the Bluetooth terminal without automatic replay

### Requirement: Distinct terminal transport state
The app SHALL identify whether each terminal session uses SSH or direct Bluetooth and SHALL not silently switch between them.

#### Scenario: SSH route fails
- **WHEN** the app cannot establish a verified SSH route
- **THEN** it reports the failed route and does not open Bluetooth automatically; the owner may separately select and consent to the direct Bluetooth terminal
