## ADDED Requirements

### Requirement: Explicit board capabilities
`cooldeckd` SHALL discover and report BLE peripheral, NetworkManager, Tailscale, OpenSSH, and USB device-controller capabilities. It SHALL report unsupported capabilities as unavailable and SHALL NOT infer support from a board name or USB connector count.

#### Scenario: Host-only USB port
- **WHEN** a board has a USB host-only connector without a corresponding USB device controller
- **THEN** the capability report excludes that connector from USB recovery targets

#### Scenario: Fragmented SSH identification
- **WHEN** a local SSH listener splits its identification line across TCP reads or sends bounded notice lines first
- **THEN** the capability probe reads the complete bounded identification under a fixed deadline, reports observed OpenSSH readiness without claiming host-key verification, and closes its probe connection

#### Scenario: Invalid or interrupted SSH probe
- **WHEN** a listener sends incomplete, malformed or oversized identification, times out, or resets during cleanup
- **THEN** invalid identification never becomes available, and bounded cleanup failure does not erase an otherwise valid observation or abort the remaining capability report

### Requirement: Typed Wi-Fi management
The board SHALL provide authenticated operations to scan Wi-Fi, join a selected network, forget a connection, and query observed network state. It SHALL invoke NetworkManager through typed APIs and SHALL NOT interpolate SSID or passphrase values into shell commands or logs.

#### Scenario: Wi-Fi join succeeds
- **WHEN** an authorized owner submits valid network data
- **THEN** the board activates the connection and returns observed SSID, connection state, and assigned address

#### Scenario: Wi-Fi join fails
- **WHEN** NetworkManager cannot activate the requested network
- **THEN** the board returns the observed failure state without logging the supplied passphrase

Wi-Fi scan and join SHALL follow `protocol/wifi-profile.json`: pinned owner mutual TLS plus a current-owner ES256 request signature binding the exact parameters, board, session challenge, epoch and shared request sequence. QR-authenticated sessions SHALL NOT scan or join. NetworkManager configuration changes SHALL require an explicit iPhone Join confirmation.

#### Scenario: Replay or changed join parameters
- **WHEN** a request is unsigned, altered, replayed, bound to another session, or signed by a revoked owner
- **THEN** no NetworkManager scan or activation is submitted

#### Scenario: Authority changes during discovery
- **WHEN** a connection disconnects or its owner is revoked while asynchronous device discovery is pending
- **THEN** a final live-session and current-owner check prevents subsequent scan or activation submission

#### Scenario: Uncertain activation outcome
- **WHEN** activation was submitted but its result is lost, times out, or cannot be observed before the total deadline
- **THEN** the app reports unknown outcome without automatic retry or rollback claims and requires fresh authenticated observations before another explicit Join

#### Scenario: Bounded scan results
- **WHEN** a scan finds more results than can be returned within the reviewed entry and frame bounds
- **THEN** the board returns a bounded strongest-first result with a truthful truncation indicator

#### Scenario: Network identity and security selection
- **WHEN** a user selects an access point
- **THEN** the app preserves exact SSID bytes, does not label protected unsupported networks as open, and confirms the frozen interface, network, security and connection before sending

#### Scenario: Automatic supported security on a mixed personal network
- **WHEN** an access point advertises both SAE and PSK
- **THEN** the app defaults to Automatic personal security (NetworkManager wpa-psk), delegates capability-aware WPA2/WPA3 negotiation to the board, retains an explicit WPA3-only option, discloses that Automatic permits WPA2, and signs exactly the confirmed policy
- **AND** changing mode invalidates credentials and confirmation; unsupported choices and automatic fallback after failure are forbidden

#### Scenario: WPA3-only access point
- **WHEN** an access point advertises SAE without PSK
- **THEN** the app does not offer compatible PSK as an alternative or relabel the network open

#### Scenario: Headless network persistence
- **WHEN** an authorized Join creates a profile
- **THEN** NetworkManager retains the system-wide profile and password for reconnection, existing profiles remain intact, and the app discloses possible later NetworkManager autoconnection without claiming secure erasure or application retry

### Requirement: Fresh post-Join observations
The iPhone SHALL distinguish the result of a requested Join from later observed connectivity. It SHALL label observations with their age and distinguish NetworkManager activation, address assignment, disconnection, failure and unavailable states. Current-owner connections SHALL receive board-driven Wi-Fi observations during and after operations, replacing the one-minute native polling window. Follow-up observations SHALL NOT erase newly entered credentials unless their selected interface becomes unavailable, or convert a failed Join into success merely because a saved profile reconnected.

#### Scenario: Saved profile reconnects after failed Join
- **WHEN** the requested activation fails and NetworkManager subsequently reconnects a saved profile
- **THEN** the visible Join failure remains distinct from the automatically refreshed network name, address and connection state, without another activation request or a manual Refresh

#### Scenario: Activation remains in progress
- **WHEN** an authenticated observation reports preparation, association or address assignment
- **THEN** the app shows the corresponding transitional state rather than claiming disconnection or successful activation

#### Scenario: Follow-up overlaps new credential entry
- **WHEN** a read-only follow-up response arrives after the user starts entering a new network password or confirmation
- **THEN** the entry remains intact while current observations update, and no Join is submitted automatically

### Requirement: Live authenticated operation observations
The board SHALL emit bounded, session-bound `wifi.update` events after the first current-owner status response as specified in `protocol/ble-transport.json`. The native dashboard and management sheet SHALL observe model changes without navigation or manual Refresh. Events SHALL update observations and running progress without completing an operation, extending its absolute deadline or overwriting a terminal result. Bootstrap sessions SHALL NOT receive this stream. Manual status refresh SHALL remain available.

#### Scenario: Parent screen remains open
- **WHEN** a nested Wi-Fi observation changes from disconnected to address assignment while the parent screen remains open
- **THEN** that existing screen renders the new state without being recreated

#### Scenario: Progress arrives before completion
- **WHEN** a matching current-owner event reports an observation during a pending Wi-Fi operation
- **THEN** the app displays board progress and observed state while the operation remains pending until its terminal reply or original deadline

#### Scenario: Backpressured observation changes once
- **WHEN** network state changes while an indication or TLS output remains pending and then stays unchanged
- **THEN** the observer resamples after output clears and emits that changed state without an unbounded event queue

#### Scenario: Observation overlaps a terminal reply
- **WHEN** an observation spans an operation or manual-status revision change
- **THEN** the board discards the older sample rather than enqueueing it after the newer reply

#### Scenario: Unknown outcome receives live observation
- **WHEN** no operation is pending and a usable null-context owner event arrives after an unknown outcome
- **THEN** the fresh-observation gate may clear for another explicit user decision, but the unknown history remains and Forget still requires explicit saved-list reload

#### Scenario: Invalid or revoked stream
- **WHEN** authority is revoked, the session changes, or a frame violates binding, context, sequence or size constraints
- **THEN** the stream closes without new effects or success claims and any pending mutation remains unknown

#### Scenario: Split and coalesced frames
- **WHEN** valid event and reply frames span TLS reads or share a read
- **THEN** the client processes individual bounded LF frames in order without rejecting valid coalescing or accepting unsolicited ordinary replies

### Requirement: Scoped confirmed saved-profile removal
Saved Wi-Fi listing and Forget SHALL use the same current-owner TLS and ES256 request binding as scan/join. Listing SHALL return only bounded, validated UUID/SSID/interface/active metadata, never NetworkManager settings or secrets. Forget SHALL require explicit native confirmation of the frozen profile UUID and exact SSID bytes. The backend SHALL revalidate that profile immediately before guarded deletion, delete the saved profile before deactivating only connections with its UUID, and report success only after complete saved-profile and active-connection inventories establish both absences within the total deadline.

#### Scenario: Another profile remains connected
- **WHEN** an owner confirms Forget for one saved Wi-Fi profile
- **THEN** the backend removes that profile and deactivates its matching active connection without deleting or deactivating another UUID

#### Scenario: Owner authority disappears after deletion
- **WHEN** ownership is revoked or the originating BLE session disconnects between Delete and DeactivateConnection
- **THEN** no subsequent mutation is submitted, no unauthorized response is returned, and the phone treats the interrupted mutation as unknown

#### Scenario: Lost deletion acknowledgment
- **WHEN** deletion was submitted but its acknowledgment or later absence observation is unavailable
- **THEN** the app reports unknown rather than success, does not retry the mutation, and requires fresh owner status plus an explicit saved-profile reload before another native Forget confirmation

#### Scenario: Selected profile changed during discovery
- **WHEN** a selected UUID no longer refers to the expected Wi-Fi SSID when reread immediately before deletion
- **THEN** Forget fails without any mutation and asks for a fresh profile selection

#### Scenario: Bounded listing is incomplete
- **WHEN** the saved-profile list omits entries due to bounds or unreadable/malformed metadata
- **THEN** the response marks it truncated and the backend never uses that capped display list to infer that a profile is absent

### Requirement: Owner-confirmed Tailscale browser approval
The board SHALL accept only an empty-parameter `tailscale.login` request signed by the current owner within pinned owner mTLS. Bootstrap access SHALL NOT reach the helper. The fixed root helper SHALL verify Linux peer credentials, serialize transactions, enforce independent input/watch/time bounds, and permit only the read and login-interactive LocalAPI operations in `protocol/tailscale-profile.json`. No auth-key entry, logout, profile reset, operator grant, or package installation accompanies login.

#### Scenario: Signed-out board requests approval
- **WHEN** a foreground owner confirms a request bound to the current board, owner and session
- **THEN** the helper subscribes to fresh BrowseToURL notifications before the frontend rechecks authority and commits; it immediately rechecks profile/state/control-server eligibility before one login-interactive POST
- **AND** the exact allowlisted login.tailscale.com URL is delivered only to that owner; link delivery and browser return are not connection success

#### Scenario: Configured node or changed prerequisites
- **WHEN** Tailscale is connected, stopped, or otherwise not signed out, or its profile/control server changes before commit
- **THEN** no login POST occurs; the helper reports observed unchanged state or a coarse error without replacing configuration
- **AND** a residual external Tailscale-client race between final inspection and POST is disclosed, not represented as atomic

#### Scenario: Interrupted request or browser lifecycle
- **WHEN** acknowledgment is lost after submission, or the app backgrounds/disconnects
- **THEN** the app clears its URL and frozen consent, rejects late responses, retains unknown submission outcome, and requires fresh owner observation before another request; no automatic retry occurs
- **AND** Tailscale/browser state may persist and approval may complete independently; CoolDeck never promises URL revocation, single use, or erasure of Tailscale-owned credentials

### Requirement: Tailscale installation when absent
The board SHALL distinguish Tailscale not installed, installed but stopped, signed out, and connected states. On supported operating systems, an authenticated owner SHALL be able to explicitly confirm installation through an official package source. Installation SHALL require package-network access, preserve existing networking and installations, and report observed completion or failure before enrollment.

#### Scenario: Fresh supported board
- **WHEN** an authorized owner confirms installation on a supported board with package-network access
- **THEN** the board installs Tailscale from the official source, starts its service, and reports readiness for enrollment only after observing it

#### Scenario: Missing prerequisites
- **WHEN** the board is offline or its operating system is unsupported
- **THEN** installation reports the unmet prerequisite without changing existing BLE, Wi-Fi, SSH, or Tailscale configuration

#### Scenario: Existing installation
- **WHEN** Tailscale is already installed
- **THEN** CoolDeck reports its current state without automatically reinstalling it or logging out the node
