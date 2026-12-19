## ADDED Requirements

### Requirement: Per-device bootstrap enrollment
The image-preparation workflow SHALL generate a unique random 256-bit bootstrap secret for every board and emit a matching QR enrollment record. The board SHALL accept bootstrap authentication only through a PSK-authenticated encrypted session and SHALL expose no management action before that session completes.

#### Scenario: Initial QR enrollment
- **WHEN** the owner scans the matching QR record and connects to an unclaimed board
- **THEN** the app and board establish an encrypted bootstrap session and the board accepts only enrollment and initial provisioning operations

#### Scenario: Incorrect QR record
- **WHEN** a phone presents a bootstrap credential that does not match the board
- **THEN** the board rejects the session without returning management state or accepting commands

### Requirement: Owner identity binding
During initial enrollment, the board SHALL bind one owner signing public key supplied by the encrypted bootstrap session. After binding, the board SHALL require a fresh signature from that owner key for management operations and BLE recovery terminal setup.

#### Scenario: Bound owner controls board
- **WHEN** an enrolled phone signs a management request with the bound owner key
- **THEN** the board verifies the signature before processing the request

Read-only status is the sole session-signature exception: a normal owner status session SHALL use TLS 1.3 mutual certificate authentication with fresh CertificateVerify and exact board/owner certificate pins, without presenting the QR PSK. This does not authorize future management mutations or terminal setup without their separately reviewed per-request signatures.

#### Scenario: Owner status without master credential
- **WHEN** a saved owner reconnects for read-only status
- **THEN** both peers verify the exact pinned leaf certificates and the board verifies the current owner epoch before responding, without QR PSK authentication or automatic downgrade

#### Scenario: Interrupted binding acknowledgment
- **WHEN** ownership commits but the phone loses the success response
- **THEN** its staged owner key and board pin remain in Keychain and it can prove the staged identity through a new mutual-TLS session before promoting it to active

#### Scenario: Ambiguous ownership persistence
- **WHEN** an ownership update encounters an ambiguous write, rename, or directory-sync failure
- **THEN** the service fences every session until authoritative state is reloaded and validated, and never reports successful binding from uncertain memory state

#### Scenario: Bootstrap secret cannot reopen console
- **WHEN** a board already has an owner key and a client presents only the bootstrap QR credential
- **THEN** the board refuses management and recovery-terminal access

### Requirement: Offline QR ownership recovery
The saved per-device QR secret SHALL authorize an explicit encrypted ownership-recovery flow without the previous phone, network access, HDMI, or UART. Recovery SHALL require user confirmation and proof of the new owner key, atomically replace owner authorization, and invalidate prior owner sessions. Possession of the QR SHALL NOT directly open a console; the replacement owner SHALL authenticate before management access.

#### Scenario: Replacement phone recovers board
- **WHEN** the user authenticates with the matching QR secret and confirms ownership replacement
- **THEN** the board binds the replacement owner key and rejects the previous owner credentials and sessions

#### Scenario: Incorrect recovery secret
- **WHEN** recovery authentication fails
- **THEN** existing ownership and sessions remain unchanged

The implementation profile in `protocol/ownership-profile.json` SHALL govern bounded ES256 JWS proof of the proposed key, connection-specific challenge binding, atomic expected-epoch replacement, and final indication acknowledgment. Recovery SHALL preserve the immutable QR and board certificate. A previous owner retaining the QR still holds recovery authority; revoking an owner key alone does not revoke that master credential.

### Requirement: Known device identity pinning
The app SHALL persist board ID, owner-key reference, SSH host-key fingerprint, BLE identity, capability state, and Tailnet endpoint as one known-device record. The app SHALL block SSH connection when the observed host key differs from the pinned fingerprint until explicit re-enrollment.

#### Scenario: Changed SSH host key
- **WHEN** a known board presents an SSH host key different from its stored fingerprint
- **THEN** the app blocks terminal connection and presents a re-enrollment path
