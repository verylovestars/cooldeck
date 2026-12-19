# CoolDeck protocol v1

The wire contract between the iPhone app (`ios/CoolDeck/`) and the board daemon (`daemon/cooldeckd/`). They share no code, so this file and the fixtures keep them compatible. [SPEC.md](../SPEC.md) explains the system around it.

Nothing here ships with the app or the daemon. Change this file, both implementations and the fixtures together.

## Fixtures

| File | Contents |
| --- | --- |
| `fixtures.json` | valid and invalid QR records, binary terminal frames |
| `ownership-fixtures.json` | test keys and certificates, signed `owner.enroll` and `owner.recover` requests |
| `owner-request-fixtures.json` | one signed request for each owner operation |
| `legacy-owner-status.json` | an owner status from a daemon that predates the `ssh` field |

All keys, secrets and signatures are public test values. Never provision a board with them. Do not regenerate them to make a test pass.

## Encoding

- A message is one UTF-8 JSON object followed by LF, sent inside TLS. Read boundaries have no meaning: messages can be split or joined.
- Reject duplicate keys (including escaped equivalents), unknown request fields, non-finite numbers, and booleans or fractions where an integer is expected.
- `base64url` means canonical and unpadded. `hex` means lowercase.
- A message that breaks these rules closes the session. It gets no error reply.

| Limit | Bytes, including LF |
| --- | --- |
| Any message | 32,768 |
| Wi-Fi response or event | 16,384 |
| Tailscale or USB response | 4,096 |
| Terminal frame message | 2,048 |

## Bluetooth

| Item | Value |
| --- | --- |
| Service | `d47c0001-7d53-4b90-a0de-1c2b3e4f5061` |
| RX, write with response | `d47c0002-7d53-4b90-a0de-1c2b3e4f5061` |
| TX, indicate | `d47c0003-7d53-4b90-a0de-1c2b3e4f5061` |

The characteristics carry ordered raw TLS bytes in chunks of at most `min(180, MTU - 3)`. The phone subscribes to TX before it sends the ClientHello. The board sends the next chunk only after the previous indication is confirmed.

Limits: one connection, 65,536 queued bytes per direction, 30 seconds for the handshake, 120 seconds idle, 10 seconds per indication.

## TLS

TLS 1.3 only, `TLS_AES_128_GCM_SHA256`, X25519. No early data, tickets or resumption. PSK mode uses `psk_dhe_ke`.

| `authorization` | Authentication | Operations |
| --- | --- | --- |
| `bootstrap-read-only` | external PSK: identity is `board_id`, key is the decoded QR secret. No peer certificate | `status`, `owner.enroll`, `owner.recover` |
| `owner` | mutual certificates. Each side compares the exact peer DER with its pin | `status` and all owner operations |

Certificates are self-signed P-256 with ECDSA-SHA256, at most 4,096 bytes of DER, valid from 2020-01-01 to 2120-01-01 UTC. They need `CA=false`, key usage `digitalSignature` without `keyCertSign`, and exactly one extended key usage: `serverAuth` for the board, `clientAuth` for the owner.

## QR record

```json
{"version":1,"board_id":"<32 hex>","bootstrap_secret":"<base64url of 32 bytes>"}
```

At most 512 bytes, with exactly these fields.

## Requests and responses

```json
{"version":1,"id":1,"operation":"status"}
```

`id` starts at 1 on each connection, rises by exactly one per request, and ends at 4294967295 without wrapping. All operations share the sequence.

Every response has `version`, `id`, `ok`, `board_id` and `authorization`. All except `status` also have `operation`. `ok: true` means the request was handled, not that the change succeeded: read the result object. `ok: false` adds only `error`, a fixed code.

### Signed proofs

A proof is a compact JWS with ES256 and a 64-byte `R||S` signature, checked over the original encoded bytes. Limits: 4,096 characters in total, 256 bytes of decoded header, 2,048 bytes of decoded payload. The header has exactly `alg` and `typ`.

| | Ownership | Owner operations |
| --- | --- | --- |
| `typ` | `cooldeck-owner-proof+jws` | `cooldeck-owner-request+jws` |
| Signed by | the proposed owner key | the current owner key |
| Operation field | `action` | `operation` |
| Request fields | `version`, `id`, `operation`, `owner_certificate`, `proof` | `version`, `id`, `operation`, `proof` |

Both payloads contain `version`, `board_id`, the operation field, `challenge`, `epoch`, `request_id` and `certificate_sha256`. Owner operations add `parameters`, which appear only inside the signed payload. Every value must match the session, the request and the signing certificate.

`challenge` is 32 random bytes, new for each TLS connection, taken from `status`. `epoch` is the current owner epoch, from 0 to 2147483647.

### `status`

Adds these objects:

| Field | Contents |
| --- | --- |
| `ownership` | `state` (`unclaimed`, `owned`), `epoch`, `challenge`, `board_certificate` (base64url DER), `owner_fingerprint` (hex SHA-256 or null) |
| `capabilities` | `version`, `capabilities`, `controllers` |
| `wifi` | `{devices}`, or `{state: "unavailable", reason}` |
| `tailscale` | `state` and observed details |
| `ssh` | see below |

`capabilities` always has `ble_peripheral`, `network_manager`, `tailscale`, `openssh` and `usb_recovery`. Each is `{status, reason}`, where `status` is `available`, `unavailable` or `unknown`. `reason` is null when available, otherwise one of `not_probed`, `not_supported`, `service_unavailable`, `permission_denied`, `no_device_controller`, `controller_busy`, `network_helper_unavailable`.

`controllers` lists at most 32 discovered USB device controllers as `{id, port_label}`.

A Wi-Fi device has `interface`, `state`, `state_reason`, `managed`, `ssid_hex`, `connection_uuid` and `addresses` (`{address, prefix}`). `state` uses NetworkManager's numbers; 100 is connected.

`ssh.state` is one of:

| State | Other fields |
| --- | --- |
| `owner_required` | `reason`. The only state a bootstrap session receives |
| `blocked` | `reason`: `account_unavailable` or `host_key_unavailable` |
| `no_route` | `reason: "no_observed_route"`, `account`, `port`, `host_key_fingerprint`, empty `routes` |
| `ready` | the same, with a null `reason` and 1 to 16 `routes` |

A route is `{kind, host, source}` with `source: "authenticated-board-status"`. The app accepts the kinds `tailscale`, `wifi` and `usb`; the daemon sends the first two. `host_key_fingerprint` is `SHA256:` followed by padded base64.

An owner status without `ssh` comes from an older daemon. The app accepts it but keeps SSH disabled. A present but invalid `ssh` is rejected.

### `owner.enroll`, `owner.recover`

Allowed once per bootstrap session, after a `status`. Enroll needs an unclaimed board and recover an owned one. Success adds the new `epoch` and `owner_fingerprint`. The board closes the connection once the response is confirmed.

A lost response does not undo the change. The app proves the result by reconnecting with the new key.

## Owner operations

| Operation | Parameters | Result field |
| --- | --- | --- |
| `wifi.scan` | `interface` | `scan` |
| `wifi.join` | `interface`, `ssid_hex`, `security`, `password` | `join` |
| `wifi.saved` | none | `saved` |
| `wifi.forget` | `connection_uuid`, `ssid_hex` | `forget` |
| `tailscale.install` | none | `install` |
| `tailscale.login` | none | `login` |
| `usb.enable` | `controller`, `external_power_confirmed: true` | `usb` |
| `usb.status`, `usb.disable` | `controller` | `usb` |
| `terminal.open` | `columns`, `rows` | `terminal` |

| Deadline in seconds | Daemon | App |
| --- | --- | --- |
| Wi-Fi | 45 | 110 |
| Tailscale install | 90 | 110 |
| Tailscale login | 20 | 90 |
| USB | 20 | 30 |
| Open terminal | 10 | 15 |

`unknown` and `outcome_unknown` mean the change was submitted but its result was not observed. Never retry automatically.

### Wi-Fi

- `interface`: 1 to 15 characters from `A-Z a-z 0-9 _ . : -`.
- `ssid_hex`: 1 to 32 bytes as hex. Scan results may have an empty one for hidden networks.
- `security` and `password`: `open` with null; `wpa-psk` with 8 to 63 printable ASCII characters or 64 hex digits; `sae` with 1 to 63 UTF-8 bytes and no NUL.

| Result | Fields |
| --- | --- |
| `scan` | `interface`, `networks` (at most 64, strongest first), `truncated` |
| `join` | `success`, `outcome` (`connected`, `failed`, `unknown`), `error`, `observed` |
| `saved` | `profiles` (at most 64), `truncated` |
| `forget` | `connection_uuid`, `success`, `outcome` (`forgotten`, `failed`, `unknown`), `error`, `profile_absent`, `active_absent`, `observed` |

A network has `ssid_hex`, `bssid`, `strength`, `frequency`, `flags`, `wpa_flags` and `rsn_flags`. A profile has `connection_uuid`, `ssid_hex`, `interface` (or null) and `active`.

`observed` has the shape of `wifi` in `status`. The two absence fields are true, false, or null when not observed. `error` is null only on success.

Errors: `service_unavailable`, `permission_denied`, `wifi_device_not_found`, `wifi_unavailable`, `scan_timeout`, `operation_timeout`, `invalid_ssid`, `unsupported_wifi_security`, `unexpected_password`, `invalid_password`, `activation_failed`, `activation_timeout`, `outcome_unknown`, `observation_unavailable`, `wifi_response_too_large`, `backend_rejected`, `timeout`, `not_found`, `connection_not_found`, `not_wifi_connection`, `profile_changed`, `invalid_connection_uuid`, `forget_not_observed`.

### `wifi.update` event

Sent to owner sessions after the first `status`, until a terminal opens or the session ends. Sampled at most once a second and sent only on change or after a request.

Fields: `version`, `event`, `board_id`, `authorization`, `challenge`, `epoch`, `sequence`, `request_id`, `operation`, `phase`, `wifi`.

- `sequence` starts at 1 and rises by exactly one.
- During a Wi-Fi request, `phase` is `running`, and `request_id` and `operation` name that request. Otherwise `phase` is `observed` and both are null.
- An event never completes a request or extends its deadline.

### Tailscale

`install` is `{outcome, error, observed}`. `outcome` is `installed`, `unchanged`, `failed` or `unknown`. `observed` is `{state, package, localapi}`.

Install errors: `unsupported_os`, `unsupported_package_manager`, `repository_configuration_conflict`, `repository_download_failed`, `installation_timeout`, `installation_failed`, `service_unavailable`, `permission_denied`, `operation_busy`, `backend_rejected`, `outcome_unknown`.

`login` is `{outcome, state, url}`:

- `authorization_required`: `state` is `signed_out` and `url` matches `https://login\.tailscale\.com/a/[A-Za-z0-9-]{1,256}`. Both sides check it.
- `unchanged`: `url` is null and `state` is `connected`, `offline`, `stopped`, `needs_machine_auth`, `starting` or `in_use_other_user`.

Login errors: `service_unavailable`, `permission_denied`, `login_timeout`, `operation_busy`, `backend_rejected`, `unsupported_login_url`, `unsupported_control_server`, `outcome_unknown`.

### USB recovery

`controller` is an ID from `controllers`, 1 to 128 characters.

`usb` is `{controller, interface, phase, link_up, board_address, host_address, reason}`. `phase` is `unavailable`, `ready`, `waiting`, `linked` or `failed`. The addresses are null or exactly `192.168.77.1` (board) and `192.168.77.2` (phone). `linked` requires `link_up`, both addresses and a null `reason`.

Reasons: `usb_unavailable`, `controller_not_found`, `controller_busy`, `configfs_unavailable`, `ncm_unavailable`, `network_helper_unavailable`, `external_power_required`, `setup_failed`, `cleanup_failed`, `no_link_or_power`, `not_enabled`.

Errors: `usb_unavailable`, `controller_not_found`, `controller_busy`, `configfs_unavailable`, `ncm_unavailable`, `network_helper_unavailable`, `external_power_required`, `operation_busy`, `permission_denied`, `setup_failed`, `cleanup_failed`, `outcome_unknown`, `backend_rejected`.

### Recovery terminal

`columns` and `rows` are 1 to 4,096. `terminal` is `{stream, columns, rows}`, where `stream` equals the request `id`.

Errors: `service_unavailable`, `permission_denied`, `backend_rejected`, `outcome_unknown`. A failed open closes the connection after the reply.

After a successful open, only terminal frames are allowed, and closing the terminal closes the connection:

```json
{"version":1,"operation":"terminal.frame","frame":"<base64url>"}
{"version":1,"event":"terminal.frame","board_id":"<32 hex>","authorization":"owner","frame":"<base64url>"}
```

The first form is sent by the phone, the second by the board. `frame` is a 12-byte big-endian header and a payload of 1 to 1,024 bytes:

| Header field | Type | Value |
| --- | --- | --- |
| version | u8 | 1 |
| kind | u8 | see below |
| stream | u32 | from `terminal.open` |
| sequence | u32 | starts at 0 in each direction, rises by one, never wraps |
| length | u16 | payload bytes |

| Kind | Sent by | Payload |
| --- | --- | --- |
| 1 input | phone | raw bytes |
| 2 output | board | raw bytes |
| 3 credit | both | u32, 1 to 65,536 |
| 4 resize | phone | u16 columns, u16 rows |
| 5 close | both | u8 reason: 0 ended, 1 idle, 2 protocol error, 3 stalled |

Only input and output use credit, one per payload byte. Each side starts with none, and the receiver first grants 8,192. The board returns credit after writing to the shell, the phone after rendering. Unused credit never exceeds 65,536. The phone may send at most 128 non-input frames per second.

The terminal closes after 120 seconds without input or output. Credit does not count as activity.
