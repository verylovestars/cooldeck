# Security policy

## Reporting a vulnerability

Please do not open a public issue for a vulnerability. Use **Security > Report a vulnerability** on this repository's GitHub page to send a private report. Include the affected component, the steps to reproduce and the impact.

Never include a real enrollment QR, bootstrap secret, private key, Wi-Fi password or Tailscale login URL in a report. Use the synthetic values in `protocol/` instead.

Only the latest commit on `main` is supported.

## What to know before deploying

- **The enrollment QR is a recovery master credential.** Anyone holding it, including a former owner, can reclaim the board. Store it offline and privately.
- **The recovery terminal is equivalent to root.** `deploy/cooldeck-recovery.sudoers` gives `cooldeck-admin` passwordless sudo. Do not install the recovery terminal files unless you accept that.
- **The service account has broad network control.** `deploy/cooldeck-wifi.rules` grants the `cooldeck` user NetworkManager permissions wider than the operations the daemon exposes. A compromise of that account could affect other connections.
- **SSH host keys are pinned through Bluetooth.** The board sends its host-key fingerprint inside the owner-authenticated session. The app never trusts a key it first sees on the network.

The wire and authorization rules are in [protocol/README.md](protocol/README.md). The trust model is described in [SPEC.md](SPEC.md#3-identities-and-trust).

## Test material

Keys, secrets, certificates and addresses in `protocol/` fixtures and the test suites are public, synthetic values. Never provision a board with them.
