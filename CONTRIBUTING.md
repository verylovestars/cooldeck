# Contributing

## Set up

You need Python 3.14 or later. Run everything from the repository root:

```sh
python3.14 -m venv .venv
.venv/bin/pip install ./daemon
export OPENSSL_CONF="$PWD/deploy/openssl-psk.cnf"
export PYTHONPATH="$PWD/daemon"
```

`OPENSSL_CONF` is required. Without it, the TLS tests fail with `tls_cipher_profile_unsupported`.

## Test

```sh
.venv/bin/python -m unittest discover -s daemon/tests
.venv/bin/python -m unittest discover -s protocol
.venv/bin/python deploy/ownership_interop.py
.venv/bin/python deploy/tls_interop_smoke.py
```

These use synthetic identities and need no board. The README has the iOS build command. More native checks are listed in the `ios/*-implementation-report.txt` files.

Other scripts in `deploy/`, such as `ble_status_smoke.py` and `board_readonly_smoke.py`, contact a real board. Run them only against hardware you own.

## Rules for changes

- Treat `protocol/` profiles and fixtures as a compatibility contract. Update the daemon, app and fixtures together.
- Fail closed, and return fixed error codes instead of rejected input or system errors.
- Never log secrets, passwords, signed payloads or terminal contents.
- Pass user and network data through typed APIs, never through a shell command.
- Report success only after observing the resulting state.
- Do not commit real addresses, device identifiers, signing teams, QR codes or credentials.

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).
