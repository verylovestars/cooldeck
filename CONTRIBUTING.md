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

These use synthetic identities and need no board. The README has the iOS build command.

The native checks need a Mac with Homebrew's `openssl@3`:

```sh
SSL=/opt/homebrew/opt/openssl@3
OUT=$(mktemp -d)
cc -std=c11 -Wall -Wextra -Werror -dynamiclib -I$SSL/include ios/CoolDeck/CDTLS.c \
  -L$SSL/lib -lssl -lcrypto -o $OUT/libcdtls.dylib
.venv/bin/python ios/Verification/tls_interop.py $OUT/libcdtls.dylib --daemon-context
.venv/bin/python deploy/owner_c_interop.py $OUT/libcdtls.dylib
.venv/bin/python deploy/wifi_interop.py --library $OUT/libcdtls.dylib
```

The other programs in `ios/Verification/` cover single features of the app.

Other scripts in `deploy/`, such as `ble_status_smoke.py` and `board_readonly_smoke.py`, contact a real board. Run them only against hardware you own.

## Rules for changes

- Keep [SPEC.md](SPEC.md) describing the system as it is. Update it in the same commit as the behaviour.
- Treat `protocol/` profiles and fixtures as a compatibility contract. Update the daemon, app and fixtures together.
- Fail closed, and return fixed error codes instead of rejected input or system errors.
- Never log secrets, passwords, signed payloads or terminal contents.
- Pass user and network data through typed APIs, never through a shell command.
- Report success only after observing the resulting state.
- Do not commit real addresses, device identifiers, signing teams, QR codes or credentials.

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).
