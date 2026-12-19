"""In-process real TLS smoke using PUBLIC fixtures, never production enrollment data.

Run with OPENSSL_CONF pointing at deploy/openssl-psk.cnf and PYTHONPATH=daemon.
Exercises the real daemon SSLObject with fragmented TLS records and a standard
Python/OpenSSL external-PSK client; no BLE, networking, deployment, or seed writes.
"""
import argparse
import json
import ssl
from cooldeckd.bus import BackendError
from cooldeckd.secure import CIPHER
from ownership_interop import BOARD, KEY, TemporaryBoard


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reject", choices=("wrong-key", "wrong-board", "mutation", "replayed-id", "oversize", "plaintext"))
    args = parser.parse_args()
    with TemporaryBoard() as board:
        run(args, board)


def run(args, board):
    server = board.session()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # External PSK authenticates, not an X.509 chain.
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.options = ssl.OP_ALL | ssl.OP_NO_COMPRESSION | ssl.OP_NO_TICKET
    context.set_ecdh_curve("X25519")
    identity = "f" * 32 if args.reject == "wrong-board" else BOARD
    key = bytes(reversed(KEY)) if args.reject == "wrong-key" else KEY
    context.set_psk_client_callback(lambda hint: (identity, key))
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = context.wrap_bio(incoming, outgoing, server_side=False)

    def transfer():
        while outgoing.pending:
            server.feed(outgoing.read(20))
        while server.outgoing.pending:
            incoming.write(server.outgoing.read(20))

    try:
        if args.reject == "plaintext":
            server.feed(b'{"operation":"status"}\n')
            raise RuntimeError("plaintext was not rejected")
        ready = False
        for _ in range(100):
            try:
                client.do_handshake()
                ready = True
            except ssl.SSLWantReadError:
                pass
            transfer()
            if ready and server.authenticated:
                break
        else:
            raise RuntimeError("handshake stalled")
        if (client.cipher()[0] != CIPHER or client.version() != "TLSv1.3"
                or not client.session_reused or client.getpeercert(binary_form=True) is not None):
            raise RuntimeError("profile mismatch")
        request = {"version": 1, "id": 1, "operation": "wifi-join" if args.reject == "mutation" else "status"}
        encoded = json.dumps(request).encode() + b"\n"
        if args.reject == "oversize":
            encoded = b"x" * 32769
        client.write(encoded)
        transfer()
        received = server.request()
        if received != request:
            raise RuntimeError("encrypted application request mismatch")
        if args.reject == "replayed-id":
            client.write(encoded)
            transfer()
            server.request()
        if args.reject:
            raise RuntimeError("rejection did not occur")
        # Transport-only echo response: deliberately not a hardware capability claim.
        response = {"version": 1, "id": received["id"], "ok": True, "board_id": BOARD,
                    "authorization": server.authorization, "ownership": server.ownership_status()}
        server.respond(response)
        transfer()
        decoded = json.loads(client.read(32768))
        if decoded != response:
            raise RuntimeError("encrypted response mismatch")
        print(json.dumps({"handshake": "authenticated", "cipher": client.cipher()[0],
                          "version": client.version(), "application_roundtrip": "encrypted",
                          "fixture": "public-not-enrollment", "openssl": ssl.OPENSSL_VERSION}))
    except (BackendError, ssl.SSLError) as error:
        if not args.reject:
            raise
        if args.reject in {"wrong-key", "wrong-board", "plaintext"} and server.authenticated:
            raise RuntimeError("unauthenticated peer accepted") from error
        print(json.dumps({"rejected": args.reject, "application_effects": "none"}))


if __name__ == "__main__":
    main()
