"""Public-fixture helpers for Python/OpenSSL and production C-bridge integration.

TemporaryBoard owns temporary synthetic identity/state only. A C bridge can feed
its client ciphertext to board.session().feed(), drain session.outgoing, dispatch
session.request(), and use session.ownership_status()/bind_owner() for real state.
No real board, Bluetooth, network backend, deployment, or credential input.
"""
import json
import os
from pathlib import Path
import ssl
import tempfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from cooldeckd.ownership import (HEADER, OwnerStore, b64, certificate, fingerprint,
                                 generate_identity, prepare_state, private_key, unb64)
from cooldeckd.secure import CIPHER, SecureSession, server_context

BOARD = "00112233445566778899aabbccddeeff"
KEY = bytes(range(32))  # Public fixture, never provision onto a board.


def public_vectors():
    return json.loads((Path(__file__).resolve().parents[1] / "protocol" / "ownership-fixtures.json").read_bytes())


def public_credential(name):
    record = public_vectors()[name]
    der = unb64(record["certificate_der"], 4096)
    key = unb64(record["private_pkcs8_der"], 4096)
    private_key(key, certificate(der, "board" if name == "board" else "owner"))
    if fingerprint(der) != record["fingerprint"]:
        raise ValueError("public_fixture_fingerprint_mismatch")
    return der, key


class TemporaryBoard:
    def __init__(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="cooldeck-public-fixture-")
        self.directory = Path(self.temporary.name)
        identity = self.directory / "bootstrap.json"
        fd = os.open(identity, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as output:
            json.dump({"version": 1, "board_id": BOARD, "bootstrap_secret": b64(KEY)}, output)
        self.state_directory = self.directory / "state"
        prepare_state(self.state_directory, identity, "prepare-owner-state")
        self.store = OwnerStore(self.state_directory, BOARD)

    def session(self):
        return SecureSession(server_context(BOARD, KEY, self.store), self.store)

    def close(self):
        self.temporary.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *exception):
        self.close()


def proof_request(credential, challenge, epoch, operation="owner.enroll", request_id=2, **overrides):
    der, key_der = credential
    key = private_key(key_der, certificate(der, "owner"))
    payload = {"version": 1, "board_id": BOARD, "action": operation, "challenge": challenge,
               "epoch": epoch, "request_id": request_id, "certificate_sha256": fingerprint(der)}
    payload.update(overrides)
    protected = b64(json.dumps(HEADER, separators=(",", ":")).encode())
    encoded = b64(json.dumps(payload, separators=(",", ":")).encode())
    signing = (protected + "." + encoded).encode("ascii")
    r, s = utils.decode_dss_signature(key.sign(signing, ec.ECDSA(hashes.SHA256())))
    return {"version": 1, "id": request_id, "operation": operation, "owner_certificate": b64(der),
            "proof": signing.decode("ascii") + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}


def client_context(board_der=None, credential=None, identity=BOARD, secret=KEY):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.options = ssl.OP_ALL | ssl.OP_NO_COMPRESSION | ssl.OP_NO_TICKET
    context.set_ecdh_curve("X25519")
    if board_der is None:
        context.verify_mode = ssl.CERT_NONE  # PSK mode only; never owner fallback.
        context.set_psk_client_callback(lambda hint: (identity, secret))
    else:
        certificate(board_der, "board")
        context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(board_der))
        if credential is not None:
            der, key_der = credential
            cert = certificate(der, "owner")
            key = private_key(key_der, cert)
            with tempfile.TemporaryDirectory(prefix="cooldeck-client-fixture-") as directory:
                cert_path, key_path = Path(directory) / "cert.pem", Path(directory) / "key.pem"
                for path, data in ((cert_path, cert.public_bytes(serialization.Encoding.PEM)),
                                   (key_path, key.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))):
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as output:
                        output.write(data)
                context.load_cert_chain(cert_path, key_path)
    return context


class MemoryPeer:
    """Real SSLObject peer with tiny fragments and exact local auth-mode checks."""
    def __init__(self, session, context, board_pin=None):
        self.session = session
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.client = context.wrap_bio(self.incoming, self.outgoing, server_side=False)
        ready = False
        for _ in range(1000):
            if not ready:
                try:
                    self.client.do_handshake()
                    ready = True
                except ssl.SSLWantReadError:
                    pass
            self.transfer()
            if ready and session.authenticated:
                break
        else:
            raise RuntimeError("handshake_stalled")
        if self.client.version() != "TLSv1.3" or self.client.cipher()[0] != CIPHER:
            raise RuntimeError("client_profile_mismatch")
        if board_pin is None:
            if not self.client.session_reused or self.client.getpeercert(binary_form=True) is not None:
                raise RuntimeError("client_psk_mode_mismatch")
        elif self.client.session_reused or self.client.getpeercert(binary_form=True) != board_pin:
            raise RuntimeError("client_owner_pin_mismatch")

    def transfer(self):
        while self.outgoing.pending:
            self.session.feed(self.outgoing.read(19))
        while self.session.outgoing.pending:
            self.incoming.write(self.session.outgoing.read(17))

    def send(self, request):
        self.client.write(json.dumps(request, separators=(",", ":")).encode() + b"\n")
        self.transfer()
        return self.session.request()

    def response(self, response):
        self.session.respond(response)
        self.transfer()
        data = bytearray()
        for _ in range(1000):
            try:
                data.extend(self.client.read(32768))
            except ssl.SSLWantReadError:
                self.transfer()
            if b"\n" in data:
                return json.loads(data)
        raise RuntimeError("response_stalled")

    def status(self, request_id=1):
        request = self.send({"version": 1, "id": request_id, "operation": "status"})
        return self.response({"version": 1, "id": request["id"], "ok": True, "board_id": BOARD,
                              "authorization": self.session.authorization,
                              "ownership": self.session.ownership_status()})


def main():
    with TemporaryBoard() as board:
        first, replacement = public_credential("owner"), public_credential("replacement")
        bootstrap = MemoryPeer(board.session(), client_context())
        status = bootstrap.status()
        request = bootstrap.send(proof_request(first, status["ownership"]["challenge"], 0))
        committed = bootstrap.response(bootstrap.session.bind_owner(request))
        assert committed["epoch"] == 1
        owner = MemoryPeer(board.session(), client_context(board.store.board_der, first), board.store.board_der)
        assert owner.status()["authorization"] == "owner"
        recovery = MemoryPeer(board.session(), client_context())
        status = recovery.status()
        request = recovery.send(proof_request(replacement, status["ownership"]["challenge"], 1, "owner.recover"))
        assert recovery.response(recovery.session.bind_owner(request))["epoch"] == 2
        from cooldeckd.bus import BackendError
        try:
            owner.status(2)
        except BackendError:
            pass
        else:
            raise AssertionError("old owner session accepted")
        board.store = OwnerStore(board.state_directory, BOARD)
        new_owner = MemoryPeer(board.session(), client_context(board.store.board_der, replacement), board.store.board_der)
        assert new_owner.status()["ownership"]["epoch"] == 2
        print(json.dumps({"fixture": "temporary-public-not-enrollment", "enrollment": "durable",
                          "recovery": "durable", "old_owner": "revoked", "restart": "owner-authenticated"}))


if __name__ == "__main__":
    main()
