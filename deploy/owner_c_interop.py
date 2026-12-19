"""Production iOS C bridge against real daemon ownership state and TLS.

Run with pinned-framework libcdtls and Python3.14; all identities are temporary.
No real board, QR or Keychain access. Covers the cross-language mutation boundary.
"""
import ctypes
import json
import sys
from ownership_interop import TemporaryBoard, BOARD, KEY, proof_request
from cooldeckd.bus import BackendError
from cooldeckd.ownership import OwnerStore, fingerprint

lib = ctypes.CDLL(sys.argv[1])
ptr, size = ctypes.c_void_p, ctypes.c_size_t
lib.cd_tls_create.argtypes = [ptr, size, ptr, size]
lib.cd_tls_create.restype = ptr
lib.cd_tls_create_owner.argtypes = [ptr, size] * 3
lib.cd_tls_create_owner.restype = ptr
lib.cd_tls_free.argtypes = [ptr]
lib.cd_tls_handshake.argtypes = [ptr]
for operation in ("feed", "drain", "read", "write"):
    getattr(lib, "cd_tls_" + operation).argtypes = [ptr, ptr, size]
lib.cd_identity_generate.argtypes = [ptr, ctypes.POINTER(size), ptr, ctypes.POINTER(size)]
lib.cd_identity_sign.argtypes = [ptr, size, ptr, size, ptr]


def identity():
    key, cert = ctypes.create_string_buffer(4096), ctypes.create_string_buffer(4096)
    kl, cl = size(4096), size(4096)
    assert lib.cd_identity_generate(key, ctypes.byref(kl), cert, ctypes.byref(cl)) == 1
    return cert.raw[:cl.value], key.raw[:kl.value]


def signed_request(credential, status, operation):
    from cooldeckd.ownership import b64
    request = proof_request(credential, status["ownership"]["challenge"],
                            status["ownership"]["epoch"], operation)
    signing = request["proof"].rsplit(".", 1)[0].encode("ascii")
    signature = ctypes.create_string_buffer(64)
    key = credential[1]
    assert lib.cd_identity_sign(key, len(key), signing, len(signing), signature) == 1
    request["proof"] = signing.decode("ascii") + "." + b64(signature.raw)
    return request


class CPeer:
    def __init__(self, board, credential=None):
        self.session = board.session()
        if credential is None:
            self.client = lib.cd_tls_create(BOARD.encode(), len(BOARD), KEY, len(KEY))
        else:
            cert, key = credential
            pin = board.store.board_der
            self.client = lib.cd_tls_create_owner(key, len(key), cert, len(cert), pin, len(pin))
        assert self.client, "C context creation failed"
        try:
            for _ in range(1000):
                result = lib.cd_tls_handshake(self.client)
                assert result >= 0, "C handshake rejected"
                self.transfer()
                if result == 1 and self.session.authenticated:
                    break
            else:
                raise AssertionError("C handshake stalled")
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.client:
            lib.cd_tls_free(self.client)
            self.client = None

    def transfer(self):
        buffer = ctypes.create_string_buffer(19)
        while True:
            count = lib.cd_tls_drain(self.client, buffer, len(buffer))
            assert count >= 0
            if not count:
                break
            self.session.feed(buffer.raw[:count])
        while self.session.outgoing.pending:
            data = self.session.outgoing.read(17)
            assert lib.cd_tls_feed(self.client, data, len(data)) == 1

    def send(self, request):
        data = json.dumps(request, separators=(",", ":")).encode() + b"\n"
        assert lib.cd_tls_write(self.client, data, len(data)) == 1
        self.transfer()
        return self.session.request()

    def response(self, document):
        self.session.respond(document)
        self.transfer()
        data = bytearray()
        buffer = ctypes.create_string_buffer(4096)
        for _ in range(1000):
            count = lib.cd_tls_read(self.client, buffer, len(buffer))
            assert count >= 0
            data.extend(buffer.raw[:count])
            assert len(data) <= 32768
            if b"\n" in data:
                return json.loads(data)
            self.transfer()
        raise AssertionError("C response stalled")

    def status(self, request_id=1):
        request = self.send({"version": 1, "id": request_id, "operation": "status"})
        return self.response({"version": 1, "id": request["id"], "ok": True, "board_id": BOARD,
                              "authorization": self.session.authorization,
                              "ownership": self.session.ownership_status()})


with TemporaryBoard() as board:
    owner, replacement = identity(), identity()
    peers = []
    try:
        bootstrap = CPeer(board); peers.append(bootstrap)
        status = bootstrap.status()
        assert status["authorization"] == "bootstrap-read-only"
        request = bootstrap.send(signed_request(owner, status, "owner.enroll"))
        result = bootstrap.session.bind_owner(request)
        assert result["epoch"] == 1
        # Intentionally lose the commit reply. The staged C key must still work.
        bootstrap.close()
        board.store = OwnerStore(board.state_directory, BOARD)
        old = CPeer(board, owner); peers.append(old)
        assert old.status()["authorization"] == "owner"
        recovery = CPeer(board); peers.append(recovery)
        request = recovery.send(signed_request(replacement, recovery.status(), "owner.recover"))
        result = recovery.session.bind_owner(request)
        assert recovery.response(result)["epoch"] == 2
        try:
            old.status(2)
        except BackendError as error:
            assert error.code == "owner_authorization_revoked"
        else:
            raise AssertionError("Existing old-owner session survived recovery")
        try:
            rejected = CPeer(board, owner)
        except (BackendError, AssertionError):
            pass
        else:
            rejected.close()
            raise AssertionError("Revoked owner established a new session")
        new = CPeer(board, replacement); peers.append(new)
        status = new.status()
        assert status["authorization"] == "owner"
        assert status["ownership"]["owner_fingerprint"] == fingerprint(replacement[0])
        print("PASS: production C key generation, ES256 claim, lost reply/restart, owner mTLS, recovery, old-session and old-key revocation")
    finally:
        for peer in peers:
            peer.close()
