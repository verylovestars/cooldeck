"""Exercise the exact iOS C bridge against Python 3.14 ssl.MemoryBIO.

Compile CDTLS.c as a shared library, then run:
  python3.14 ios/Verification/tls_interop.py /tmp/libcdtls.dylib
Only public deterministic fixture keys are used; never pass a real QR here.
"""
import ctypes
import json
import ssl
import sys
import base64
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

lib = ctypes.CDLL(sys.argv[1])
ptr = ctypes.c_void_p
lib.cd_tls_create.argtypes = [ptr, ctypes.c_size_t, ptr, ctypes.c_size_t]
lib.cd_tls_create.restype = ptr
lib.cd_tls_free.argtypes = [ptr]
for name in ("feed", "write", "read", "drain"):
    fn = getattr(lib, "cd_tls_" + name)
    fn.argtypes = [ptr, ptr, ctypes.c_size_t]
    fn.restype = ctypes.c_int
lib.cd_tls_handshake.argtypes = [ptr]
lib.cd_tls_handshake.restype = ctypes.c_int
lib.cd_tls_create_owner.argtypes = [ptr, ctypes.c_size_t] * 3
lib.cd_tls_create_owner.restype = ptr
lib.cd_identity_validate.argtypes = [ptr, ctypes.c_size_t] * 2
lib.cd_certificate_validate.argtypes = [ptr, ctypes.c_size_t, ctypes.c_int]
lib.cd_identity_generate.argtypes = [ptr, ctypes.POINTER(ctypes.c_size_t), ptr, ctypes.POINTER(ctypes.c_size_t)]
lib.cd_identity_sign.argtypes = [ptr, ctypes.c_size_t, ptr, ctypes.c_size_t, ptr]
BOARD = b"00112233445566778899aabbccddeeff"
KEY = bytes(range(32))

def generate_owner():
    key, cert = ctypes.create_string_buffer(4096), ctypes.create_string_buffer(4096)
    key_length, cert_length = ctypes.c_size_t(4096), ctypes.c_size_t(4096)
    assert lib.cd_identity_generate(key, ctypes.byref(key_length), cert, ctypes.byref(cert_length)) == 1
    return key.raw[:key_length.value], cert.raw[:cert_length.value]


def certificate(key, *, board=True, serial=1, ca=False, signer=None, curve_hash=None, expired=False, subject=None):
    name = subject or x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic interop fixture")])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(serial).not_valid_before(datetime(2020, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2021 if expired else 2120, 1, 1, tzinfo=timezone.utc))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, ca, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if board else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(signer or key, curve_hash or hashes.SHA256()))


vectors = json.loads((Path(__file__).resolve().parents[2] / "protocol" / "ownership-fixtures.json").read_text())
def decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
owner_key, owner_cert = decode(vectors["owner"]["private_pkcs8_der"]), decode(vectors["owner"]["certificate_der"])
other_key, other_cert = decode(vectors["replacement"]["private_pkcs8_der"]), decode(vectors["replacement"]["certificate_der"])
board_key = serialization.load_der_private_key(decode(vectors["board"]["private_pkcs8_der"]), password=None)
board_der = decode(vectors["board"]["certificate_der"])
board_cert = x509.load_der_x509_certificate(board_der)
generated_key, generated_cert = generate_owner()
assert lib.cd_identity_validate(generated_key, len(generated_key), generated_cert, len(generated_cert)) == 1
def owner_context(served_cert=board_cert, trusted_owner=owner_cert):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.num_tickets = 0
    context.set_ecdh_curve("X25519")
    context.verify_mode = ssl.CERT_REQUIRED
    context.set_psk_server_callback(lambda supplied: KEY if supplied == BOARD.decode() else b"")
    context.load_verify_locations(cadata=x509.load_der_x509_certificate(trusted_owner).public_bytes(serialization.Encoding.PEM).decode())
    with tempfile.TemporaryDirectory(prefix="cooldeck-synthetic-") as directory:
        cert_path, key_path = Path(directory) / "cert.pem", Path(directory) / "key.pem"
        cert_path.write_bytes(served_cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(board_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        context.load_cert_chain(cert_path, key_path)
    return context

def exercise(client_key=KEY, identity=BOARD, tamper=False, owner=None, pin=board_der, context_factory=None):
    if context_factory:
        context = context_factory()
    elif "--daemon-context" in sys.argv:
        from cooldeckd.secure import server_context
        context = server_context(BOARD.decode(), KEY)
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.num_tickets = 0
        context.set_ecdh_curve("X25519")
        context.set_psk_server_callback(lambda supplied: KEY if supplied == BOARD.decode() else b"")
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    server = context.wrap_bio(incoming, outgoing, server_side=True)
    client = (lib.cd_tls_create_owner(owner[0], len(owner[0]), owner[1], len(owner[1]), pin, len(pin))
              if owner else lib.cd_tls_create(identity, len(identity), client_key, len(client_key)))
    assert client
    buffer = ctypes.create_string_buffer(65536)
    client_done = server_done = False
    delivered = bytearray()

    def to_server():
        while True:
            count = lib.cd_tls_drain(client, buffer, len(buffer))
            assert count >= 0, "client TLS drain rejected"
            if count == 0:
                break
            wire = buffer.raw[:count]
            for offset in range(0, count, 17):
                incoming.write(wire[offset:offset + 17])

    def to_client():
        while outgoing.pending:
            wire = outgoing.read(19)
            assert lib.cd_tls_feed(client, wire, len(wire)) == 1

    try:
        for _ in range(1000):
            if not client_done:
                state = lib.cd_tls_handshake(client)
                if state < 0:
                    return False, bytes(delivered)
                client_done = state == 1
            to_server()
            if not server_done:
                try:
                    server.do_handshake()
                    server_done = True
                except ssl.SSLWantReadError:
                    pass
            to_client()
            if client_done and server_done:
                break
        else:
            raise AssertionError("handshake did not converge")
        assert server.version() == "TLSv1.3"
        assert server.cipher()[0] == "TLS_AES_128_GCM_SHA256"
        if owner:
            assert not server.session_reused and server.getpeercert(binary_form=True) == owner[1]
        else:
            assert server.session_reused and not server.getpeercert(binary_form=True), "external PSK was not selected"
        request = b'{"version":1,"id":1,"operation":"status"}\n'
        assert lib.cd_tls_write(client, request, len(request)) == 1
        if tamper:
            count = lib.cd_tls_drain(client, buffer, len(buffer))
            assert count > 0
            corrupt = bytearray(buffer.raw[:count])
            corrupt[-1] ^= 1
            incoming.write(corrupt)
        else:
            to_server()
        delivered.extend(server.read(32768))
        assert bytes(delivered) == request
        response = json.dumps({"version": 1, "id": 1, "ok": True, "board_id": BOARD.decode(),
                               "authorization": "bootstrap-read-only"}).encode() + b"\n"
        server.write(response)
        to_client()
        observed = bytearray()
        for _ in range(100):
            count = lib.cd_tls_read(client, buffer, len(buffer))
            assert count >= 0
            if not count:
                break
            observed.extend(buffer.raw[:count])
        assert bytes(observed) == response
        return True, bytes(delivered)
    except ssl.SSLError:
        return False, bytes(delivered)
    finally:
        lib.cd_tls_free(client)


assert hasattr(ssl.SSLContext, "set_psk_server_callback"), "Python with PSK support required"
assert exercise()[0], "matching PSK failed"
for label, kwargs in (("wrong key", {"client_key": bytes(reversed(KEY))}),
                      ("wrong identity", {"identity": b"f" * 32}),
                      ("tampered record", {"tamper": True})):
    accepted, application_bytes = exercise(**kwargs)
    assert not accepted and not application_bytes, label + " exposed application data"
    print(label + ": rejected with zero application bytes")
print("C iOS bridge / Python MemoryBIO: TLS1.3 external PSK, AES128-GCM, fragmented duplex exchange passed")

assert exercise(context_factory=owner_context)[0], "PSK failed alongside CERT_REQUIRED owner trust"
assert exercise(owner=(owner_key, owner_cert), context_factory=owner_context)[0], "owner mTLS failed"
for label, kwargs in (
    ("untrusted owner", {"owner": (other_key, other_cert)}),
    ("wrong board pin", {"owner": (owner_key, owner_cert), "pin": certificate(ec.generate_private_key(ec.SECP256R1())).public_bytes(serialization.Encoding.DER)}),
    ("same-key alternate board DER", {"owner": (owner_key, owner_cert), "context_factory": lambda: owner_context(certificate(board_key, serial=2, subject=board_cert.subject))}),
):
    kwargs.setdefault("context_factory", owner_context)
    accepted, application_bytes = exercise(**kwargs)
    assert not accepted and not application_bytes, label + " exposed application data"
    print(label + ": rejected with zero application bytes")

assert lib.cd_identity_validate(owner_key, len(owner_key), owner_cert, len(owner_cert)) == 1
for key, cert in ((owner_key + b"\0", owner_cert), (owner_key, owner_cert + b"\0"),
                  (other_key, owner_cert), (b"x" * 4097, owner_cert)):
    assert lib.cd_identity_validate(key, len(key), cert, len(cert)) == 0
for invalid in (
    certificate(board_key, signer=ec.generate_private_key(ec.SECP256R1())),
    certificate(ec.generate_private_key(ec.SECP384R1())),
    certificate(board_key, curve_hash=hashes.SHA384()),
    certificate(board_key, ca=True), certificate(board_key, board=False),
    certificate(board_key, expired=True),
):
    der = invalid.public_bytes(serialization.Encoding.DER)
    assert lib.cd_certificate_validate(der, len(der), 1) == 0
assert lib.cd_certificate_validate(board_der, len(board_der), 1) == 1
assert lib.cd_certificate_validate(board_der + b"\0", len(board_der) + 1, 1) == 0
message = b"eyJhbGciOiJFUzI1NiJ9.eyJ2ZXJzaW9uIjoxfQ"
signature = ctypes.create_string_buffer(64)
assert lib.cd_identity_sign(owner_key, len(owner_key), message, len(message), signature) == 1
r, s = int.from_bytes(signature.raw[:32], "big"), int.from_bytes(signature.raw[32:], "big")
x509.load_der_x509_certificate(owner_cert).public_key().verify(utils.encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
print("Owner mTLS, exact board DER, import/profile/key-match boundaries and fixed-width ES256 signature passed")
if "--fixtures" in sys.argv:
    directory = Path(sys.argv[sys.argv.index("--fixtures") + 1])
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "board.der").write_bytes(board_der)
    (directory / "other-board.der").write_bytes(certificate(ec.generate_private_key(ec.SECP256R1())).public_bytes(serialization.Encoding.DER))
