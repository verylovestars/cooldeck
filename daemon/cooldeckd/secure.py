"""TLS 1.3 external PSK OR pinned owner mTLS; no plaintext application entry."""
import json
import ssl
import sys
import os
import secrets
import tempfile
from cryptography.hazmat.primitives import serialization
from .bus import BackendError
from .ownership import b64, unb64, certificate, private_key, verify_proof, fingerprint, json_object, verify_owner_request
from .network import WIFI_OPERATIONS, wifi_parameters
from .terminal import dimensions, decode_frame
from .usb_recovery import USB_OPERATIONS, usb_parameters

CIPHER = "TLS_AES_128_GCM_SHA256"
BUFFER_LIMIT = 65536
LINE_LIMIT = 32768


def server_context(board_id, secret, store=None):
    if sys.version_info < (3, 14) or not getattr(ssl, "HAS_PSK", False) or not ssl.HAS_TLSv1_3:
        raise BackendError("tls_psk_unsupported")
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        # Replace (not OR) options: notably excludes ALLOW_NO_DHE_KEX, even
        # when ambient OpenSSL configuration enabled it. OP_ALL does not include it.
        context.options = ssl.OP_ALL | ssl.OP_NO_COMPRESSION | ssl.OP_NO_TICKET | ssl.OP_CIPHER_SERVER_PREFERENCE
        context.num_tickets = 0
        context.set_ecdh_curve("X25519")
        # Python 3.14's set_ciphers cannot constrain TLS 1.3. OpenSSL's
        # system_default Ciphersuites config must be loaded before ssl import.
        suites = {item["name"] for item in context.get_ciphers() if item["protocol"] == "TLSv1.3"}
        if suites != {CIPHER}:
            raise BackendError("tls_cipher_profile_unsupported")
        context.set_psk_server_callback(lambda identity: secret if identity == board_id else b"")
        context.verify_mode = ssl.CERT_REQUIRED
        context.owner_epoch = None
        if store is not None:
            epoch, owner = store.current()
            cert = certificate(store.board_der, "board")
            key = private_key(store.board_key_der, cert)
            # ssl accepts filenames, not key objects. These files contain only
            # already validated bytes and disappear before the context escapes.
            with tempfile.TemporaryDirectory(prefix="cooldeck-tls-") as directory:
                cert_path, key_path = directory + "/cert.pem", directory + "/key.pem"
                for path, value in (
                    (cert_path, cert.public_bytes(serialization.Encoding.PEM)),
                    (key_path, key.private_bytes(serialization.Encoding.PEM,
                     serialization.PrivateFormat.PKCS8, serialization.NoEncryption())),
                ):
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    with os.fdopen(fd, "wb") as output:
                        output.write(value)
                context.load_cert_chain(cert_path, key_path)
            if owner is not None:
                context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(owner))
            context.owner_epoch = epoch
        return context
    except (NotImplementedError, ValueError, ssl.SSLError):
        raise BackendError("tls_psk_unsupported") from None


class SecureSession:
    def __init__(self, context, store):
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.connection = context.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.authenticated = False
        self.handshake_bytes = 0
        self.plaintext = bytearray()
        self.next_id = 1
        self.store = store
        self.authorization = None
        self.owner_epoch = context.owner_epoch
        self.owner_leaf = None
        self.challenge = b64(secrets.token_bytes(32))
        self.terminal = False
        self.committed = False
        self.status_epoch = None
        self.pty_stream = None
        self.pty_opening = False

    def feed(self, data):
        self.store.ensure_healthy()
        if self.terminal:
            raise BackendError("ownership_session_finished")
        if not data or self.incoming.pending + len(data) > BUFFER_LIMIT:
            raise BackendError("tls_buffer_overflow")
        if not self.authenticated:
            self.handshake_bytes += len(data)
            if self.handshake_bytes > BUFFER_LIMIT:
                raise BackendError("tls_handshake_too_large")
        self.incoming.write(data)
        try:
            if not self.authenticated:
                self.connection.do_handshake()
                if self.connection.version() != "TLSv1.3" or self.connection.cipher()[0] != CIPHER:
                    raise BackendError("tls_profile_mismatch")
                leaf = self.connection.getpeercert(binary_form=True)
                if self.connection.session_reused and leaf is None:
                    self.authorization = "bootstrap-read-only"
                elif not self.connection.session_reused and leaf is not None:
                    certificate(leaf, "owner")
                    self.store.authorize(self.owner_epoch, leaf)
                    self.owner_leaf = leaf
                    self.authorization = "owner"
                else:
                    raise BackendError("tls_authorization_rejected")
                self.authenticated = True
            while True:
                value = self.connection.read(4096)
                if not value:
                    raise BackendError("tls_closed")
                self.plaintext.extend(value)
                if len(self.plaintext) > LINE_LIMIT:
                    raise BackendError("application_frame_too_large")
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError:
            raise BackendError("tls_handshake_or_record_rejected") from None
        if self.outgoing.pending > BUFFER_LIMIT:
            raise BackendError("tls_buffer_overflow")

    def request(self):
        self.check_authority()
        if self.terminal:
            raise BackendError("ownership_session_finished")
        if not self.authenticated or b"\n" not in self.plaintext:
            return None
        line, _, remaining = self.plaintext.partition(b"\n")
        self.plaintext = bytearray(remaining)
        try:
            request = json_object(line)
            operation = request.get("operation")
            if self.pty_stream is not None:
                if (len(line) + 1 > 2048 or set(request) != {"version", "operation", "frame"}
                        or type(request["version"]) is not int or request["version"] != 1
                        or operation != "terminal.frame" or self.authorization != "owner"):
                    raise ValueError()
                raw = unb64(request["frame"], 1036)
                kind, stream, _, _ = decode_frame(raw)
                if stream != self.pty_stream or kind not in (1, 3, 4, 5):
                    raise ValueError()
                return {"operation": operation, "frame": raw}
            if self.pty_opening:
                raise ValueError()
            fields = {"version", "id", "operation"}
            if operation in ("owner.enroll", "owner.recover"):
                fields |= {"owner_certificate", "proof"}
            elif operation in WIFI_OPERATIONS or operation in USB_OPERATIONS or operation in ("tailscale.login", "tailscale.install", "terminal.open"):
                fields.add("proof")
            if set(request) != fields:
                raise ValueError()
            if type(request["version"]) is not int or request["version"] != 1:
                raise ValueError()
            if type(request["id"]) is not int or request["id"] != self.next_id or self.next_id > 0xffffffff:
                raise ValueError()
            if operation in WIFI_OPERATIONS or operation in USB_OPERATIONS or operation in ("tailscale.login", "tailscale.install", "terminal.open"):
                if self.authorization != "owner":
                    raise BackendError("owner_authorization_required")
                parameters = verify_owner_request(request, self.challenge, self.store.board_id,
                                                  self.owner_epoch, self.owner_leaf)
                if operation in ("tailscale.login", "tailscale.install"):
                    if parameters != {}:
                        raise ValueError()
                elif operation == "terminal.open":
                    dimensions(parameters)
                    self.pty_opening = True
                elif operation in USB_OPERATIONS:
                    usb_parameters(operation, parameters)
                else:
                    wifi_parameters(operation, parameters)
                request = {"version": 1, "id": request["id"], "operation": operation,
                           "parameters": parameters}
            elif operation != "status":
                if operation not in ("owner.enroll", "owner.recover") or self.authorization != "bootstrap-read-only":
                    raise BackendError("owner_authorization_required")
            self.next_id += 1
            return request
        except (ValueError, TypeError, UnicodeError, RecursionError):
            raise BackendError("application_request_rejected") from None

    def check_authority(self):
        self.store.ensure_healthy()
        if self.authorization == "owner":
            self.store.authorize(self.owner_epoch, self.owner_leaf)

    def ownership_status(self):
        self.check_authority()
        result = self.store.status(self.challenge)
        self.status_epoch = result["epoch"]
        return result

    def bind_owner(self, request):
        self.check_authority()
        if not self.authenticated or self.authorization != "bootstrap-read-only" or self.terminal:
            raise BackendError("owner_authorization_required")
        if self.status_epoch is None:
            raise BackendError("ownership_status_required")
        # Reject already-buffered pipelining before any ownership effect.
        if self.plaintext:
            raise BackendError("ownership_pipelining_rejected")
        der = verify_proof(request, self.challenge, self.store.board_id, self.status_epoch)
        self.terminal = True
        epoch = self.store.replace(request["operation"], self.status_epoch, der)
        self.committed = True
        return {"version": 1, "id": request["id"], "ok": True, "board_id": self.store.board_id,
                "authorization": "bootstrap-read-only", "operation": request["operation"],
                "epoch": epoch, "owner_fingerprint": fingerprint(der)}

    def respond(self, response):
        self.check_authority()
        if not self.authenticated:
            raise BackendError("tls_authentication_required")
        data = json.dumps(response, separators=(",", ":"), allow_nan=False).encode() + b"\n"
        if len(data) > LINE_LIMIT or self.outgoing.pending + len(data) + 512 > BUFFER_LIMIT:
            raise BackendError("tls_buffer_overflow")
        try:
            if self.connection.write(data) != len(data):
                raise BackendError("tls_partial_write")
        except ssl.SSLError:
            raise BackendError("tls_record_rejected") from None
