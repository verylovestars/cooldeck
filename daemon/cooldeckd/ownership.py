"""Private ownership state and bounded, connection-bound proposed-owner proofs."""
import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, SignatureAlgorithmOID

from .bus import BackendError
from .identity import load_identity, unique_object

MAX_EPOCH = 2147483647
START = datetime(2020, 1, 1, tzinfo=timezone.utc)
END = datetime(2120, 1, 1, tzinfo=timezone.utc)
HEADER = {"alg": "ES256", "typ": "cooldeck-owner-proof+jws"}


def b64(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64(value, maximum):
    if type(value) is not str or not 1 <= len(value) <= (maximum * 4 + 2) // 3:
        raise ValueError("base64_bounds")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("base64_alphabet")
    data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if len(data) > maximum or b64(data) != value:
        raise ValueError("base64_canonical")
    return data


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def json_object(data):
    def invalid_constant(value):
        raise ValueError("json_constant")
    result = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_constant)
    if type(result) is not dict:
        raise ValueError("json_object")
    return result


def certificate(der, role):
    """Validate the exact DER, not merely the key or an OpenSSL trust anchor."""
    try:
        if type(der) is not bytes or not 1 <= len(der) <= 4096:
            raise ValueError()
        cert = x509.load_der_x509_certificate(der)
        key = cert.public_key()
        if cert.public_bytes(serialization.Encoding.DER) != der:
            raise ValueError()
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
            raise ValueError()
        if cert.version != x509.Version.v3 or cert.subject != cert.issuer or not cert.subject:
            raise ValueError()
        if cert.signature_algorithm_oid != SignatureAlgorithmOID.ECDSA_WITH_SHA256:
            raise ValueError()
        if not isinstance(cert.signature_hash_algorithm, hashes.SHA256):
            raise ValueError()
        key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        purpose = ExtendedKeyUsageOID.SERVER_AUTH if role == "board" else ExtendedKeyUsageOID.CLIENT_AUTH
        if constraints.ca or constraints.path_length is not None or not usage.digital_signature or usage.key_cert_sign:
            raise ValueError()
        if list(eku) != [purpose]:
            raise ValueError()
        # Unknown critical extensions cannot be silently ignored on enrollment.
        known = {x509.ExtensionOID.BASIC_CONSTRAINTS, x509.ExtensionOID.KEY_USAGE,
                 x509.ExtensionOID.EXTENDED_KEY_USAGE, x509.ExtensionOID.SUBJECT_KEY_IDENTIFIER,
                 x509.ExtensionOID.AUTHORITY_KEY_IDENTIFIER, x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME}
        if any(item.critical and item.oid not in known for item in cert.extensions):
            raise ValueError()
        if cert.not_valid_before_utc != START or cert.not_valid_after_utc != END:
            raise ValueError()
        if not START <= datetime.now(timezone.utc) <= END:
            raise ValueError()
        return cert
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound,
            x509.DuplicateExtension) as error:
        raise BackendError("owner_certificate_invalid") from None


def private_key(der, cert):
    try:
        if type(der) is not bytes or not 1 <= len(der) <= 4096:
            raise ValueError()
        key = serialization.load_der_private_key(der, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
            raise ValueError()
        if key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()) != der:
            raise ValueError()
        if key.public_key().public_numbers() != cert.public_key().public_numbers():
            raise ValueError()
        return key
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise BackendError("owner_private_key_invalid") from None


def generate_identity(name, role):
    """Explicit preparation and public-fixture harnesses only; never called on startup."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    purpose = ExtendedKeyUsageOID.SERVER_AUTH if role == "board" else ExtendedKeyUsageOID.CLIENT_AUTH
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(START).not_valid_after(END)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([purpose]), critical=False).sign(key, hashes.SHA256()))
    der = cert.public_bytes(serialization.Encoding.DER)
    encoded_key = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
    private_key(encoded_key, certificate(der, role))
    return der, encoded_key


def fingerprint(der):
    return hashlib.sha256(der).hexdigest() if der is not None else None


def verify_jws(proof, cert, expected_header):
    """Verify original compact signing bytes with the shared bounded decoder."""
    if type(proof) is not str or not 1 <= len(proof) <= 4096 or not proof.isascii():
        raise ValueError()
    protected, payload, signature = proof.split(".")
    header = json_object(unb64(protected, 256))
    body = json_object(unb64(payload, 2048))
    sig = unb64(signature, 64)
    if header != expected_header or len(sig) != 64:
        raise ValueError()
    signature_der = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    cert.public_key().verify(signature_der, (protected + "." + payload).encode("ascii"), ec.ECDSA(hashes.SHA256()))
    return body


def verify_owner_request(request, challenge, board_id, epoch, leaf):
    try:
        body = verify_jws(request["proof"], certificate(leaf, "owner"),
                          {"alg": "ES256", "typ": "cooldeck-owner-request+jws"})
        expected = {"version": 1, "board_id": board_id, "operation": request["operation"],
                    "challenge": challenge, "epoch": epoch, "request_id": request["id"],
                    "certificate_sha256": fingerprint(leaf), "parameters": body.get("parameters")}
        if (not integer(body.get("version"), 1, 1) or not integer(body.get("epoch"), 0, MAX_EPOCH)
                or not integer(body.get("request_id"), 1, 0xffffffff) or body != expected
                or type(body["parameters"]) is not dict):
            raise ValueError()
        return body["parameters"]
    except (ValueError, TypeError, KeyError, UnicodeError, InvalidSignature, RecursionError):
        raise BackendError("owner_request_invalid") from None


def verify_proof(request, challenge, board_id, epoch):
    try:
        der = unb64(request["owner_certificate"], 4096)
        cert = certificate(der, "owner")
        body = verify_jws(request["proof"], cert, HEADER)
        expected = {"version": 1, "board_id": board_id, "action": request["operation"],
                    "challenge": challenge, "epoch": epoch, "request_id": request["id"],
                    "certificate_sha256": fingerprint(der)}
        if (not integer(body.get("version"), 1, 1) or not integer(body.get("epoch"), 0, MAX_EPOCH)
                or not integer(body.get("request_id"), 1, 0xffffffff) or body != expected):
            raise ValueError()
        return der
    except (ValueError, TypeError, KeyError, UnicodeError, InvalidSignature, RecursionError):
        raise BackendError("owner_proof_invalid") from None


def _permissions(fd, directory=False):
    info = os.fstat(fd)
    if (not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            or stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600)
            or info.st_uid != os.geteuid() or (not directory and info.st_nlink != 1)):
        raise BackendError("ownership_permissions")


def _read(directory_fd, name, maximum):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    with os.fdopen(fd, "rb") as source:
        _permissions(source.fileno())
        data = source.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("ownership_bounds")
    return data


def _create(directory_fd, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory_fd)
    with os.fdopen(fd, "wb") as target:
        target.write(data)
        target.flush()
        os.fsync(target.fileno())


def _encoded(record):
    return json.dumps(record, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"


class OwnerStore:
    def __init__(self, directory, board_id):
        self.directory = Path(directory)
        self.board_id = board_id
        self.poisoned = False
        self.board_der = self.board_key_der = None
        try:
            with self._locked() as fd:
                identity = json_object(_read(fd, "board.json", 16384))
                if set(identity) != {"version", "board_id", "certificate", "private_key"}:
                    raise ValueError()
                if not integer(identity["version"], 1, 1) or identity["board_id"] != board_id:
                    raise ValueError()
                self.board_der = unb64(identity["certificate"], 4096)
                self.board_key_der = unb64(identity["private_key"], 4096)
                private_key(self.board_key_der, certificate(self.board_der, "board"))
                self._state(fd)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            raise BackendError("ownership_state_invalid") from None

    def ensure_healthy(self):
        if self.poisoned:
            raise BackendError("ownership_store_poisoned")

    @contextmanager
    def _locked(self):
        self.ensure_healthy()
        directory = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            _permissions(directory, directory=True)
            lock = os.open("ownership.lock", os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            try:
                _permissions(lock)
                fcntl.flock(lock, fcntl.LOCK_EX)
                # The lock inode is permanent, unlike ownership.json.
                actual = os.stat("ownership.lock", dir_fd=directory, follow_symlinks=False)
                if (actual.st_dev, actual.st_ino) != (os.fstat(lock).st_dev, os.fstat(lock).st_ino):
                    raise BackendError("ownership_lock_changed")
                self.ensure_healthy()
                yield directory
            finally:
                os.close(lock)
        finally:
            os.close(directory)

    def _state(self, fd):
        record = json_object(_read(fd, "ownership.json", 8192))
        if set(record) != {"version", "board_id", "epoch", "owner_certificate"}:
            raise ValueError()
        if (not integer(record["version"], 1, 1) or record["board_id"] != self.board_id
                or not integer(record["epoch"], 0, MAX_EPOCH)):
            raise ValueError()
        der = None if record["owner_certificate"] is None else unb64(record["owner_certificate"], 4096)
        if (der is None) != (record["epoch"] == 0):
            raise ValueError()
        if der is not None:
            certificate(der, "owner")
        return record["epoch"], der

    def current(self):
        try:
            with self._locked() as fd:
                return self._state(fd)
        except (OSError, ValueError, TypeError, KeyError, RecursionError, BackendError):
            self.poisoned = True
            raise BackendError("ownership_state_invalid") from None

    def authorize(self, epoch, leaf):
        current_epoch, current_leaf = self.current()
        if leaf is None or epoch != current_epoch or leaf != current_leaf:
            raise BackendError("owner_authorization_revoked")

    def status(self, challenge):
        epoch, leaf = self.current()
        return {"state": "unclaimed" if leaf is None else "owned", "epoch": epoch,
                "challenge": challenge, "board_certificate": b64(self.board_der),
                "owner_fingerprint": fingerprint(leaf)}

    def replace(self, operation, expected_epoch, der):
        certificate(der, "owner")
        if operation not in {"owner.enroll", "owner.recover"} or not integer(expected_epoch, 0, MAX_EPOCH):
            raise BackendError("owner_operation_invalid")
        try:
            with self._locked() as fd:
                try:
                    epoch, previous = self._state(fd)
                except (OSError, ValueError, TypeError, KeyError, RecursionError, BackendError):
                    self.poisoned = True
                    raise BackendError("ownership_state_invalid") from None
                if epoch != expected_epoch or (operation == "owner.enroll") != (previous is None):
                    raise BackendError("owner_epoch_conflict")
                if epoch == MAX_EPOCH or der == previous:
                    raise BackendError("owner_replacement_rejected")
                record = {"version": 1, "board_id": self.board_id, "epoch": epoch + 1,
                          "owner_certificate": b64(der)}
                temporary = ".ownership-" + secrets.token_hex(16)
                try:
                    _create(fd, temporary, _encoded(record))
                    os.replace(temporary, "ownership.json", src_dir_fd=fd, dst_dir_fd=fd)
                    os.fsync(fd)
                except OSError:
                    # Conservatively poison even before rename: no continued authority
                    # until a new service instance reloads a complete valid state.
                    self.poisoned = True
                    raise BackendError("ownership_commit_uncertain") from None
                finally:
                    try:
                        os.unlink(temporary, dir_fd=fd)
                    except FileNotFoundError:
                        pass
                return epoch + 1
        except OSError:
            self.poisoned = True
            raise BackendError("ownership_storage_failure") from None


def prepare_state(directory, identity_path, confirmation):
    if confirmation != "prepare-owner-state":
        raise BackendError("confirmation_required")
    board_id, _ = load_identity(identity_path)
    directory = Path(directory)
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        raise BackendError("ownership_directory_exists") from None
    try:
        der, key = generate_identity(board_id, "board")
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            _permissions(fd, directory=True)
            _create(fd, "board.json", _encoded({"version": 1, "board_id": board_id,
                    "certificate": b64(der), "private_key": b64(key)}))
            _create(fd, "ownership.json", _encoded({"version": 1, "board_id": board_id,
                    "epoch": 0, "owner_certificate": None}))
            # Publish lock last: incomplete preparation cannot be loaded as a store.
            _create(fd, "ownership.lock", b"")
            os.fsync(fd)
        finally:
            os.close(fd)
        parent = os.open(directory.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        OwnerStore(directory, board_id)
    except (OSError, ValueError, BackendError):
        raise BackendError("ownership_prepare_incomplete") from None
    return {"prepared": True, "board_id": board_id, "epoch": 0, "state_directory": str(directory)}
