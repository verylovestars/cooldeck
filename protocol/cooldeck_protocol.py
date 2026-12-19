"""CoolDeck v1 language-neutral wire codecs.

QR material is secret. Never log input, parsed values, or exception context.
Signed-request decoding below validates deterministic wire shape only; production
authorization additionally requires TLS mode, exact pins, and ES256 verification.
PTY frames are valid only inside an authenticated owner-authorized TLS session.
"""

import base64
import binascii
from dataclasses import dataclass, field
import json
import re
import struct

VERSION = 1
MAX_QR_BYTES = 512
MAX_DOCUMENT_BYTES = 16384
MAX_PTY_PAYLOAD = 1024
MAX_CREDIT = 65536
HEADER = struct.Struct("!BBIIH")  # version, kind, stream, sequence, payload length
KINDS = {"input": 1, "output": 2, "credit": 3, "resize": 4, "close": 5}
CAPABILITIES = ("ble_peripheral", "network_manager", "tailscale", "openssh", "usb_recovery")
REASONS = {"not_probed", "not_supported", "service_unavailable", "permission_denied", "no_device_controller", "controller_busy", "network_helper_unavailable"}
IDENTIFIER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}\Z")
BOARD_ID = re.compile(r"[0-9a-f]{32}\Z")
OWNER_REQUEST_OPERATIONS = (
    "wifi.scan", "wifi.join", "wifi.saved", "wifi.forget",
    "tailscale.login", "tailscale.install",
    "usb.enable", "usb.status", "usb.disable", "terminal.open",
)
JWS_HEADER = {"alg": "ES256", "typ": "cooldeck-owner-request+jws"}
INTERFACE = re.compile(r"[a-zA-Z0-9_.:-]{1,15}\Z")
LOWER_HEX = re.compile(r"(?:[0-9a-f]{2}){1,32}\Z")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")


class ProtocolError(ValueError):
    """Contains a fixed error code only, never rejected input."""


def _require(condition, code):
    if not condition:
        raise ProtocolError(code)


def _integer(value, low, high):
    return type(value) is int and low <= value <= high


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "duplicate_field")
        result[key] = value
    return result


def _document(raw, limit):
    _require(type(raw) is bytes and len(raw) <= limit, "document_bounds")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    except (ValueError, UnicodeError, RecursionError):
        raise ProtocolError("invalid_document") from None
    _require(type(value) is dict, "invalid_document")
    return value


def _fields(value, names):
    _require(type(value) is dict and set(value) == set(names), "invalid_fields")


def _identifier(value):
    return type(value) is str and IDENTIFIER.fullmatch(value) is not None


@dataclass(frozen=True)
class EnrollmentRecord:
    board_id: str
    bootstrap_secret: bytes = field(repr=False)


def decode_qr(raw):
    """Parse QR JSON; shape validation cannot establish randomness or trust."""
    value = _document(raw, MAX_QR_BYTES)
    _fields(value, ("version", "board_id", "bootstrap_secret"))
    _require(type(value["version"]) is int and value["version"] == VERSION, "unsupported_version")
    board = value["board_id"]
    _require(type(board) is str and BOARD_ID.fullmatch(board) is not None, "invalid_board_id")
    secret = value["bootstrap_secret"]
    _require(type(secret) is str and re.fullmatch(r"[A-Za-z0-9_-]{43}", secret) is not None, "invalid_secret")
    try:
        decoded = base64.b64decode(secret + "=", altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise ProtocolError("invalid_secret") from None
    _require(len(decoded) == 32 and base64.urlsafe_b64encode(decoded).decode().rstrip("=") == secret, "invalid_secret")
    return EnrollmentRecord(board, decoded)


def decode_capabilities(raw):
    """Explicit observations, not permission grants or current link readiness.

    Each required capability has status available/unavailable/unknown and a
    machine-readable reason. Only discovered UDC identifiers may occur in
    controllers; a physical connector name is optional adapter metadata.
    """
    value = _document(raw, MAX_DOCUMENT_BYTES)
    _fields(value, ("version", "capabilities", "controllers"))
    _require(type(value["version"]) is int and value["version"] == VERSION, "unsupported_version")
    capabilities = value["capabilities"]
    _fields(capabilities, CAPABILITIES)
    for observation in capabilities.values():
        _fields(observation, ("status", "reason"))
        status, reason = observation["status"], observation["reason"]
        _require(type(status) is str and status in {"available", "unavailable", "unknown"}, "invalid_status")
        _require(reason is None if status == "available" else type(reason) is str and reason in REASONS, "invalid_reason")
        _require(status != "unknown" or reason == "not_probed", "invalid_reason")
        _require(status != "unavailable" or reason != "not_probed", "invalid_reason")
    controllers = value["controllers"]
    _require(type(controllers) is list and len(controllers) <= 32, "controller_bounds")
    seen = set()
    for controller in controllers:
        _fields(controller, ("id", "port_label"))
        identifier, label = controller["id"], controller["port_label"]
        _require(_identifier(identifier) and identifier not in seen, "invalid_controller")
        _require(label is None or type(label) is str and 0 < len(label) <= 128 and all(ord(c) >= 32 for c in label), "invalid_port_label")
        seen.add(identifier)
    _require(capabilities["usb_recovery"]["status"] != "available" or bool(controllers), "missing_controller")
    _require(capabilities["usb_recovery"]["reason"] != "no_device_controller" or not controllers, "unexpected_controller")
    return value


@dataclass(frozen=True)
class PtyFrame:
    kind: str
    stream: int
    sequence: int
    payload: bytes = field(repr=False)


def _validate_frame(frame):
    _require(type(frame.kind) is str and frame.kind in KINDS, "invalid_frame_kind")
    _require(_integer(frame.stream, 1, 0xffffffff), "invalid_stream")
    _require(_integer(frame.sequence, 0, 0xffffffff), "invalid_sequence")
    _require(type(frame.payload) is bytes and len(frame.payload) <= MAX_PTY_PAYLOAD, "payload_bounds")
    if frame.kind in {"input", "output"}:
        _require(bool(frame.payload), "empty_data")
    elif frame.kind == "credit":
        _require(len(frame.payload) == 4, "credit_bounds")
        _require(1 <= int.from_bytes(frame.payload, "big") <= MAX_CREDIT, "credit_bounds")
    elif frame.kind == "resize":
        _require(len(frame.payload) == 4, "resize_bounds")
        columns, rows = struct.unpack("!HH", frame.payload)
        _require(1 <= columns <= 4096 and 1 <= rows <= 4096, "resize_bounds")
    else:
        _require(len(frame.payload) == 1 and frame.payload[0] in {0, 1, 2, 3}, "close_reason")


def encode_pty(frame):
    _validate_frame(frame)
    return HEADER.pack(VERSION, KINDS[frame.kind], frame.stream, frame.sequence, len(frame.payload)) + frame.payload


def decode_pty(raw):
    _require(type(raw) is bytes and HEADER.size <= len(raw) <= HEADER.size + MAX_PTY_PAYLOAD, "frame_bounds")
    version, kind, stream, sequence, size = HEADER.unpack_from(raw)
    _require(version == VERSION, "unsupported_version")
    _require(size == len(raw) - HEADER.size, "frame_length")
    name = next((name for name, number in KINDS.items() if number == kind), None)
    frame = PtyFrame(name, stream, sequence, raw[HEADER.size:])
    _validate_frame(frame)
    return frame


def _base64url(value, maximum):
    _require(type(value) is str and 0 < len(value) <= (maximum * 4 + 2) // 3, "invalid_base64url")
    _require(re.fullmatch(r"[A-Za-z0-9_-]+", value) is not None, "invalid_base64url")
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise ProtocolError("invalid_base64url") from None
    _require(len(decoded) <= maximum and base64.urlsafe_b64encode(decoded).decode().rstrip("=") == value,
             "invalid_base64url")
    return decoded


def _owner_parameters(operation, parameters):
    _require(type(parameters) is dict, "invalid_parameters")
    if operation == "wifi.scan":
        _fields(parameters, ("interface",))
        _require(type(parameters["interface"]) is str and INTERFACE.fullmatch(parameters["interface"]) is not None,
                 "invalid_parameters")
    elif operation == "wifi.join":
        _fields(parameters, ("interface", "ssid_hex", "security", "password"))
        interface, ssid, security, password = (parameters[name] for name in
                                               ("interface", "ssid_hex", "security", "password"))
        _require(type(interface) is str and INTERFACE.fullmatch(interface) is not None, "invalid_parameters")
        _require(type(ssid) is str and LOWER_HEX.fullmatch(ssid) is not None, "invalid_parameters")
        _require(type(security) is str and security in {"open", "wpa-psk", "sae"}, "invalid_parameters")
        if security == "open":
            _require(password is None, "invalid_parameters")
        elif security == "wpa-psk":
            _require(type(password) is str and
                     ((8 <= len(password.encode("utf-8")) <= 63 and all(32 <= ord(c) <= 126 for c in password))
                      or re.fullmatch(r"[0-9A-Fa-f]{64}", password) is not None), "invalid_parameters")
        else:
            _require(type(password) is str and 1 <= len(password.encode("utf-8")) <= 63 and "\x00" not in password,
                     "invalid_parameters")
    elif operation in {"wifi.saved", "tailscale.login", "tailscale.install"}:
        _fields(parameters, ())
    elif operation == "wifi.forget":
        _fields(parameters, ("connection_uuid", "ssid_hex"))
        _require(type(parameters["connection_uuid"]) is str and
                 UUID.fullmatch(parameters["connection_uuid"]) is not None, "invalid_parameters")
        _require(type(parameters["ssid_hex"]) is str and
                 LOWER_HEX.fullmatch(parameters["ssid_hex"]) is not None, "invalid_parameters")
    elif operation == "usb.enable":
        _fields(parameters, ("controller", "external_power_confirmed"))
        _require(_identifier(parameters["controller"]) and
                 type(parameters["external_power_confirmed"]) is bool and
                 parameters["external_power_confirmed"], "invalid_parameters")
    elif operation in {"usb.status", "usb.disable"}:
        _fields(parameters, ("controller",))
        _require(_identifier(parameters["controller"]), "invalid_parameters")
    else:
        _fields(parameters, ("columns", "rows"))
        _require(_integer(parameters["columns"], 1, 4096) and _integer(parameters["rows"], 1, 4096),
                 "invalid_parameters")


def decode_owner_request_shape(raw):
    """Decode a v1 owner request without claiming signature authorization.

    The returned signing_input and signature are for an independent ES256
    implementation to verify against the current pinned owner certificate.
    """
    request = _document(raw, 32767)
    _fields(request, ("version", "id", "operation", "proof"))
    _require(_integer(request["version"], VERSION, VERSION), "unsupported_version")
    _require(_integer(request["id"], 1, 0xffffffff), "invalid_request_id")
    operation = request["operation"]
    _require(type(operation) is str and operation in OWNER_REQUEST_OPERATIONS, "invalid_operation")
    proof = request["proof"]
    _require(type(proof) is str and proof.isascii() and 0 < len(proof) <= 4096, "invalid_proof")
    segments = proof.split(".")
    _require(len(segments) == 3, "invalid_proof")
    protected, encoded_payload, encoded_signature = segments
    header = _document(_base64url(protected, 256), 256)
    payload = _document(_base64url(encoded_payload, 2048), 2048)
    signature = _base64url(encoded_signature, 64)
    _require(header == JWS_HEADER and len(signature) == 64, "invalid_proof")
    _fields(payload, ("version", "board_id", "operation", "challenge", "epoch",
                      "request_id", "certificate_sha256", "parameters"))
    _require(_integer(payload["version"], VERSION, VERSION), "unsupported_version")
    _require(type(payload["board_id"]) is str and BOARD_ID.fullmatch(payload["board_id"]) is not None,
             "invalid_board_id")
    _require(_integer(payload["request_id"], 1, 0xffffffff) and
             payload["operation"] == operation and payload["request_id"] == request["id"], "binding_mismatch")
    _require(_integer(payload["epoch"], 1, 0x7fffffff), "invalid_epoch")
    _require(type(payload["challenge"]) is str and len(_base64url(payload["challenge"], 32)) == 32,
             "invalid_challenge")
    _require(type(payload["certificate_sha256"]) is str and
             FINGERPRINT.fullmatch(payload["certificate_sha256"]) is not None, "invalid_fingerprint")
    _owner_parameters(operation, payload["parameters"])
    return {
        "request": request,
        "payload": payload,
        "signing_input": (protected + "." + encoded_payload).encode("ascii"),
        "signature": signature,
    }


def decode_usb_result(raw):
    value = _document(raw, 4095)
    _fields(value, ("controller", "interface", "phase", "link_up",
                    "board_address", "host_address", "reason"))
    _require(_identifier(value["controller"]), "invalid_controller")
    _require(value["interface"] is None or
             type(value["interface"]) is str and INTERFACE.fullmatch(value["interface"]) is not None,
             "invalid_interface")
    _require(value["phase"] in {"unavailable", "ready", "waiting", "linked", "failed"},
             "invalid_usb_phase")
    _require(type(value["link_up"]) is bool, "invalid_link_state")
    _require(value["board_address"] in {None, "192.168.77.1"} and
             value["host_address"] in {None, "192.168.77.2"}, "invalid_usb_address")
    reasons = {
        None, "usb_unavailable", "controller_not_found", "controller_busy",
        "configfs_unavailable", "ncm_unavailable", "network_helper_unavailable",
        "external_power_required", "setup_failed", "cleanup_failed",
        "no_link_or_power", "not_enabled",
    }
    _require(value["reason"] in reasons, "invalid_usb_reason")
    if value["phase"] == "linked":
        _require(value["link_up"] and value["board_address"] == "192.168.77.1"
                 and value["host_address"] == "192.168.77.2"
                 and value["reason"] is None, "invalid_link_state")
    return value
