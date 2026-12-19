"""Portable fixture checks. No handshake or signature security is claimed."""

import base64
import copy
import json
from pathlib import Path
import unittest

from cooldeck_protocol import (
    MAX_PTY_PAYLOAD, ProtocolError, PtyFrame,
    decode_capabilities, decode_owner_request_shape, decode_pty, decode_qr,
    decode_usb_result, encode_pty,
)

FIXTURES = json.loads(Path(__file__).with_name("fixtures.json").read_text())
OWNER_REQUESTS = json.loads(Path(__file__).with_name("owner-request-fixtures.json").read_text())
USB_FIXTURES = json.loads(Path(__file__).with_name("usb-fixtures.json").read_text())


class ProtocolTests(unittest.TestCase):
    def test_qr_fixture(self):
        record = decode_qr(FIXTURES["qr"]["valid"].encode())
        self.assertEqual(record.bootstrap_secret.hex(), FIXTURES["qr"]["secret_hex"])
        self.assertNotIn("bootstrap_secret", repr(record))

    def test_invalid_qr_material(self):
        for raw in FIXTURES["qr"]["invalid"]:
            with self.subTest(raw=raw), self.assertRaises(ProtocolError):
                decode_qr(raw.encode())
        valid = FIXTURES["qr"]["valid"]
        value = json.loads(valid)
        for secret in ("", "a" * 42, "a" * 44, value["bootstrap_secret"][:-1] + "9", value["bootstrap_secret"] + "="):
            changed = dict(value, bootstrap_secret=secret)
            with self.subTest(size=len(secret)), self.assertRaises(ProtocolError):
                decode_qr(json.dumps(changed).encode())
        malformed = (
            valid[:-1] + ',"unknown":1}',
            valid.replace('"board_id"', '"board_id"')[:-1] + ',"bo\\u0061rd_id":"00112233445566778899aabbccddeeff"}',
            valid + " trailing",
        )
        for raw in malformed:
            with self.subTest(raw=raw[-32:]), self.assertRaises(ProtocolError):
                decode_qr(raw.encode())
        with self.assertRaises(ProtocolError):
            decode_qr(b" " * 513)

    def test_absence_and_unknown_never_report_available(self):
        for document in FIXTURES["capabilities"].values():
            parsed = decode_capabilities(json.dumps(document).encode())
            self.assertNotEqual(parsed["capabilities"]["usb_recovery"]["status"], "available")
            self.assertEqual(parsed["controllers"], [])

    def test_available_usb_requires_controller(self):
        document = copy.deepcopy(FIXTURES["capabilities"]["unknown"])
        document["capabilities"]["usb_recovery"] = {"status": "available", "reason": None}
        with self.assertRaises(ProtocolError):
            decode_capabilities(json.dumps(document).encode())
        document["controllers"] = [{"id": "controller.0", "port_label": None}]
        self.assertEqual(decode_capabilities(json.dumps(document).encode())["controllers"], document["controllers"])
        document["controllers"] *= 2
        with self.assertRaises(ProtocolError):
            decode_capabilities(json.dumps(document).encode())

    def test_missing_capability_rejected(self):
        document = copy.deepcopy(FIXTURES["capabilities"]["unknown"])
        del document["capabilities"]["openssh"]
        with self.assertRaises(ProtocolError):
            decode_capabilities(json.dumps(document).encode())

    def test_capability_duplicate_absence_and_bounds_fail_closed(self):
        duplicate = b'{"version":1,"version":1,"capabilities":{},"controllers":[]}'
        with self.assertRaises(ProtocolError):
            decode_capabilities(duplicate)
        document = copy.deepcopy(FIXTURES["capabilities"]["unknown"])
        document["controllers"] = [{"id": f"controller-{index}", "port_label": None} for index in range(33)]
        with self.assertRaises(ProtocolError):
            decode_capabilities(json.dumps(document).encode())
        with self.assertRaises(ProtocolError):
            decode_capabilities(b" " * 16385)

    def test_all_owner_signed_operation_vectors_have_one_v1_shape(self):
        self.assertEqual(OWNER_REQUESTS["version"], 1)
        operations = []
        for case in OWNER_REQUESTS["cases"]:
            encoded = json.dumps(case["request"], separators=(",", ":")).encode()
            decoded = decode_owner_request_shape(encoded)
            self.assertEqual(decoded["payload"], case["payload"])
            self.assertEqual(decoded["signing_input"], case["request"]["proof"].rsplit(".", 1)[0].encode())
            self.assertEqual(len(decoded["signature"]), 64)
            operations.append(case["request"]["operation"])
        self.assertEqual(operations, [
            "wifi.scan", "wifi.join", "wifi.saved", "wifi.forget",
            "tailscale.login", "tailscale.install", "terminal.open",
        ])

    def test_usb_owner_vectors_and_observed_link_evidence(self):
        operations = []
        for case in USB_FIXTURES["cases"]:
            decoded = decode_owner_request_shape(json.dumps(case["request"], separators=(",", ":")).encode())
            self.assertEqual(decoded["payload"], case["payload"])
            operations.append(case["request"]["operation"])
        self.assertEqual(operations, ["usb.enable", "usb.status", "usb.disable"])
        for phase, observed in USB_FIXTURES["observations"].items():
            self.assertEqual(decode_usb_result(json.dumps(observed).encode())["phase"], phase)
        false_link = dict(USB_FIXTURES["observations"]["linked"], host_address=None)
        with self.assertRaises(ProtocolError):
            decode_usb_result(json.dumps(false_link).encode())

    def test_owner_request_duplicate_unsigned_binding_and_bounds_reject(self):
        case = OWNER_REQUESTS["cases"][0]
        request = case["request"]
        protected, _, signature = request["proof"].split(".")
        def encoded(payload):
            body = json.dumps(payload, separators=(",", ":")).encode()
            segment = base64.urlsafe_b64encode(body).decode().rstrip("=")
            return json.dumps(dict(request, proof=f"{protected}.{segment}.{signature}"), separators=(",", ":")).encode()
        malformed = [
            b'{"version":1,"id":2,"operation":"wifi.scan","operation":"wifi.scan","proof":"x"}',
            json.dumps({key: value for key, value in request.items() if key != "proof"}).encode(),
            encoded(dict(case["payload"], request_id=True)),
            encoded(dict(case["payload"], challenge="A" * 42)),
            encoded(dict(case["payload"], parameters={"interface": "wlan0", "extra": 1})),
        ]
        duplicate_payload = base64.urlsafe_b64encode(b'{"version":1,"version":1}').decode().rstrip("=")
        malformed.append(json.dumps(dict(request, proof=f"{protected}.{duplicate_payload}.{signature}")).encode())
        malformed.append(json.dumps(dict(request, proof="x" * 4097)).encode())
        for raw in malformed:
            with self.subTest(size=len(raw)), self.assertRaises(ProtocolError):
                decode_owner_request_shape(raw)

    def test_pty_cross_language_vectors(self):
        for vector in FIXTURES["pty"]:
            with self.subTest(kind=vector["kind"]):
                frame = PtyFrame(vector["kind"], vector["stream"], vector["sequence"], bytes.fromhex(vector["payload_hex"]))
                wire = bytes.fromhex(vector["wire_hex"])
                self.assertEqual(encode_pty(frame), wire)
                self.assertEqual(decode_pty(wire), frame)

    def test_frame_lengths_and_bounds(self):
        frame = PtyFrame("output", 1, 0xffffffff, b"x" * MAX_PTY_PAYLOAD)
        self.assertEqual(decode_pty(encode_pty(frame)), frame)
        for invalid in (PtyFrame("output", 1, 0, b"x" * (MAX_PTY_PAYLOAD + 1)), PtyFrame("input", 0, 0, b"x"), PtyFrame("input", 1, 0x100000000, b"x"), PtyFrame("credit", 1, 0, b"\x00" * 4), PtyFrame("resize", 1, 0, b"\x00" * 4), PtyFrame("close", 1, 0, b"\xff")):
            with self.subTest(kind=invalid.kind), self.assertRaises(ProtocolError):
                encode_pty(invalid)
        wire = bytes.fromhex(FIXTURES["pty"][0]["wire_hex"])
        for invalid in (wire[:-1], wire + b"x", b"\x02" + wire[1:], wire[:1] + b"\xff" + wire[2:]):
            with self.assertRaises(ProtocolError):
                decode_pty(invalid)


if __name__ == "__main__":
    unittest.main()
