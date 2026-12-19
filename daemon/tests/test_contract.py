"""Unified v1 fixture and fail-closed parser boundaries; no real device effects."""
import json
import os
from pathlib import Path
import tempfile
import sys
import unittest

from cooldeckd.bus import BackendError
from cooldeckd.identity import load_identity
from cooldeckd.terminal import MAX_PAYLOAD, decode_frame, encode_frame
from cooldeckd.usb_recovery import validate_result

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy"))
from ownership_interop import MemoryPeer, TemporaryBoard, client_context, public_credential


ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads((ROOT / "protocol" / "owner-request-fixtures.json").read_bytes())
FIXTURES = json.loads((ROOT / "protocol" / "fixtures.json").read_bytes())
QR = FIXTURES["qr"]["valid"]


class UnifiedOwnerRequestTests(unittest.TestCase):
    def setUp(self):
        self.board = TemporaryBoard()
        self.addCleanup(self.board.close)
        self.owner = public_credential("owner")
        self.board.store.replace("owner.enroll", 0, self.owner[0])

    def peer(self, challenge):
        pin = self.board.store.board_der
        peer = MemoryPeer(self.board.session(), client_context(pin, self.owner), pin)
        peer.status()
        peer.session.challenge = challenge
        return peer

    def test_every_fixed_owner_request_signature_passes_production_parser(self):
        self.assertEqual(VECTORS["version"], 1)
        accepted = []
        for case in VECTORS["cases"]:
            peer = self.peer(case["payload"]["challenge"])
            parsed = peer.send(case["request"])
            self.assertEqual(parsed["operation"], case["request"]["operation"])
            self.assertEqual(parsed["parameters"], case["payload"]["parameters"])
            accepted.append(parsed["operation"])
            with self.assertRaises(BackendError):
                peer.send(case["request"])
        self.assertEqual(accepted, [
            "wifi.scan", "wifi.join", "wifi.saved", "wifi.forget",
            "tailscale.login", "tailscale.install",
            "usb.enable", "usb.status", "usb.disable", "terminal.open",
        ])

    def test_unsigned_and_duplicate_outer_or_nested_keys_fail_closed(self):
        case = VECTORS["cases"][0]
        request = case["request"]
        protected, payload, signature = request["proof"].split(".")
        attacks = [
            json.dumps({key: value for key, value in request.items() if key != "proof"}, separators=(",", ":")),
            '{"version":1,"id":2,"operation":"wifi.scan","operation":"wifi.scan","proof":"x"}',
            json.dumps(dict(request, proof=protected + ".eyJ2ZXJzaW9uIjoxLCJ2ZXJzaW9uIjoxfQ." + signature), separators=(",", ":")),
            json.dumps(dict(request, proof=protected + "." + payload + "." + "A" * 86), separators=(",", ":")),
        ]
        for raw in attacks:
            peer = self.peer(case["payload"]["challenge"])
            peer.client.write(raw.encode() + b"\n")
            peer.transfer()
            with self.assertRaises(BackendError):
                peer.session.request()


class IdentityParserTests(unittest.TestCase):
    def load(self, content):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bootstrap.json"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as output:
                output.write(content)
            return load_identity(path)

    def test_public_qr_fixture_and_duplicate_escaped_key_boundary(self):
        board, secret = self.load(QR)
        self.assertEqual(board, "00112233445566778899aabbccddeeff")
        self.assertEqual(secret, bytes(range(32)))
        duplicate = QR[:-1] + ',"bo\\u0061rd_id":"00112233445566778899aabbccddeeff"}'
        for malformed in (duplicate, QR + " trailing", " " * 513, *FIXTURES["qr"]["invalid"]):
            with self.subTest(size=len(malformed)), self.assertRaises(BackendError):
                self.load(malformed)

    def test_noncanonical_secret_is_rejected(self):
        record = json.loads(QR)
        secret = record["bootstrap_secret"]
        for changed in ("", "a" * 42, "a" * 44, secret[:-1] + "9", secret + "="):
            with self.subTest(size=len(changed)), self.assertRaises(BackendError):
                self.load(json.dumps(dict(record, bootstrap_secret=changed)))


class TerminalFrameTests(unittest.TestCase):
    KINDS = {"input": 1, "output": 2, "credit": 3, "resize": 4, "close": 5}

    def test_shared_frame_vectors(self):
        for vector in FIXTURES["pty"]:
            with self.subTest(kind=vector["kind"]):
                fields = (self.KINDS[vector["kind"]], vector["stream"], vector["sequence"],
                          bytes.fromhex(vector["payload_hex"]))
                wire = bytes.fromhex(vector["wire_hex"])
                self.assertEqual(encode_frame(*fields), wire)
                self.assertEqual(decode_frame(wire), fields)

    def test_frame_lengths_and_bounds(self):
        largest = (2, 1, 0xffffffff, b"x" * MAX_PAYLOAD)
        self.assertEqual(decode_frame(encode_frame(*largest)), largest)
        for invalid in ((2, 1, 0, b"x" * (MAX_PAYLOAD + 1)), (1, 1, 0, b""), (1, 0, 0, b"x"),
                        (1, 1, 0x100000000, b"x"), (3, 1, 0, bytes(4)), (4, 1, 0, bytes(4)), (5, 1, 0, b"\xff")):
            with self.subTest(kind=invalid[0]), self.assertRaises(ValueError):
                encode_frame(*invalid)
        wire = bytes.fromhex(FIXTURES["pty"][0]["wire_hex"])
        for invalid in (wire[:-1], wire + b"x", b"\x02" + wire[1:], wire[:1] + b"\xff" + wire[2:]):
            with self.assertRaises(ValueError):
                decode_frame(invalid)


class USBResultTests(unittest.TestCase):
    def test_linked_requires_complete_evidence(self):
        linked = {"controller": "controller0", "interface": "usb0", "phase": "linked", "link_up": True,
                  "board_address": "192.168.77.1", "host_address": "192.168.77.2", "reason": None}
        self.assertEqual(validate_result(linked), linked)
        for change in ({"link_up": False}, {"board_address": None}, {"host_address": None},
                       {"reason": "no_link_or_power"}, {"host_address": "192.168.77.3"}, {"extra": 1}):
            with self.subTest(change=change), self.assertRaises(BackendError):
                validate_result({**linked, **change})


if __name__ == "__main__":
    unittest.main()
