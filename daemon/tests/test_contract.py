"""Unified v1 fixture and fail-closed parser boundaries; no real device effects."""
import json
import os
from pathlib import Path
import tempfile
import sys
import unittest

from cooldeckd.bus import BackendError
from cooldeckd.identity import load_identity

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy"))
from ownership_interop import MemoryPeer, TemporaryBoard, client_context, public_credential


ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads((ROOT / "protocol" / "owner-request-fixtures.json").read_bytes())
QR = json.loads((ROOT / "protocol" / "fixtures.json").read_bytes())["qr"]["valid"]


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
            "tailscale.login", "tailscale.install", "terminal.open",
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
        for malformed in (duplicate, QR + " trailing", " " * 513):
            with self.subTest(size=len(malformed)), self.assertRaises(BackendError):
                self.load(malformed)


if __name__ == "__main__":
    unittest.main()
