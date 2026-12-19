import base64
import os
from pathlib import Path
import stat
import tempfile
import types
import unittest
from unittest.mock import patch

from cooldeckd.ssh_status import observe_ssh, owner_required


def host_key_line():
    algorithm = b"ssh-ed25519"
    key = bytes(range(32))
    blob = len(algorithm).to_bytes(4, "big") + algorithm + len(key).to_bytes(4, "big") + key
    return b"ssh-ed25519 " + base64.b64encode(blob) + b" board\n"


class SSHStatusTests(unittest.TestCase):
    def observe(self, tailscale, wifi, content=None, account_exists=True, unsafe=False):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ssh_host_ed25519_key.pub"
            path.write_bytes(host_key_line() if content is None else content)
            actual = os.stat(path)
            mode = actual.st_mode | (stat.S_IWGRP if unsafe else 0)
            fake = types.SimpleNamespace(st_mode=mode, st_uid=0)
            with patch("cooldeckd.ssh_status.os.fstat", return_value=fake):
                return observe_ssh(tailscale, wifi, host_key_path=path,
                                   account_exists=account_exists)

    def test_authenticated_observation_selects_tailscale_before_wifi(self):
        observed = self.observe(
            {"state": "connected", "online": True,
             "addresses": ["100.64.0.10", "fe80::1"]},
            {"devices": [{"state": 100, "managed": True,
                           "addresses": [{"address": "192.168.1.10"},
                                         {"address": "127.0.0.1"}]}]},
        )
        self.assertEqual(observed["state"], "ready")
        self.assertEqual(observed["account"], "cooldeck-admin")
        self.assertEqual(observed["port"], 22)
        self.assertTrue(observed["host_key_fingerprint"].startswith("SHA256:"))
        self.assertEqual([(route["kind"], route["host"]) for route in observed["routes"]], [
            ("tailscale", "100.64.0.10"), ("wifi", "192.168.1.10")
        ])
        self.assertTrue(all(route["source"] == "authenticated-board-status"
                            for route in observed["routes"]))

    def test_missing_route_is_explicit_and_retains_authenticated_pin(self):
        observed = self.observe({"state": "offline", "online": False, "addresses": []},
                                {"devices": []})
        self.assertEqual(observed["state"], "no_route")
        self.assertEqual(observed["reason"], "no_observed_route")
        self.assertEqual(observed["routes"], [])
        self.assertIn("host_key_fingerprint", observed)

    def test_unsafe_or_malformed_host_key_and_missing_account_block(self):
        for content, unsafe, account, reason in (
            (b"ssh-ed25519 not-base64\n", False, True, "host_key_unavailable"),
            (host_key_line(), True, True, "host_key_unavailable"),
            (host_key_line(), False, False, "account_unavailable"),
        ):
            with self.subTest(reason=reason):
                observed = self.observe({}, {}, content=content, unsafe=unsafe,
                                        account_exists=account)
                self.assertEqual(observed, {"state": "blocked", "reason": reason})

    def test_bootstrap_status_never_discloses_route_or_pin(self):
        self.assertEqual(owner_required(), {
            "state": "owner_required", "reason": "owner_authorization_required"
        })


if __name__ == "__main__":
    unittest.main()
