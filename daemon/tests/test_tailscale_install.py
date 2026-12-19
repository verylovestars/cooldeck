"""Owner-authorized package-install fences; no package, network or board effects."""
import asyncio
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from cooldeckd.ble import Peripheral
from cooldeckd.bus import BackendError
from cooldeckd.tailscale import Tailscale, install_result
from cooldeckd.tailscale_install import install
from cooldeckd.tailscale_install_helper import LocalInstall, serve
from test_backends import WiFiBus
from test_wifi import BOARD, KEY, MemoryPeer, TemporaryBoard, client_context, public_credential, signed_request


ABSENT = {"state": "package_absent", "package": "absent", "localapi": False}
READY = {"state": "signed_out", "package": "installed", "localapi": True}


class FakeInstaller:
    def __init__(self, statuses=None, result=None):
        self.statuses = list(statuses or [ABSENT, ABSENT])
        self.result = result or install_result("installed", None, READY)
        self.effects = 0

    def status(self):
        return self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]

    def install(self, confirmation, *, deadline_seconds):
        self.effects += 1
        self.confirmation = confirmation
        self.deadline = deadline_seconds
        return self.result


class InstallHelperTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.socket_path = str(Path(self.directory.name) / "helper.sock")
        self.key = Path(self.directory.name) / "keyring.gpg"
        self.source = Path(self.directory.name) / "tailscale.list"
        self.patches = [
            patch("cooldeckd.tailscale.platform.system", return_value="Linux"),
            patch("cooldeckd.tailscale.os.geteuid", return_value=0),
            patch("cooldeckd.tailscale.shutil.which", return_value="/usr/bin/apt-get"),
            patch("cooldeckd.tailscale.os_release", return_value={"ID": "ubuntu", "VERSION_CODENAME": "noble"}),
            patch("cooldeckd.tailscale_install_helper.KEY_PATH", self.key),
            patch("cooldeckd.tailscale_install_helper.SOURCE_PATH", self.source),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    async def invoke(self, backend, guard=lambda: None):
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(self.socket_path)
        listener.listen(1)
        def helper():
            with listener:
                connection, _ = listener.accept()
                with connection:
                    serve(connection, LocalInstall(backend))
        worker = asyncio.create_task(asyncio.to_thread(helper))
        try:
            return await install(guard=guard, socket_path=self.socket_path)
        finally:
            await asyncio.wait_for(worker, 5)

    async def test_explicit_commit_returns_observed_service_not_acceptance(self):
        backend = FakeInstaller()
        result = await self.invoke(backend)
        self.assertEqual(result, install_result("installed", None, READY))
        self.assertEqual((backend.effects, backend.confirmation, backend.deadline), (1, "install-tailscale", 85))

    async def test_existing_install_is_observed_unchanged_without_effect(self):
        backend = FakeInstaller([READY])
        self.assertEqual(await self.invoke(backend), install_result("unchanged", None, READY))
        self.assertEqual(backend.effects, 0)

    async def test_stopped_existing_install_is_not_reinstalled(self):
        stopped = {"state": "service_stopped", "package": "installed", "localapi": False}
        backend = FakeInstaller([stopped])
        self.assertEqual(await self.invoke(backend), install_result("unchanged", None, stopped))
        self.assertEqual(backend.effects, 0)

    async def test_revoked_before_commit_has_zero_install_effect(self):
        calls = 0
        def guard():
            nonlocal calls
            calls += 1
            if calls >= 3:
                raise BackendError("owner_authorization_revoked")
        backend = FakeInstaller()
        with self.assertRaises(BackendError):
            await self.invoke(backend, guard)
        self.assertEqual(backend.effects, 0)

    async def test_lost_reply_after_commit_is_unknown_without_retry(self):
        commits = []
        async def interrupted(reader, writer):
            await reader.readline()
            writer.write(b'{"ready":true}\n')
            await writer.drain()
            commits.append(await reader.readline())
            writer.close()
            await writer.wait_closed()
        server = await asyncio.start_unix_server(interrupted, path=self.socket_path)
        async with server:
            with self.assertRaises(BackendError) as caught:
                await install(guard=lambda: None, socket_path=self.socket_path)
        self.assertEqual(caught.exception.code, "outcome_unknown")
        self.assertEqual(commits, [b'{"commit":true}\n'])

    async def test_conflicting_source_files_fail_before_commit(self):
        self.source.write_text("unmanaged source")
        backend = FakeInstaller()
        with self.assertRaises(BackendError) as caught:
            await self.invoke(backend)
        self.assertEqual(caught.exception.code, "repository_configuration_conflict")
        self.assertEqual(backend.effects, 0)


class InstallBoundaryTests(unittest.IsolatedAsyncioTestCase):
    async def test_owner_signature_empty_parameters_replay_and_bootstrap(self):
        board = TemporaryBoard()
        self.addCleanup(board.close)
        credential = public_credential("owner")
        board.store.replace("owner.enroll", 0, credential[0])
        for bootstrap, parameters in ((False, {}), (True, {}), (False, {"auth_key": "forbidden"})):
            pin = board.store.board_der
            peer = MemoryPeer(board.session(), client_context() if bootstrap else client_context(pin, credential), None if bootstrap else pin)
            peer.status()
            request = signed_request(credential, peer.session.challenge, 1, "tailscale.install", parameters)
            peer.client.write(json.dumps(request).encode() + b"\n")
            peer.transfer()
            bus = WiFiBus()
            bus.bus = type("Connection", (), {"connected": False})()
            app = Peripheral(bus, BOARD, KEY, "/adapter", board.store)
            app.session = peer.session
            calls = 0
            async def backend(*, guard):
                nonlocal calls
                guard()
                calls += 1
                return install_result("installed", None, READY)
            with patch("cooldeckd.ble.tailscale_install", backend), patch("builtins.print"):
                await app.respond(peer.session)
                self.assertEqual(calls, 1 if not bootstrap and not parameters else 0)
                if not bootstrap and not parameters:
                    peer.client.write(json.dumps(request).encode() + b"\n")
                    peer.transfer()
                    await app.respond(peer.session)
                    self.assertEqual(calls, 1)
                self.assertIsNone(app.session)

    def test_official_download_policy_rejects_redirect_hosts_before_network(self):
        for url in ("http://pkgs.tailscale.com/stable/ubuntu/noble.noarmor.gpg",
                    "https://pkgs.tailscale.com.evil.test/stable/ubuntu/noble.noarmor.gpg",
                    "https://pkgs.tailscale.com/stable/ubuntu/noble.list"):
            with patch("cooldeckd.tailscale.urllib.request.urlopen") as opened, self.assertRaises(BackendError):
                Tailscale._download(url)
            opened.assert_not_called()

    def test_official_download_policy_accepts_repository_files(self):
        for suffix in (".noarmor.gpg", ".tailscale-keyring.list"):
            url = "https://pkgs.tailscale.com/stable/debian/trixie" + suffix
            with patch("cooldeckd.tailscale.urllib.request.urlopen") as opened:
                response = opened.return_value.__enter__.return_value
                response.url = url
                response.read.return_value = b"content"
                self.assertEqual(Tailscale._download(url), b"content")


if __name__ == "__main__":
    unittest.main()
