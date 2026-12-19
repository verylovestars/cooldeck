"""Browser login effect fences and bounded IPC; never real node enrollment."""
import asyncio
import json
import socket
import socketserver
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from cooldeckd.bus import BackendError
from cooldeckd.ble import Peripheral
from cooldeckd.tailscale_login import login, valid_url
from cooldeckd.tailscale_login_helper import LocalLogin, serve
from test_backends import WiFiBus
from test_wifi import BOARD, KEY, MemoryPeer, TemporaryBoard, client_context, public_credential, signed_request


class LocalAPI(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    block_on_close = False


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *_):
        pass
    def do_GET(self):
        if self.path.endswith("watch-ipn-bus?mask=16"):
            self.server.watching = True
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.flush()
            if self.server.approval.wait(2):
                try:
                    self.wfile.write(json.dumps({"BrowseToURL": self.server.url}).encode() + b"\n")
                    self.wfile.flush()
                except OSError:
                    pass
            self.close_connection = True
            return
        if self.path.endswith("status?peers=false"):
            value = {"BackendState": self.server.state, "Self": {"Online": True}, "AuthURL": "https://login.tailscale.com/a/stale"}
        elif self.path.endswith("profiles/current"):
            value = {"ID": self.server.profile}
        elif self.path.endswith("prefs"):
            value = {"ControlURL": self.server.control}
        else:
            self.send_error(404)
            return
        data = json.dumps(value).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_POST(self):
        if self.path != "/localapi/v0/login-interactive" or not self.server.watching:
            self.send_error(400)
            return
        self.server.posts += 1
        self.send_response(204)
        self.end_headers()
        self.server.approval.set()


class LoginTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = str(Path(self.directory.name) / "api.sock")
        self.api = LocalAPI(self.path, Handler)
        self.api.state = "NeedsLogin"
        self.api.profile = ""
        self.api.control = "https://controlplane.tailscale.com"
        self.api.url = "https://login.tailscale.com/a/fresh"
        self.api.posts = 0
        self.api.watching = False
        self.api.approval = threading.Event()
        self.thread = threading.Thread(target=self.api.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.api.server_close)
        self.addCleanup(self.api.shutdown)
        self.helper_path = str(Path(self.directory.name) / "helper.sock")

    async def invoke(self, guard=lambda: None):
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(self.helper_path)
        listener.listen(1)
        def helper():
            with listener:
                connection, _ = listener.accept()
                with connection:
                    serve(connection, LocalLogin(self.path))
        worker = asyncio.create_task(asyncio.to_thread(helper))
        try:
            return await login(guard=guard, socket_path=self.helper_path)
        finally:
            await asyncio.wait_for(worker, 5)

    async def test_subscribed_fresh_url_not_cached_status(self):
        result = await self.invoke()
        self.assertEqual(result, {"outcome": "authorization_required", "state": "signed_out", "url": self.api.url})
        self.assertEqual(self.api.posts, 1)

    async def test_configured_node_is_unchanged_without_watch_or_post(self):
        self.api.state = "Running"
        self.assertEqual(await self.invoke(), {"outcome": "unchanged", "state": "connected", "url": None})
        self.assertFalse(self.api.watching)
        self.assertEqual(self.api.posts, 0)

    async def test_revoked_before_commit_has_no_effect(self):
        calls = 0
        def guard():
            nonlocal calls
            calls += 1
            if calls >= 3:
                raise BackendError("owner_authorization_revoked")
        with self.assertRaises(BackendError):
            await self.invoke(guard)
        self.assertEqual(self.api.posts, 0)

    async def test_state_recheck_does_not_restart_stopped_node(self):
        calls = 0
        def guard():
            nonlocal calls
            calls += 1
            if calls == 3:
                self.api.state = "Stopped"
        self.assertEqual((await self.invoke(guard))["state"], "stopped")
        self.assertEqual(self.api.posts, 0)

    async def test_profile_recheck_blocks_effect(self):
        calls = 0
        def guard():
            nonlocal calls
            calls += 1
            if calls == 3:
                self.api.profile = "other"
        with self.assertRaises(BackendError) as caught:
            await self.invoke(guard)
        self.assertEqual(caught.exception.code, "backend_rejected")
        self.assertEqual(self.api.posts, 0)

    async def test_custom_control_server_rejected_before_effects(self):
        self.api.control = "https://example.test"
        with self.assertRaises(BackendError) as caught:
            await self.invoke()
        self.assertEqual(caught.exception.code, "unsupported_control_server")
        self.assertEqual(self.api.posts, 0)

    async def test_invalid_url_after_submission_remains_unknown(self):
        self.api.url = "https://login.tailscale.com/a/token?redirect=elsewhere"
        with self.assertRaises(BackendError) as caught:
            await self.invoke()
        self.assertEqual(caught.exception.code, "outcome_unknown")
        self.assertEqual(self.api.posts, 1)

    async def test_lost_acknowledgment_after_commit_is_unknown_without_retry(self):
        commits = []
        async def interrupted(reader, writer):
            await reader.readline()
            writer.write(b'{"ready":true}\n')
            await writer.drain()
            commits.append(await reader.readline())
            writer.close()
            await writer.wait_closed()
        server = await asyncio.start_unix_server(interrupted, path=self.helper_path)
        async with server:
            with self.assertRaises(BackendError) as caught:
                await login(guard=lambda: None, socket_path=self.helper_path)
        self.assertEqual(caught.exception.code, "outcome_unknown")
        self.assertEqual(commits, [b'{"commit":true}\n'])

    def test_url_parser_rejects_browser_normalization_and_redirect_inputs(self):
        for url in ("https://login.tailscale.com:443/a/x", "https://login.tailscale.com/a/x\n",
                    "https://login.tailscale.com/a/%78", "https://login.tailscale.com/a/x#x",
                    "https://login.tailscale.com@evil.test/a/x", "https://login.tailscale.com/a/" + "x" * 257):
            self.assertFalse(valid_url(url))


class SignedLoginTests(unittest.IsolatedAsyncioTestCase):
    async def test_owner_signature_replay_and_bootstrap_boundary(self):
        with tempfile.TemporaryDirectory():
            board = TemporaryBoard()
            self.addCleanup(board.close)
            credential = public_credential("owner")
            board.store.replace("owner.enroll", 0, credential[0])
            for bootstrap, parameters in ((False, {}), (True, {}), (False, {"auth_key": "forbidden"})):
                pin = board.store.board_der
                peer = MemoryPeer(board.session(), client_context() if bootstrap else client_context(pin, credential), None if bootstrap else pin)
                peer.status()
                request = signed_request(credential, peer.session.challenge, 1, "tailscale.login", parameters)
                peer.client.write(json.dumps(request).encode() + b"\n")
                peer.transfer()
                bus = WiFiBus()
                bus.bus = SimpleNamespace(connected=False)
                app = Peripheral(bus, BOARD, KEY, "/adapter", board.store)
                app.session = peer.session
                calls = 0
                async def backend(*, guard):
                    nonlocal calls
                    guard(); calls += 1
                    return {"outcome": "unchanged", "state": "connected", "url": None}
                with patch("cooldeckd.ble.tailscale_login", backend), patch("builtins.print"):
                    await app.respond(peer.session)
                    self.assertEqual(calls, 1 if not bootstrap and not parameters else 0)
                    if not bootstrap and not parameters:
                        peer.client.write(json.dumps(request).encode() + b"\n")
                        peer.transfer()
                        await app.respond(peer.session)
                        self.assertEqual(calls, 1)
                    self.assertIsNone(app.session)
