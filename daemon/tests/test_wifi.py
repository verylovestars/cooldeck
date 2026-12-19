"""Signed owner requests and asynchronous effect fences; never real networking."""
import asyncio
import json
import ssl
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from cooldeckd.ble import Peripheral
from cooldeckd.bus import BackendError, SystemBus
from cooldeckd.network import NM, NetworkManager
from cooldeckd.ownership import b64
from test_backends import WiFiBus
from test_saved_wifi import SavedBus, TARGET

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy"))
from ownership_interop import BOARD, KEY, MemoryPeer, TemporaryBoard, client_context, public_credential
from wifi_interop import signed_request


class SignedWiFiTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.board = TemporaryBoard()
        self.addCleanup(self.board.close)
        self.credential = public_credential("owner")
        self.board.store.replace("owner.enroll", 0, self.credential[0])

    def connection(self, bus=None, bootstrap=False):
        bus = bus or WiFiBus()
        bus.bus = SimpleNamespace(connected=False)
        pin = self.board.store.board_der
        context = client_context() if bootstrap else client_context(pin, self.credential)
        peer = MemoryPeer(self.board.session(), context, None if bootstrap else pin)
        peer.status()
        app = Peripheral(bus, BOARD, KEY, "/adapter", self.board.store)
        app.session = peer.session
        return peer, app, bus

    def request(self, peer, operation="wifi.scan", **kwargs):
        parameters = {"interface": "wlan0"}
        if operation == "wifi.join":
            parameters.update(ssid_hex="ff00", security="open", password=None)
        return signed_request(self.credential, peer.session.challenge, 1, operation, parameters, **kwargs)

    async def dispatch(self, peer, app, request):
        peer.client.write(json.dumps(request, separators=(",", ":")).encode() + b"\n")
        peer.transfer()
        with patch("builtins.print"):
            await app.respond(peer.session)

    async def test_public_cross_language_vectors_dispatch_and_replay_has_no_effect(self):
        cases = json.loads((Path(__file__).resolve().parents[2] / "protocol" / "owner-request-fixtures.json").read_bytes())["cases"]
        cases = [case for case in cases if case["request"]["operation"] in ("wifi.scan", "wifi.join")]
        self.assertEqual(len(cases), 2)
        for case in cases:
            peer, app, bus = self.connection()
            peer.session.challenge = case["payload"]["challenge"]
            await self.dispatch(peer, app, case["request"])
            self.assertEqual(bus.effects, 1)
            self.assertIs(app.session, peer.session)
            await self.dispatch(peer, app, case["request"])
            self.assertEqual(bus.effects, 1)
            self.assertIsNone(app.session)

    async def test_every_signed_binding_and_unknown_field_has_zero_effects(self):
        mutations = ({"version": True}, {"epoch": True}, {"epoch": 2}, {"request_id": True},
                     {"request_id": 3}, {"board_id": "f" * 32}, {"challenge": b64(bytes(32))},
                     {"operation": "wifi.join"}, {"certificate_sha256": "0" * 64},
                     {"extra": 1}, {"parameters": {"interface": "wlan0", "extra": 1}})
        for mutation in mutations:
            peer, app, bus = self.connection()
            await self.dispatch(peer, app, self.request(peer, overrides=mutation))
            self.assertEqual(bus.effects, 0)
            self.assertIsNone(app.session)

    async def test_unsigned_wrong_mode_wrong_signature_and_cross_session_reject(self):
        source, _, _ = self.connection()
        source_request = self.request(source)
        for kind in ("unsigned", "bootstrap", "signature", "cross-session", "duplicate", "padding", "outer-parameters"):
            peer, app, bus = self.connection(bootstrap=kind == "bootstrap")
            request = self.request(peer)
            header, payload, signature = request["proof"].split(".")
            if kind == "unsigned":
                request.pop("proof")
            elif kind == "signature":
                request["proof"] = header + "." + payload + "." + b64(bytes(64))
            elif kind == "cross-session":
                request = source_request
            elif kind == "duplicate":
                request["proof"] = b64(b'{"alg":"ES256","alg":"ES256","typ":"cooldeck-owner-request+jws"}') + "." + payload + "." + signature
            elif kind == "padding":
                request["proof"] = header + "=." + payload + "." + signature
            elif kind == "outer-parameters":
                request["parameters"] = {"interface": "wlan0"}
            await self.dispatch(peer, app, request)
            self.assertEqual(bus.effects, 0)
            self.assertIsNone(app.session)

    async def test_uint32_last_request_is_accepted_without_wrap(self):
        peer, app, bus = self.connection()
        peer.session.next_id = 0xffffffff
        request = self.request(peer, request_id=0xffffffff)
        await self.dispatch(peer, app, request)
        self.assertEqual(bus.effects, 1)
        await self.dispatch(peer, app, dict(request, id=1))
        self.assertEqual(bus.effects, 1)
        self.assertIsNone(app.session)

    async def test_revocation_or_disconnection_during_prerequisites_fences_effects(self):
        class GateBus(WiFiBus):
            def __init__(self):
                super().__init__()
                self.entered, self.release = asyncio.Event(), asyncio.Event()
            async def props(self, destination, path, interface):
                if interface == NM:
                    self.entered.set()
                    await self.release.wait()
                return await super().props(destination, path, interface)
        for operation in ("wifi.scan", "wifi.join"):
            for transition in ("disconnect", "revoke"):
                bus = GateBus()
                peer, app, _ = self.connection(bus)
                request = self.request(peer, operation)
                task = asyncio.create_task(self.dispatch(peer, app, request))
                await bus.entered.wait()
                if transition == "disconnect":
                    app.session = None
                else:
                    replacement = public_credential("replacement")
                    self.board.store.replace("owner.recover", 1, replacement[0])
                bus.release.set()
                await task
                self.assertEqual(bus.effects, 0)
                if transition == "revoke":
                    self.board.close()
                    self.board = TemporaryBoard()
                    self.addCleanup(self.board.close)
                    self.board.store.replace("owner.enroll", 0, self.credential[0])

    async def test_disconnect_cancels_discovery_and_old_error_cannot_close_new_session(self):
        class GateBus(WiFiBus):
            def __init__(self):
                super().__init__()
                self.entered = asyncio.Event()
            async def owner(self, name):
                self.entered.set()
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    raise BackendError("service_unavailable") from None
        bus = GateBus()
        peer, app, _ = self.connection(bus)
        task = asyncio.create_task(self.dispatch(peer, app, self.request(peer)))
        app.status_task = task
        await bus.entered.wait()
        with patch("builtins.print"):
            app.close()
        newer = SimpleNamespace(authenticated=True)
        app.session = newer
        await task
        self.assertIs(app.session, newer)
        self.assertEqual(bus.effects, 0)

    async def test_recovery_while_observing_drops_owner_response(self):
        class RecoveringBus(WiFiBus):
            async def props(inner, destination, path, interface):
                if inner.effects and interface == NM + ".Connection.Active":
                    self.board.store.replace("owner.recover", 1, public_credential("replacement")[0])
                return await super(RecoveringBus, inner).props(destination, path, interface)
        peer, app, bus = self.connection(RecoveringBus())
        await self.dispatch(peer, app, self.request(peer, "wifi.join"))
        self.assertEqual(bus.effects, 1)
        self.assertIsNone(app.session)
        self.assertEqual(peer.session.outgoing.pending, 0)

    async def test_authority_cannot_change_between_guard_and_bus_submission(self):
        authorized = True
        submitted_authority = []
        class Connection:
            async def call(inner, message):
                from dbus_next import Message, MessageType
                submitted_authority.append(authorized)
                return Message(message_type=MessageType.METHOD_RETURN, reply_serial=1)
        bus = SystemBus()
        bus.bus = Connection()
        def revoke():
            nonlocal authorized
            authorized = False
        def guard():
            if not authorized:
                raise BackendError("owner_authorization_revoked")
            # A scheduling gap before submission would send after revocation.
            asyncio.get_running_loop().call_soon(revoke)
        await bus.call(NM, "/", NM, "RequestScan", before_send=guard)
        await asyncio.sleep(0)
        self.assertEqual(submitted_authority, [True])
        with self.assertRaises(BackendError):
            await bus.call(NM, "/", NM, "RequestScan", before_send=guard)
        self.assertEqual(submitted_authority, [True])

    async def test_saved_and_forget_signed_dispatch_and_replay(self):
        for operation, parameters, effects in (("wifi.saved", {}, 0),
                                               ("wifi.forget", {"connection_uuid": TARGET, "ssid_hex": "43616665"}, 2)):
            peer, app, bus = self.connection(SavedBus())
            request = signed_request(self.credential, peer.session.challenge, 1, operation, parameters)
            await self.dispatch(peer, app, request)
            self.assertIs(app.session, peer.session)
            self.assertEqual(bus.effects, effects)
            await self.dispatch(peer, app, request)
            self.assertIsNone(app.session)
            self.assertEqual(bus.effects, effects)

    async def test_saved_profile_authorization_and_action_binding_have_zero_effects(self):
        for attack in ("bootstrap", "unsigned", "action", "parameters", "extra"):
            peer, app, bus = self.connection(SavedBus(), bootstrap=attack == "bootstrap")
            parameters = {"connection_uuid": TARGET, "ssid_hex": "43616665"}
            request = signed_request(self.credential, peer.session.challenge, 1, "wifi.forget", parameters)
            if attack == "unsigned":
                request.pop("proof")
            elif attack == "action":
                request["operation"] = "wifi.saved"
            elif attack == "parameters":
                request["parameters"] = {"connection_uuid": TARGET, "ssid_hex": "00"}
            elif attack == "extra":
                request = signed_request(self.credential, peer.session.challenge, 1, "wifi.saved", {"extra": True})
            await self.dispatch(peer, app, request)
            self.assertIsNone(app.session)
            self.assertEqual(bus.effects, 0)

    async def test_forget_disconnect_after_delete_cannot_deactivate(self):
        bus = SavedBus()
        peer, app, _ = self.connection(bus)
        bus.after_delete = lambda: setattr(app, "session", None)
        request = signed_request(self.credential, peer.session.challenge, 1, "wifi.forget",
                                 {"connection_uuid": TARGET, "ssid_hex": "43616665"})
        await self.dispatch(peer, app, request)
        self.assertEqual(bus.effects, 1)
        self.assertIn(TARGET, bus.active.values())
        self.assertNotIn("/profile", bus.profiles)

    async def stop_live(self, app):
        tasks = [task for task in (app.event_task, app.status_task) if task]
        with patch("builtins.print"):
            app.close()
        await asyncio.gather(*tasks, return_exceptions=True)

    def drain_wire(self, peer, app):
        # Exercise the actual indicated TLS output, including each Confirm.
        app.flush()
        while app.pending_since is not None:
            peer.incoming.write(app.tx.value)
            app.tx.Confirm()
        plaintext = bytearray()
        while True:
            try:
                plaintext.extend(peer.client.read(32768))
            except ssl.SSLWantReadError:
                break
        return [json.loads(line) for line in plaintext.splitlines()]

    async def next_wire(self, peer, app, timeout=3):
        async with asyncio.timeout(timeout):
            while app.pending_since is None:
                self.assertIs(app.session, peer.session)
                await asyncio.sleep(0.01)
        return self.drain_wire(peer, app)

    async def send_status(self, peer, app, request_id):
        with patch("cooldeckd.ble.probe", AsyncMock(return_value={"version": 1, "capabilities": {}})), \
                patch("cooldeckd.ble.Tailscale.status", return_value={"state": "not_installed"}):
            await self.dispatch(peer, app, {"version": 1, "id": request_id, "operation": "status"})

    async def live_connection(self, bus=None, bootstrap=False):
        peer, app, bus = self.connection(bus, bootstrap)
        self.addAsyncCleanup(self.stop_live, app)
        await self.send_status(peer, app, 2)
        status = self.drain_wire(peer, app)
        self.assertEqual([frame["id"] for frame in status], [2])
        return peer, app, bus

    async def test_owner_stream_reports_running_state_then_terminal_reply_and_fresh_idle(self):
        class GatedScan(WiFiBus):
            def __init__(self):
                super().__init__()
                self.entered, self.release = asyncio.Event(), asyncio.Event()
            async def call(self, destination, path, interface, member, *args, **kwargs):
                if member == "RequestScan":
                    self.entered.set()
                    await self.release.wait()
                return await super().call(destination, path, interface, member, *args, **kwargs)

        peer, app, bus = await self.live_connection(GatedScan())
        initial = (await self.next_wire(peer, app))[0]
        self.assertEqual((initial["event"], initial["sequence"], initial["phase"]), ("wifi.update", 1, "observed"))
        self.assertEqual((initial["challenge"], initial["epoch"], initial["authorization"]),
                         (peer.session.challenge, 1, "owner"))
        app.status_task = asyncio.create_task(self.dispatch(peer, app, self.request(peer, request_id=3)))
        operation = app.status_task
        await asyncio.wait_for(bus.entered.wait(), 1)
        running = (await self.next_wire(peer, app))[0]
        self.assertEqual((running["request_id"], running["operation"], running["phase"]), (3, "wifi.scan", "running"))
        self.assertFalse(operation.done())
        bus.release.set()
        await operation
        terminal = self.drain_wire(peer, app)
        self.assertEqual([(frame["id"], frame["operation"], frame["ok"]) for frame in terminal], [(3, "wifi.scan", True)])
        idle = (await self.next_wire(peer, app))[0]
        self.assertEqual((idle["sequence"], idle["request_id"], idle["phase"]), (3, None, "observed"))
        self.assertEqual(bus.effects, 1)

    async def test_bootstrap_never_starts_owner_event_stream(self):
        peer, app, bus = await self.live_connection(bootstrap=True)
        await asyncio.sleep(1.1)
        self.assertEqual(self.drain_wire(peer, app), [])
        self.assertEqual(bus.effects, 0)
        await self.dispatch(peer, app, self.request(peer, request_id=3))
        self.assertIsNone(app.session)

    async def test_changed_state_survives_backpressure_without_event_queue(self):
        peer, app, bus = await self.live_connection()
        initial = (await self.next_wire(peer, app))[0]
        self.assertEqual(initial["wifi"]["devices"][0]["state"], 30)
        bus.uuid, bus.ssid = TARGET, b"public"
        async with asyncio.timeout(3):
            while app.pending_since is None:
                await asyncio.sleep(0.01)
        # Hold the connected event unconfirmed while the network changes once.
        bus.uuid = None
        await asyncio.sleep(1.1)
        held = self.drain_wire(peer, app)
        self.assertEqual([(frame["sequence"], frame["wifi"]["devices"][0]["state"]) for frame in held], [(2, 100)])
        latest = (await self.next_wire(peer, app))[0]
        self.assertEqual((latest["sequence"], latest["wifi"]["devices"][0]["state"]), (3, 30))
        self.assertEqual(bus.effects, 0)

    async def test_reply_boundaries_discard_older_observations_even_without_visible_change(self):
        for operation in ("status", "wifi.scan"):
            with self.subTest(operation=operation):
                peer, app, bus = await self.live_connection()
                entered, release = asyncio.Event(), asyncio.Event()
                original = NetworkManager.observe
                first = True
                async def gated(backend, interface):
                    nonlocal first
                    observed = await original(backend, interface)
                    if first:
                        first = False
                        entered.set()
                        await release.wait()
                    return observed
                with patch("cooldeckd.ble.NetworkManager.observe", gated):
                    await asyncio.wait_for(entered.wait(), 1)
                    bus.uuid, bus.ssid = TARGET, b"public"
                    if operation == "status":
                        await self.send_status(peer, app, 3)
                    else:
                        await self.dispatch(peer, app, self.request(peer, request_id=3))
                    self.assertEqual(self.drain_wire(peer, app)[0]["id"], 3)
                    release.set()
                    fresh = (await self.next_wire(peer, app))[0]
                    self.assertEqual((fresh["sequence"], fresh["request_id"], fresh["wifi"]["devices"][0]["state"]), (1, None, 100))
                if operation == "wifi.scan":
                    # A fast operation can finish between samples with no state change.
                    await self.dispatch(peer, app, self.request(peer, request_id=4))
                    self.assertEqual(self.drain_wire(peer, app)[0]["id"], 4)
                    fresh = (await self.next_wire(peer, app))[0]
                    self.assertEqual((fresh["sequence"], fresh["request_id"], fresh["wifi"]["devices"][0]["state"]), (2, None, 100))
                await self.stop_live(app)

    async def test_revocation_during_observation_emits_no_owner_event(self):
        peer, app, _ = await self.live_connection()
        entered, release = asyncio.Event(), asyncio.Event()
        original = NetworkManager.observe
        async def gated(backend, interface):
            observed = await original(backend, interface)
            entered.set()
            await release.wait()
            return observed
        with patch("cooldeckd.ble.NetworkManager.observe", gated):
            await asyncio.wait_for(entered.wait(), 1)
            self.board.store.replace("owner.recover", 1, public_credential("replacement")[0])
            release.set()
            await asyncio.wait_for(app.event_task, 1)
        self.assertIsNone(app.session)
        self.assertEqual(self.drain_wire(peer, app), [])

    async def test_cancelled_old_observer_cannot_write_or_close_replacement_session(self):
        peer, app, _ = await self.live_connection()
        entered, release = asyncio.Event(), asyncio.Event()
        original = NetworkManager.observe
        async def stubborn(backend, interface):
            observed = await original(backend, interface)
            entered.set()
            try:
                await release.wait()
            except asyncio.CancelledError:
                await release.wait()
            return observed
        with patch("cooldeckd.ble.NetworkManager.observe", stubborn):
            await asyncio.wait_for(entered.wait(), 1)
            old = app.event_task
            app.close()
            replacement, _, _ = self.connection()
            app.session = replacement.session
            release.set()
            await asyncio.wait_for(old, 1)
        self.assertIs(app.session, replacement.session)
        self.assertEqual(self.drain_wire(replacement, app), [])

    async def test_observation_timeout_is_explicit_unavailable_not_stale_success(self):
        peer, app, _ = await self.live_connection()
        async def stalled(backend, interface):
            await asyncio.Event().wait()
        with patch("cooldeckd.ble.NetworkManager.observe", stalled):
            event = (await self.next_wire(peer, app, timeout=6))[0]
        self.assertEqual(event["wifi"], {"state": "unavailable", "reason": "observation_unavailable"})
        self.assertNotIn("ok", event)


if __name__ == "__main__":
    unittest.main()
