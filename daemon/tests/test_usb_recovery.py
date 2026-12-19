"""USB recovery service models only; no host USB, network or ConfigFS effects."""
import asyncio
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from cooldeckd.ble import Peripheral
from cooldeckd.bus import BackendError
from cooldeckd.capabilities import usb_probe
from cooldeckd.usb_control import control
from cooldeckd.usb_control_helper import serve
from cooldeckd.usb_recovery import ConfigFSUSB, result
from test_backends import WiFiBus
from test_wifi import BOARD, KEY, MemoryPeer, TemporaryBoard, client_context, public_credential, signed_request


class Runner:
    def __init__(self):
        self.commands = []

    def __call__(self, command, **_):
        self.commands.append(command)
        output = b""
        if command[:4] == ["/usr/sbin/ip", "-j", "address", "show"]:
            output = json.dumps([{"addr_info": [{"local": "192.168.77.1"}]}]).encode()
        return subprocess.CompletedProcess(command, 0, output, b"")


def root_fixture(root):
    udc = root / "sys/class/udc/controller0"
    udc.mkdir(parents=True)
    (udc / "function").write_text("")
    (root / "sys/kernel/config/usb_gadget").mkdir(parents=True)
    interface = root / "sys/class/net/usb0"
    interface.mkdir(parents=True)
    (interface / "carrier").write_text("1")
    for path in (root / "usr/sbin/ip", root / "usr/sbin/dnsmasq", root / "usr/bin/systemctl"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("")
        path.chmod(0o755)


class ConfigFSBackendTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        root_fixture(self.root)
        self.runner = Runner()
        self.backend = ConfigFSUSB(BOARD, root=self.root, runner=self.runner,
                                   interface_reader=lambda _: "usb0")

    def test_available_waiting_linked_and_disable_lifecycle(self):
        capability, controllers = usb_probe(self.root)
        self.assertEqual(capability, {"status": "available", "reason": None})
        self.assertEqual(controllers, [{"id": "controller0", "port_label": None}])
        waiting = self.backend.enable("controller0", True)
        self.assertEqual(waiting, result("controller0", "waiting", interface="usb0", link=True,
                                         board="192.168.77.1", reason="no_link_or_power"))
        self.backend.lease_path.write_text("1 02:43:44:00:00:02 192.168.77.2 host *\n")
        linked = self.backend.observe("controller0")
        self.assertEqual(linked, result("controller0", "linked", interface="usb0", link=True,
                                        board="192.168.77.1", host="192.168.77.2"))
        self.assertEqual(self.backend.disable("controller0"),
                         result("controller0", "ready", reason="not_enabled"))
        self.assertFalse(self.backend.gadget.exists() or self.backend.state_path.exists())
        self.assertIn(["/usr/sbin/ip", "address", "replace", "192.168.77.1/30", "dev", "usb0"],
                      self.runner.commands)
        self.assertIn(["/usr/bin/systemctl", "start", "cooldeck-usb-dhcp.service"], self.runner.commands)

    def test_external_power_and_selected_controller_are_effect_fences(self):
        for controller, powered, error in (("controller0", False, "external_power_required"),
                                           ("host-only", True, "controller_not_found")):
            with self.subTest(controller=controller), self.assertRaises(BackendError) as caught:
                self.backend.enable(controller, powered)
            self.assertEqual(caught.exception.code, error)
            self.assertFalse(self.backend.gadget.exists())
        self.assertEqual(self.runner.commands, [])

    def test_missing_runtime_helper_is_explicit_unavailable(self):
        (self.root / "usr/sbin/dnsmasq").unlink()
        capability, controllers = usb_probe(self.root)
        self.assertEqual(capability, {"status": "unavailable", "reason": "network_helper_unavailable"})
        self.assertEqual([item["id"] for item in controllers], ["controller0"])
        observed = self.backend.observe("controller0")
        self.assertEqual(observed["phase"], "unavailable")
        self.assertEqual(observed["reason"], "network_helper_unavailable")

    def test_configfs_absence_never_claims_or_changes_recovery(self):
        import shutil
        shutil.rmtree(self.root / "sys/kernel/config/usb_gadget")
        capability, controllers = usb_probe(self.root)
        self.assertEqual(capability["status"], "unavailable")
        self.assertEqual(controllers[0]["id"], "controller0")
        observed = self.backend.observe("controller0")
        self.assertEqual((observed["phase"], observed["reason"]), ("unavailable", "configfs_unavailable"))
        self.assertEqual(self.runner.commands, [])


class FakeControl:
    def __init__(self, board_id):
        self.board_id = board_id
        self.effects = []

    def prerequisites(self, controller):
        if controller != "controller0":
            raise BackendError("controller_not_found")

    def _state(self):
        return None

    def enable(self, controller, powered):
        self.effects.append(("enable", controller, powered))
        return result(controller, "waiting", interface="usb0", link=True,
                      board="192.168.77.1", reason="no_link_or_power")

    def observe(self, controller):
        return result(controller, "unavailable", reason="configfs_unavailable")

    def disable(self, controller):
        self.effects.append(("disable", controller))
        return result(controller, "ready", reason="not_enabled")


class USBHelperTests(unittest.IsolatedAsyncioTestCase):
    async def invoke(self, operation, parameters, guard=lambda: None):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = str(Path(temporary.name) / "usb.sock")
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(path)
        listener.listen(1)
        def helper():
            with listener:
                connection, _ = listener.accept()
                with connection, patch("cooldeckd.usb_control_helper.ConfigFSUSB", FakeControl):
                    serve(connection)
        worker = asyncio.create_task(asyncio.to_thread(helper))
        try:
            return await control(BOARD, operation, parameters, guard=guard, socket_path=path)
        finally:
            await asyncio.wait_for(worker, 5)

    async def test_status_is_read_only_and_enable_requires_commit(self):
        unavailable = await self.invoke("usb.status", {"controller": "controller0"})
        self.assertEqual((unavailable["phase"], unavailable["reason"]),
                         ("unavailable", "configfs_unavailable"))
        waiting = await self.invoke("usb.enable", {"controller": "controller0", "external_power_confirmed": True})
        self.assertEqual(waiting["phase"], "waiting")

    async def test_revocation_before_commit_has_zero_result(self):
        calls = 0
        def guard():
            nonlocal calls
            calls += 1
            if calls >= 3:
                raise BackendError("owner_authorization_revoked")
        with self.assertRaises(BackendError):
            await self.invoke("usb.enable", {"controller": "controller0", "external_power_confirmed": True}, guard)


class USBSignedBoundaryTests(unittest.IsolatedAsyncioTestCase):
    async def test_signed_vectors_replay_bootstrap_and_power_binding(self):
        vectors = json.loads((Path(__file__).resolve().parents[2] / "protocol/owner-request-fixtures.json").read_bytes())
        cases = [case for case in vectors["cases"] if case["request"]["operation"].startswith("usb.")]
        self.assertEqual(len(cases), 3)
        credential = public_credential("owner")
        for case in cases:
            board = TemporaryBoard()
            self.addCleanup(board.close)
            board.store.replace("owner.enroll", 0, credential[0])
            pin = board.store.board_der
            peer = MemoryPeer(board.session(), client_context(pin, credential), pin)
            peer.status()
            peer.session.challenge = case["payload"]["challenge"]
            parsed = peer.send(case["request"])
            self.assertEqual(parsed["parameters"], case["payload"]["parameters"])
            with self.assertRaises(BackendError):
                peer.send(case["request"])
        board = TemporaryBoard()
        self.addCleanup(board.close)
        board.store.replace("owner.enroll", 0, credential[0])
        for bootstrap, parameters in ((True, {"controller": "controller0", "external_power_confirmed": True}),
                                      (False, {"controller": "controller0", "external_power_confirmed": False})):
            pin = board.store.board_der
            peer = MemoryPeer(board.session(), client_context() if bootstrap else client_context(pin, credential),
                              None if bootstrap else pin)
            peer.status()
            request = signed_request(credential, peer.session.challenge, 1, "usb.enable", parameters)
            peer.client.write(json.dumps(request).encode() + b"\n")
            peer.transfer()
            with self.assertRaises(BackendError):
                peer.session.request()

    async def test_dispatch_is_owner_only_and_result_is_observed(self):
        board = TemporaryBoard()
        self.addCleanup(board.close)
        credential = public_credential("owner")
        board.store.replace("owner.enroll", 0, credential[0])
        pin = board.store.board_der
        peer = MemoryPeer(board.session(), client_context(pin, credential), pin)
        peer.status()
        request = signed_request(credential, peer.session.challenge, 1, "usb.status", {"controller": "controller0"})
        peer.client.write(json.dumps(request).encode() + b"\n")
        peer.transfer()
        bus = WiFiBus()
        bus.bus = type("Connection", (), {"connected": False})()
        app = Peripheral(bus, BOARD, KEY, "/adapter", board.store)
        app.session = peer.session
        calls = 0
        async def backend(*args, guard, **kwargs):
            nonlocal calls
            guard()
            calls += 1
            return result("controller0", "unavailable", reason="configfs_unavailable")
        with patch("cooldeckd.ble.usb_control", backend), patch("builtins.print"):
            await app.respond(peer.session)
        self.assertEqual(calls, 1)


if __name__ == "__main__":
    unittest.main()
