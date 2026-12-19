"""Boundary tests use simulated service state; never touch host networking."""
import asyncio
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock, patch

from cooldeckd.bus import BackendError
from cooldeckd.capabilities import ssh_probe, usb_probe
from cooldeckd.network import NetworkManager, NM, ROOT, DEVICE, WIRELESS, ACTIVE, bound_wifi_response, response_size
from cooldeckd.tailscale import Tailscale, classify_status, install_plan


class Variant:
    def __init__(self, signature, value):
        self.signature, self.value = signature, value


class WiFiBus:
    """Small stateful service model: activation receipt is not activation success."""
    def __init__(self, activated=True):
        self.activated = activated
        self.uuid = None
        self.ssid = None
        self.effects = 0
        self.deleted = False
        self.last_scan = 10
        self.fresh_scan = True
        self.profile_type = "802-11-wireless"

    variant = staticmethod(Variant)

    async def owner(self, name):
        return True

    async def props(self, destination, path, interface):
        if interface == NM:
            return {"WirelessEnabled": True, "WirelessHardwareEnabled": True,
                    "ActiveConnections": ["/active"] if self.uuid else []}
        if interface == DEVICE:
            return {"DeviceType": 2, "Interface": "wlan0", "Managed": True,
                    "State": 100 if self.uuid and self.activated else 30,
                    "ActiveConnection": "/active" if self.uuid else "/",
                    "Ip4Config": "/ip" if self.uuid and self.activated else "/"}
        if interface == WIRELESS:
            return {"ActiveAccessPoint": "/ap" if self.uuid and self.activated else "/", "LastScan": self.last_scan}
        if interface == ACTIVE:
            return {"State": 2 if self.activated else 4, "Uuid": self.uuid}
        if interface == NM + ".AccessPoint":
            return {"Ssid": self.ssid, "HwAddress": "00:11:22:33:44:55", "Strength": 80,
                    "Frequency": 2412, "Flags": 1, "WpaFlags": 0, "RsnFlags": 256}
        if interface == NM + ".IP4Config":
            return {"AddressData": [{"address": "192.0.2.2", "prefix": 24}]}
        raise AssertionError(interface)

    async def call(self, destination, path, interface, member, signature="", body=None, *, before_send=None):
        if before_send is not None:
            before_send()
        if member == "GetDevices":
            return [["/wifi"]]
        if member == "AddAndActivateConnection":
            self.effects += 1
            self.uuid = body[0]["connection"]["uuid"].value
            self.ssid = body[0]["802-11-wireless"]["ssid"].value
            return ["/profile", "/active"]
        if member == "RequestScan":
            self.effects += 1
            if self.fresh_scan:
                self.last_scan += 1
            return []
        if member == "GetAllAccessPoints":
            return [[]]
        if member == "ListConnections":
            return [[] if self.deleted else ["/profile"]]
        if member == "GetSettings":
            return [{"connection": {"uuid": self.uuid, "type": self.profile_type, "interface-name": "wlan0"},
                     "802-11-wireless": {"ssid": self.ssid}}]
        if member == "DeactivateConnection":
            self.effects += 1
            self.uuid = None
            return []
        if member == "Delete":
            self.effects += 1
            self.deleted = True
            return []
        raise AssertionError(member)


class NetworkTests(unittest.IsolatedAsyncioTestCase):
    async def test_acceptance_is_not_activation_success(self):
        result = await NetworkManager(WiFiBus(False)).join("wlan0", b"network", "open")
        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "activation_failed")
        self.assertEqual(result["observed"]["devices"][0]["addresses"], [])

    async def test_arbitrary_ssid_bytes_survive_observed_join(self):
        ssid = b"\xff';$(touch /tmp/not-executed)"
        result = await NetworkManager(WiFiBus()).join("wlan0", ssid, "open")
        self.assertTrue(result["success"])
        self.assertEqual(result["observed"]["devices"][0]["ssid_hex"], ssid.hex())
        self.assertEqual(result["observed"]["devices"][0]["addresses"][0]["address"], "192.0.2.2")

    async def test_invalid_credentials_have_no_effect_and_are_not_echoed(self):
        bus = WiFiBus()
        with self.assertRaises(BackendError) as caught:
            await NetworkManager(bus).join("wlan0", b"network", "wpa-psk", "secret")
        self.assertEqual(str(caught.exception), "invalid_password")
        self.assertEqual(bus.effects, 0)

    async def test_oversized_ssid_rejected_before_bus_effect(self):
        bus = WiFiBus()
        with self.assertRaises(BackendError):
            await NetworkManager(bus).join("wlan0", b"a" * 33, "open")
        self.assertEqual(bus.effects, 0)

    async def test_stale_scan_is_not_returned_as_fresh(self):
        bus = WiFiBus()
        bus.fresh_scan = False
        with self.assertRaisesRegex(BackendError, "scan_timeout"):
            await NetworkManager(bus, timeout=.01).scan("wlan0")

    async def test_forget_refuses_non_wifi_profile(self):
        bus = WiFiBus()
        bus.uuid = "00000000-0000-4000-8000-000000000001"
        bus.profile_type = "802-3-ethernet"
        result = await NetworkManager(bus).forget(bus.uuid, b"Cafe")
        self.assertEqual(result["error"], "not_wifi_connection")
        self.assertEqual(bus.effects, 0)

    async def test_forget_observes_deactivation_and_profile_removal(self):
        bus = WiFiBus()
        bus.uuid = "00000000-0000-4000-8000-000000000001"
        bus.ssid = b"Cafe"
        result = await NetworkManager(bus).forget(bus.uuid, bus.ssid)
        self.assertTrue(result["success"])
        self.assertIsNone(result["observed"]["devices"][0]["connection_uuid"])

    async def test_total_deadline_prevents_effect_after_slow_discovery(self):
        class SlowBus(WiFiBus):
            async def owner(self, name):
                await asyncio.Event().wait()
        bus = SlowBus()
        result = await NetworkManager(bus, timeout=.01).join("wlan0", b"network", "open")
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["error"], "operation_timeout")
        self.assertEqual(bus.effects, 0)

    async def test_submitted_timeout_is_unknown_without_retry(self):
        class LostReply(WiFiBus):
            async def call(self, *args, **kwargs):
                result = await super().call(*args, **kwargs)
                if args[3] == "AddAndActivateConnection":
                    await asyncio.Event().wait()
                return result
        bus = LostReply()
        result = await NetworkManager(bus, timeout=.01).join("wlan0", b"network", "open")
        self.assertEqual(result["outcome"], "unknown")
        self.assertFalse(result["success"])
        self.assertEqual(result["observed"]["reason"], "observation_unavailable")
        self.assertEqual(bus.effects, 1)

    async def test_bus_timeout_and_unavailable_observation_remain_unknown(self):
        class LostReply(WiFiBus):
            async def call(self, *args, **kwargs):
                result = await super().call(*args, **kwargs)
                if args[3] == "AddAndActivateConnection":
                    raise BackendError("timeout")
                return result
            async def props(self, destination, path, interface):
                if self.effects:
                    raise BackendError("service_unavailable")
                return await super().props(destination, path, interface)
        bus = LostReply()
        result = await NetworkManager(bus).join("wlan0", b"network", "open")
        self.assertEqual(result["outcome"], "unknown")
        self.assertEqual(result["error"], "outcome_unknown")
        self.assertEqual(bus.effects, 1)

    async def test_permission_denial_before_acceptance_is_failed(self):
        class Denied(WiFiBus):
            async def call(self, *args, **kwargs):
                if args[3] == "AddAndActivateConnection":
                    kwargs["before_send"]()
                    raise BackendError("permission_denied")
                return await super().call(*args, **kwargs)
        result = await NetworkManager(Denied()).join("wlan0", b"network", "open")
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(result["error"], "permission_denied")

    async def test_strongest_scan_is_bounded_and_invalid_entries_are_omitted(self):
        class Crowded(WiFiBus):
            async def call(self, *args, **kwargs):
                if args[3] == "GetAllAccessPoints":
                    return [[f"/ap/{i}" for i in range(102)]]
                return await super().call(*args, **kwargs)
            async def props(self, destination, path, interface):
                result = await super().props(destination, path, interface)
                if interface == NM + ".AccessPoint":
                    index = int(path.rsplit("/", 1)[1])
                    result.update(Ssid=[255] * 32, Strength=index)
                return result
        result = await NetworkManager(Crowded()).scan("wlan0")
        self.assertEqual([n["strength"] for n in result["networks"]], list(range(100, 36, -1)))
        self.assertTrue(result["truncated"])
        response = bound_wifi_response({"version": 1, "id": 2, "ok": True, "board_id": "0" * 32,
                                        "authorization": "owner", "operation": "wifi.scan", "scan": result})
        self.assertLessEqual(response_size(response), 16384)
        self.assertEqual(response["scan"]["networks"][0]["strength"], 100)

    async def test_scan_deadline_includes_access_point_collection(self):
        class SlowAP(WiFiBus):
            async def call(self, *args, **kwargs):
                if args[3] == "GetAllAccessPoints":
                    return [["/ap"]]
                return await super().call(*args, **kwargs)
            async def props(self, destination, path, interface):
                if interface == NM + ".AccessPoint":
                    await asyncio.Event().wait()
                return await super().props(destination, path, interface)
        with self.assertRaises(BackendError) as caught:
            await NetworkManager(SlowAP(), timeout=.01).scan("wlan0")
        self.assertEqual(caught.exception.code, "scan_timeout")

    async def test_non_ascii_psk_never_reaches_networkmanager(self):
        bus = WiFiBus()
        with self.assertRaises(BackendError):
            await NetworkManager(bus).join("wlan0", b"network", "wpa-psk", "é" * 8)
        self.assertEqual(bus.effects, 0)


class SSHCapabilityTests(unittest.IsolatedAsyncioTestCase):
    async def observe_banner(self, first, rest=b"", close_error=None):
        class SplitReader(asyncio.StreamReader):
            async def read(self, n=-1):
                asyncio.get_running_loop().call_soon(finish)
                return await super().read(n)

            async def readuntil(self, separator=b"\n"):
                asyncio.get_running_loop().call_soon(finish)
                return await super().readuntil(separator)

        finished = False
        def finish():
            nonlocal finished
            if not finished:
                finished = True
                reader.feed_data(rest)
                reader.feed_eof()

        async def connect(*args, **kwargs):
            nonlocal reader, finished
            finished = False
            reader = SplitReader(limit=kwargs.get("limit", 65536))
            reader.feed_data(first)
            writer = Mock()
            writer.wait_closed = AsyncMock(side_effect=close_error)
            return reader, writer
        reader = None
        with patch("cooldeckd.capabilities.asyncio.open_connection", side_effect=connect):
            return await ssh_probe()

    async def test_fragmented_identification_reports_listener_available(self):
        result = await self.observe_banner(b"SSH-2.", b"0-OpenSSH_10.0\r\n")
        self.assertEqual(result["status"], "available")

    async def test_preamble_before_identification_is_supported(self):
        result = await self.observe_banner(b"Notice\r\n", b"SSH-2.0-OpenSSH_10.0\r\n")
        self.assertEqual(result["status"], "available")

    async def test_partial_or_overlong_identification_is_not_available(self):
        for banner in (b"SSH-2.0-OpenSSH_10.0", b"SSH-2.0-OpenSSH_" + b"x" * 256 + b"\r\n"):
            with self.subTest(banner_length=len(banner)):
                result = await self.observe_banner(banner)
                self.assertEqual(result["status"], "unknown")

    async def test_close_reset_does_not_destroy_observed_readiness(self):
        result = await self.observe_banner(b"SSH-2.0-OpenSSH_10.0\r\n", close_error=ConnectionResetError())
        self.assertEqual(result["status"], "available")


class CapabilityTests(unittest.TestCase):
    def test_host_only_connectors_never_become_controllers(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sys/bus/usb/devices/usb1").mkdir(parents=True)
            result, controllers = usb_probe(root)
            self.assertEqual(result["reason"], "no_device_controller")
            self.assertEqual(controllers, [])

    def test_legacy_gadget_occupancy_blocks_recovery(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            udc = root / "sys/class/udc/controller0"
            udc.mkdir(parents=True)
            (udc / "function").write_text("Ethernet Gadget")
            (root / "sys/kernel/config/usb_gadget").mkdir(parents=True)
            result, controllers = usb_probe(root)
            self.assertEqual(result["reason"], "controller_busy")
            self.assertEqual(controllers[0]["id"], "controller0")

    def test_configfs_absence_does_not_claim_usb_ready(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sys/class/udc/controller0").mkdir(parents=True)
            result, _ = usb_probe(root)
            self.assertEqual(result["status"], "unavailable")


class TailscaleTests(unittest.TestCase):
    def test_signed_out_and_connected_are_distinct_and_secrets_omitted(self):
        document = {"BackendState": "NeedsLogin", "AuthURL": "secret", "Peer": {"key": "secret"}}
        signed_out = classify_status(document)
        self.assertEqual(signed_out["state"], "signed_out")
        self.assertNotIn("secret", json.dumps(signed_out))
        self.assertEqual(classify_status({"BackendState": "Running", "Self": {"Online": True}})["state"], "connected")
        self.assertEqual(classify_status({"BackendState": "Running", "Self": {"Online": False}})["state"], "offline")

    def test_package_absent_and_service_stopped_are_distinct(self):
        with patch("cooldeckd.tailscale.platform.system", return_value="Linux"), patch("cooldeckd.tailscale.shutil.which", return_value="/usr/bin/dpkg-query"), patch("cooldeckd.tailscale.UnixHTTP.request", side_effect=FileNotFoundError):
            with patch("cooldeckd.tailscale.subprocess.run") as run:
                run.return_value.returncode = 1
                run.return_value.stdout = b""
                self.assertEqual(Tailscale().status()["state"], "package_absent")
                run.return_value.returncode = 0
                run.return_value.stdout = b"install ok installed"
                self.assertEqual(Tailscale().status()["state"], "service_stopped")

    def test_unknown_distro_and_injected_codename_rejected(self):
        for release in ({"ID": "fedora", "VERSION_CODENAME": "noble"},
                        {"ID": "ubuntu", "VERSION_CODENAME": "noble;touch /tmp/bad"},
                        {"ID": "armbian", "ID_LIKE": "debian", "VERSION_CODENAME": "bookworm"}):
            with self.assertRaisesRegex(BackendError, "unsupported_os"):
                install_plan(release)

    def test_current_armbian_base_maps_to_official_repository(self):
        plan = install_plan({"ID": "ubuntu", "VERSION_CODENAME": "resolute", "ARMBIAN_PRETTY_NAME": "Armbian"})
        self.assertEqual(plan["repository"], "https://pkgs.tailscale.com/stable/ubuntu/resolute")

    def test_install_requires_confirmation_before_effects(self):
        with patch("cooldeckd.tailscale.subprocess.run") as run, patch("cooldeckd.tailscale.urllib.request.urlopen") as download:
            with self.assertRaisesRegex(BackendError, "confirmation_required"):
                Tailscale().install(None)
            run.assert_not_called()
            download.assert_not_called()

    def install_context(self):
        return (
            patch("cooldeckd.tailscale.platform.system", return_value="Linux"),
            patch("cooldeckd.tailscale.os.geteuid", return_value=0),
            patch("cooldeckd.tailscale.shutil.which", return_value="/usr/bin/apt-get"),
            patch("cooldeckd.tailscale.os_release",
                  return_value={"ID": "ubuntu", "VERSION_CODENAME": "noble"}),
        )

    def test_bounded_official_install_requires_observed_live_service(self):
        absent = {"state": "package_absent", "package": "absent", "localapi": False}
        ready = {"state": "signed_out", "package": "installed", "localapi": True}
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "keyring.gpg"
            source = Path(directory) / "tailscale.list"
            backend = Tailscale(key_path=key, source_path=source)
            contexts = self.install_context()
            with contexts[0], contexts[1], contexts[2], contexts[3], \
                    patch.object(backend, "status", side_effect=[absent, ready]), \
                    patch.object(backend, "_download", side_effect=[b"public-key", b"official-source"]), \
                    patch("cooldeckd.tailscale.subprocess.run", return_value=Mock(returncode=0)) as run:
                result = backend.install("install-tailscale", deadline_seconds=30)
            self.assertEqual(result, {"outcome": "installed", "error": None, "observed": ready})
            self.assertEqual(key.read_bytes(), b"public-key")
            self.assertEqual(source.read_bytes(), b"official-source")
            self.assertEqual([call.args[0] for call in run.call_args_list], [
                ["/usr/bin/apt-get", "update"],
                ["/usr/bin/apt-get", "install", "-y", "tailscale"],
            ])
            self.assertTrue(all(0 < call.kwargs["timeout"] <= 30 for call in run.call_args_list))

    def test_offline_download_has_observed_failure_and_zero_repository_writes(self):
        absent = {"state": "package_absent", "package": "absent", "localapi": False}
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "keyring.gpg"
            source = Path(directory) / "tailscale.list"
            backend = Tailscale(key_path=key, source_path=source)
            contexts = self.install_context()
            with contexts[0], contexts[1], contexts[2], contexts[3], \
                    patch.object(backend, "status", side_effect=[absent, absent]), \
                    patch.object(backend, "_download", side_effect=BackendError("repository_download_failed")), \
                    patch("cooldeckd.tailscale.subprocess.run") as run:
                result = backend.install("install-tailscale", deadline_seconds=30)
            self.assertEqual(result, {"outcome": "failed", "error": "repository_download_failed", "observed": absent})
            self.assertFalse(key.exists() or source.exists())
            run.assert_not_called()

    def test_submitted_package_timeout_is_unknown_with_observation(self):
        absent = {"state": "package_absent", "package": "absent", "localapi": False}
        with tempfile.TemporaryDirectory() as directory:
            backend = Tailscale(key_path=Path(directory) / "keyring.gpg",
                                source_path=Path(directory) / "tailscale.list")
            contexts = self.install_context()
            with contexts[0], contexts[1], contexts[2], contexts[3], \
                    patch.object(backend, "status", side_effect=[absent, absent]), \
                    patch.object(backend, "_download", side_effect=[b"key", b"source"]), \
                    patch("cooldeckd.tailscale.subprocess.run",
                          side_effect=subprocess.TimeoutExpired("apt-get", 1)):
                result = backend.install("install-tailscale", deadline_seconds=30)
            self.assertEqual(result, {"outcome": "unknown", "error": "installation_timeout", "observed": absent})


if __name__ == "__main__":
    unittest.main()
