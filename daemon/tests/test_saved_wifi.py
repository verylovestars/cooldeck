"""Saved-profile boundaries use a stateful service model, never host networking."""
import asyncio
import json
import unittest

from cooldeckd.bus import BackendError
from cooldeckd.network import ACTIVE, NM, ROOT, NetworkManager, bound_wifi_response, response_size
from test_backends import WiFiBus

TARGET = "11111111-2222-3333-4444-555555555555"
OTHER = "22222222-2222-3333-4444-555555555555"


def profile(value=TARGET, ssid=b"Cafe", kind="802-11-wireless"):
    return {"connection": {"uuid": value, "type": kind, "interface-name": "wlan0"},
            "802-11-wireless": {"ssid": ssid},
            "802-11-wireless-security": {"psk": "public-secret-exclusion-fixture"}}


class SavedBus(WiFiBus):
    def __init__(self):
        super().__init__()
        self.uuid, self.ssid = TARGET, b"Cafe"
        self.profiles = {"/profile": profile(), "/other": profile(OTHER, b"Other")}
        self.active = {"/active": TARGET, "/other_active": OTHER}
        self.mutations = []
        self.after_delete = None
        self.lose_delete_reply = False
        self.missing_active_observation = False
        self.stuck_active = False

    async def props(self, destination, path, interface):
        if interface == NM:
            return {} if self.missing_active_observation else {"ActiveConnections": list(self.active)}
        if interface == ACTIVE:
            return {"State": 2, "Uuid": self.active[path]}
        return await super().props(destination, path, interface)

    async def call(self, destination, path, interface, member, signature="", body=None, *, before_send=None):
        if member == "ListConnections":
            return [list(self.profiles)]
        if member == "GetSettings":
            if path not in self.profiles:
                raise BackendError("not_found")
            return [self.profiles[path]]
        if member in ("Delete", "DeactivateConnection"):
            if before_send is not None:
                before_send()
            self.effects += 1
            self.mutations.append((member, path if member == "Delete" else body[0]))
            if member == "Delete":
                del self.profiles[path]
                if self.after_delete:
                    self.after_delete()
                if self.lose_delete_reply:
                    raise BackendError("timeout")
            elif not self.stuck_active:
                value = self.active.pop(body[0])
                if value == self.uuid:
                    self.uuid = None
            return []
        return await super().call(destination, path, interface, member, signature, body, before_send=before_send)


class SavedWiFiTests(unittest.IsolatedAsyncioTestCase):
    async def test_delete_prevents_target_reactivation_and_preserves_other_profiles(self):
        bus = SavedBus()
        result = await NetworkManager(bus).forget(TARGET, b"Cafe")
        self.assertEqual(result["outcome"], "forgotten")
        self.assertTrue(result["profile_absent"] and result["active_absent"])
        self.assertNotIn(TARGET, bus.active.values())
        self.assertEqual(bus.active, {"/other_active": OTHER})
        self.assertEqual(list(bus.profiles), ["/other"])
        self.assertEqual(bus.mutations, [("Delete", "/profile"), ("DeactivateConnection", "/active")])

    async def test_changed_ssid_and_non_wifi_have_zero_effects(self):
        for changed in (profile(ssid=b"Changed"), profile(kind="802-3-ethernet")):
            bus = SavedBus()
            bus.profiles["/profile"] = changed
            result = await NetworkManager(bus).forget(TARGET, b"Cafe")
            self.assertEqual(result["outcome"], "failed")
            self.assertEqual(bus.effects, 0)
            self.assertIn(TARGET, bus.active.values())

    async def test_revocation_before_delete_and_between_effects_fences_submission(self):
        for before_delete in (True, False):
            bus = SavedBus()
            authorized = not before_delete
            def revoke():
                nonlocal authorized
                authorized = False
            def guard():
                if not authorized:
                    raise BackendError("owner_authorization_revoked")
            bus.after_delete = revoke
            with self.assertRaisesRegex(BackendError, "owner_authorization_revoked"):
                await NetworkManager(bus).forget(TARGET, b"Cafe", guard=guard)
            self.assertIn(TARGET, bus.active.values())
            self.assertEqual(bus.effects, 0 if before_delete else 1)

    async def test_profile_changed_during_other_profile_discovery_is_not_deleted(self):
        class ChangingBus(SavedBus):
            async def call(self, destination, path, interface, member, *args, **kwargs):
                result = await super().call(destination, path, interface, member, *args, **kwargs)
                if member == "GetSettings" and path == "/other":
                    self.profiles["/profile"] = profile(ssid=b"Changed")
                return result
        bus = ChangingBus()
        result = await NetworkManager(bus).forget(TARGET, b"Cafe")
        self.assertEqual(result["error"], "profile_changed")
        self.assertEqual(bus.effects, 0)

    async def test_lost_delete_reply_is_unknown_and_never_retried(self):
        bus = SavedBus()
        bus.lose_delete_reply = True
        result = await NetworkManager(bus).forget(TARGET, b"Cafe")
        self.assertEqual(result["outcome"], "unknown")
        self.assertFalse(result["success"])
        self.assertEqual(bus.effects, 1)
        self.assertNotIn("/profile", bus.profiles)
        self.assertIn(TARGET, bus.active.values())

    async def test_missing_active_inventory_cannot_fabricate_inactive_success(self):
        bus = SavedBus()
        bus.after_delete = lambda: setattr(bus, "missing_active_observation", True)
        result = await NetworkManager(bus).forget(TARGET, b"Cafe")
        self.assertEqual(result["outcome"], "unknown")
        self.assertIsNone(result["active_absent"])
        self.assertIn(TARGET, bus.active.values())

    async def test_deadline_after_partial_removal_remains_unknown(self):
        bus = SavedBus()
        bus.stuck_active = True
        result = await NetworkManager(bus, timeout=.02).forget(TARGET, b"Cafe")
        self.assertEqual(result["outcome"], "unknown")
        self.assertTrue(result["profile_absent"])
        self.assertFalse(result["active_absent"])
        self.assertEqual(bus.effects, 2)

    async def test_discovery_deadline_has_zero_mutations(self):
        class SlowBus(SavedBus):
            async def call(self, *args, **kwargs):
                if args[3] == "GetSettings":
                    await asyncio.sleep(.03)
                return await super().call(*args, **kwargs)
        bus = SlowBus()
        result = await NetworkManager(bus, timeout=.01).forget(TARGET, b"Cafe")
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(bus.effects, 0)

    async def test_missing_profile_does_not_disconnect_or_claim_inactive(self):
        bus = SavedBus()
        del bus.profiles["/profile"]
        result = await NetworkManager(bus).forget(TARGET, b"Cafe")
        self.assertEqual(result["error"], "connection_not_found")
        self.assertFalse(result["success"])
        self.assertIn(TARGET, bus.active.values())
        self.assertEqual(bus.effects, 0)

    async def test_listing_is_bounded_secret_free_and_not_absence_oracle(self):
        bus = SavedBus()
        bus.profiles = {f"/profile{i}": profile(f"00000000-0000-4000-8000-{i:012x}") for i in range(70)}
        result = await NetworkManager(bus).saved()
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["profiles"]), 64)
        self.assertNotIn("public-secret-exclusion-fixture", json.dumps(result))
        target = "00000000-0000-4000-8000-000000000045"
        self.assertNotIn(target, [p["connection_uuid"] for p in result["profiles"]])
        removed = await NetworkManager(bus).forget(target, b"Cafe")
        self.assertEqual(removed["outcome"], "forgotten")
        self.assertNotIn("/profile69", bus.profiles)
        self.assertEqual(len(bus.profiles), 69)
        self.assertEqual(bus.active, {"/active": TARGET, "/other_active": OTHER})
        framed = bound_wifi_response({"version": 1, "id": 2, "ok": True, "board_id": "0" * 32,
                                       "authorization": "owner", "operation": "wifi.saved", "saved": result})
        self.assertLessEqual(response_size(framed), 16384)

    async def test_malformed_wifi_profile_marks_inventory_incomplete(self):
        bus = SavedBus()
        bus.profiles["/other"]["802-11-wireless"]["ssid"] = b""
        result = await NetworkManager(bus).saved()
        self.assertTrue(result["truncated"])
        self.assertEqual([p["connection_uuid"] for p in result["profiles"]], [TARGET])


if __name__ == "__main__":
    unittest.main()
