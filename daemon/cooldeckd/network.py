"""Typed NetworkManager operations. No shell, command arguments, or logging."""
import asyncio
import heapq
import ipaddress
import json
import re
import uuid
from .bus import BackendError

NM = "org.freedesktop.NetworkManager"
ROOT = "/org/freedesktop/NetworkManager"
DEVICE = NM + ".Device"
WIRELESS = DEVICE + ".Wireless"
SETTINGS = NM + ".Settings"
CONNECTION = SETTINGS + ".Connection"
ACTIVE = NM + ".Connection.Active"
WIFI_RESPONSE_LIMIT = 16384
WIFI_OPERATIONS = frozenset(("wifi.scan", "wifi.join", "wifi.saved", "wifi.forget"))
SAFE_ERRORS = frozenset((
    "service_unavailable", "permission_denied", "wifi_device_not_found", "wifi_unavailable",
    "scan_timeout", "operation_timeout", "invalid_ssid", "unsupported_wifi_security",
    "unexpected_password", "invalid_password", "activation_failed", "activation_timeout",
    "outcome_unknown", "observation_unavailable", "wifi_response_too_large",
    "backend_rejected", "timeout", "not_found", "connection_not_found",
    "not_wifi_connection", "profile_changed", "invalid_connection_uuid", "forget_not_observed",
))


def safe_error(code):
    return code if code in SAFE_ERRORS else "backend_rejected"


def valid_interface(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", value) is not None


def valid_uuid(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value) is not None


def profile_ssid(settings):
    value = settings["802-11-wireless"]["ssid"]
    if type(value) not in (bytes, bytearray, list) or not 1 <= len(value) <= 32:
        raise ValueError()
    if type(value) is list and any(type(byte) is not int or not 0 <= byte <= 255 for byte in value):
        raise ValueError()
    return bytes(value)


def validate_join(ssid, security, password):
    if type(ssid) is not bytes or not 1 <= len(ssid) <= 32:
        raise BackendError("invalid_ssid")
    if type(security) is not str or security not in {"open", "wpa-psk", "sae"}:
        raise BackendError("unsupported_wifi_security")
    if security == "open":
        if password is not None:
            raise BackendError("unexpected_password")
        return
    if type(password) is not str or "\x00" in password:
        raise BackendError("invalid_password")
    try:
        if security == "wpa-psk":
            valid = (8 <= len(password) <= 63 and all(" " <= c <= "~" for c in password)
                     or re.fullmatch(r"[0-9A-Fa-f]{64}", password) is not None)
        else:
            valid = 1 <= len(password.encode("utf-8")) <= 63
    except UnicodeError:
        valid = False
    if not valid:
        raise BackendError("invalid_password")


def wifi_parameters(operation, parameters):
    """Validate signed fields before dispatch; no backend access."""
    fields = {"wifi.scan": {"interface"}, "wifi.join": {"interface", "ssid_hex", "security", "password"},
              "wifi.saved": set(), "wifi.forget": {"connection_uuid", "ssid_hex"}}.get(operation)
    if fields is None or type(parameters) is not dict or set(parameters) != fields:
        raise ValueError("wifi_parameters_invalid")
    if "interface" in fields and not valid_interface(parameters["interface"]):
        raise ValueError("wifi_parameters_invalid")
    if operation == "wifi.forget":
        if not valid_uuid(parameters["connection_uuid"]):
            raise BackendError("invalid_connection_uuid")
        if type(parameters["ssid_hex"]) is not str or re.fullmatch(r"(?:[0-9a-f]{2}){1,32}", parameters["ssid_hex"]) is None:
            raise BackendError("invalid_ssid")
    if operation == "wifi.join":
        encoded = parameters["ssid_hex"]
        if type(encoded) is not str or re.fullmatch(r"(?:[0-9a-f]{2}){1,32}", encoded) is None:
            raise BackendError("invalid_ssid")
        validate_join(bytes.fromhex(encoded), parameters["security"], parameters["password"])


def unavailable_observation():
    return {"state": "unavailable", "reason": "observation_unavailable"}


def join_result(outcome, error, observed):
    return {"success": outcome == "connected", "outcome": outcome,
            "error": None if outcome == "connected" else safe_error(error), "observed": observed}


def forget_result(connection_uuid, outcome, error, observed, profile_absent=None, active_absent=None):
    return {"connection_uuid": connection_uuid, "success": outcome == "forgotten", "outcome": outcome,
            "error": None if outcome == "forgotten" else safe_error(error), "observed": observed,
            "profile_absent": profile_absent, "active_absent": active_absent}


def response_size(response):
    return len(json.dumps(response, separators=(",", ":"), allow_nan=False).encode("utf-8")) + 1


def bound_wifi_response(response):
    """Bound list responses without turning incomplete mutation evidence into success."""
    for key, entries in (("scan", "networks"), ("saved", "profiles")):
        if key in response:
            listing = response[key]
            while response_size(response) > WIFI_RESPONSE_LIMIT and listing[entries]:
                listing[entries].pop()
                listing["truncated"] = True
    if response_size(response) > WIFI_RESPONSE_LIMIT:
        if "join" in response:
            previous = response.pop("join")
            outcome = "failed" if previous["outcome"] == "failed" else "unknown"
            response["join"] = join_result(outcome, "wifi_response_too_large", unavailable_observation())
        elif "forget" in response:
            previous = response.pop("forget")
            response["forget"] = forget_result(previous["connection_uuid"], "unknown", "wifi_response_too_large",
                                               unavailable_observation())
        else:
            response.pop("scan", None)
            response.pop("saved", None)
            response.update(ok=False, error="wifi_response_too_large")
    return response


def scan_entry(props):
    try:
        raw = props["Ssid"]
        if not isinstance(raw, (bytes, list)) or len(raw) > 32:
            return None
        if isinstance(raw, list) and any(type(v) is not int or not 0 <= v <= 255 for v in raw):
            return None
        bssid = props["HwAddress"]
        if type(bssid) is not str or re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", bssid) is None:
            return None
        fields = (("strength", "Strength", 100), ("frequency", "Frequency", 100000),
                  ("flags", "Flags", 0xffffffff), ("wpa_flags", "WpaFlags", 0xffffffff),
                  ("rsn_flags", "RsnFlags", 0xffffffff))
        result = {"ssid_hex": bytes(raw).hex(), "bssid": bssid.lower()}
        for name, source, maximum in fields:
            value = props[source]
            if type(value) is not int or not 0 <= value <= maximum:
                return None
            result[name] = value
        return result
    except (KeyError, TypeError, ValueError):
        return None


class NetworkManager:
    def __init__(self, bus, timeout=45):
        self.bus = bus
        self.timeout = min(timeout, 45)

    async def devices(self):
        if not await self.bus.owner(NM):
            raise BackendError("service_unavailable")
        paths = (await self.bus.call(NM, ROOT, NM, "GetDevices"))[0]
        result = []
        for path in paths:
            props = await self.bus.props(NM, path, DEVICE)
            if props.get("DeviceType") == 2:
                result.append((path, props))
        return result

    async def select(self, interface):
        if not valid_interface(interface):
            raise BackendError("wifi_device_not_found")
        devices = await self.devices()
        matches = [(p, d) for p, d in devices if d.get("Interface") == interface]
        if not matches:
            raise BackendError("wifi_device_not_found")
        path, props = matches[0]
        radio = await self.bus.props(NM, ROOT, NM)
        if not props.get("Managed") or props.get("State", 0) < 30 or not radio.get("WirelessEnabled") or not radio.get("WirelessHardwareEnabled"):
            raise BackendError("wifi_unavailable")
        return path

    async def status(self, interface=None):
        result = []
        for path, d in await self.devices():
            if interface is not None and d.get("Interface") != interface:
                continue
            w = await self.bus.props(NM, path, WIRELESS)
            ssid = None
            if w.get("ActiveAccessPoint", "/") != "/":
                ap = await self.bus.props(NM, w["ActiveAccessPoint"], NM + ".AccessPoint")
                ssid = bytes(ap["Ssid"]).hex()
            addresses = []
            for key, iface in (("Ip4Config", "IP4Config"), ("Ip6Config", "IP6Config")):
                if d.get(key, "/") != "/":
                    ip = await self.bus.props(NM, d[key], NM + "." + iface)
                    for a in ip.get("AddressData", []):
                        if interface is not None and len(addresses) >= 16:
                            break
                        try:
                            if type(a["address"]) is not str:
                                continue
                            address = ipaddress.ip_address(a["address"])
                            prefix = a["prefix"]
                            if type(prefix) is not int or not 0 <= prefix <= address.max_prefixlen:
                                continue
                            addresses.append({"address": str(address), "prefix": prefix})
                        except (KeyError, TypeError, ValueError):
                            continue
            connection_id = None
            if d.get("ActiveConnection", "/") != "/":
                active = await self.bus.props(NM, d["ActiveConnection"], ACTIVE)
                connection_id = active.get("Uuid")
            result.append({"interface": d["Interface"], "state": d["State"],
                           "state_reason": d.get("StateReason"), "managed": d.get("Managed", False),
                           "ssid_hex": ssid, "connection_uuid": connection_id, "addresses": addresses})
        return {"devices": result}

    async def observe(self, interface):
        try:
            observed = await self.status(interface)
            # Device fields are backend-owned but must not become unbounded BLE data.
            if response_size(observed) > 8192:
                return unavailable_observation()
            for device in observed["devices"]:
                reason = device["state_reason"]
                connection_id = device["connection_uuid"]
                if (not valid_interface(device["interface"]) or interface is not None and device["interface"] != interface or type(device["state"]) is not int
                        or not 0 <= device["state"] <= 120 or type(device["managed"]) is not bool
                        or connection_id is not None and (type(connection_id) is not str or str(uuid.UUID(connection_id)) != connection_id)
                        or reason is not None and (type(reason) is not list or len(reason) != 2
                                                  or any(type(v) is not int or not 0 <= v <= 0xffffffff for v in reason))
                        or device["ssid_hex"] is not None and re.fullmatch(r"(?:[0-9a-f]{2}){0,32}", device["ssid_hex"]) is None):
                    return unavailable_observation()
            return observed
        except (BackendError, KeyError, TypeError, ValueError, OverflowError):
            return unavailable_observation()

    async def scan(self, interface, *, guard=None):
        submitted = False
        deadline = asyncio.get_running_loop().time() + self.timeout
        def before_send():
            nonlocal submitted
            if asyncio.get_running_loop().time() >= deadline:
                raise TimeoutError()
            if guard is not None:
                guard()
            submitted = True
        try:
            async with asyncio.timeout_at(deadline):
                path = await self.select(interface)
                before = (await self.bus.props(NM, path, WIRELESS))["LastScan"]
                await self.bus.call(NM, path, WIRELESS, "RequestScan", "a{sv}", [{}], before_send=before_send)
                while (await self.bus.props(NM, path, WIRELESS))["LastScan"] <= before:
                    await asyncio.sleep(.25)
                aps = (await self.bus.call(NM, path, WIRELESS, "GetAllAccessPoints"))[0]
                strongest = []
                truncated = False
                for index, ap in enumerate(aps):
                    if asyncio.get_running_loop().time() >= deadline:
                        raise TimeoutError()
                    try:
                        props = await self.bus.props(NM, ap, NM + ".AccessPoint")
                    except BackendError as error:
                        if error.code == "not_found":
                            truncated = True
                            continue
                        raise
                    entry = scan_entry(props)
                    if entry is None:
                        truncated = True
                        continue
                    item = (entry["strength"], -index, entry)
                    if len(strongest) < 64:
                        heapq.heappush(strongest, item)
                    else:
                        heapq.heappushpop(strongest, item)
                        truncated = True
                return {"interface": interface, "networks": [v[2] for v in sorted(strongest, reverse=True)],
                        "truncated": truncated}
        except TimeoutError:
            raise BackendError("scan_timeout" if submitted else "operation_timeout") from None

    async def join(self, interface, ssid, security, password=None, *, guard=None):
        validate_join(ssid, security, password)
        submitted = False
        deadline = asyncio.get_running_loop().time() + self.timeout
        activation_replied = False
        terminal_failure = False
        observed = unavailable_observation()
        settings = {}
        def before_send():
            nonlocal submitted
            if asyncio.get_running_loop().time() >= deadline:
                raise TimeoutError()
            if guard is not None:
                guard()
            submitted = True
        try:
            async with asyncio.timeout_at(deadline):
                try:
                    path = await self.select(interface)
                    v = self.bus.variant
                    connection_uuid = str(uuid.uuid4())
                    settings = {
                        "connection": {"id": v("s", "CoolDeck-" + connection_uuid), "uuid": v("s", connection_uuid),
                                       "type": v("s", "802-11-wireless"), "interface-name": v("s", interface),
                                       "autoconnect": v("b", True)},
                        "802-11-wireless": {"ssid": v("ay", ssid), "mode": v("s", "infrastructure")},
                        "ipv4": {"method": v("s", "auto")}, "ipv6": {"method": v("s", "auto")},
                    }
                    if security != "open":
                        settings["802-11-wireless-security"] = {"key-mgmt": v("s", security), "psk": v("s", password)}
                    try:
                        _, active = await self.bus.call(NM, ROOT, NM, "AddAndActivateConnection",
                                                       "a{sa{sv}}oo", [settings, path, "/"], before_send=before_send)
                        activation_replied = True
                    finally:
                        settings.clear()
                        password = None
                    while True:
                        state = (await self.bus.props(NM, active, ACTIVE))["State"]
                        if type(state) is not int:
                            raise BackendError("backend_rejected")
                        terminal_failure = state in (3, 4)
                        observed = await self.observe(interface)
                        target = next(iter(observed.get("devices", [])), None)
                        if (state == 2 and target and target["state"] == 100
                                and target["connection_uuid"] == connection_uuid
                                and target["ssid_hex"] == ssid.hex() and target["addresses"]):
                            return join_result("connected", None, observed)
                        if terminal_failure:
                            return join_result("failed", "activation_failed", observed)
                        await asyncio.sleep(.25)
                except BackendError as error:
                    # Authorization exceptions must close, never become recoverable backend errors.
                    if guard is not None:
                        guard()
                    terminal_failure = terminal_failure or (not activation_replied and error.code == "permission_denied")
                    observed = await self.observe(interface)
                    outcome = "unknown" if submitted and not terminal_failure else "failed"
                    return join_result(outcome, "outcome_unknown" if outcome == "unknown" else error.code, observed)
        except TimeoutError:
            outcome = "unknown" if submitted and not terminal_failure else "failed"
            error = "outcome_unknown" if outcome == "unknown" else "activation_failed" if terminal_failure else "operation_timeout"
            return join_result(outcome, error, unavailable_observation())
        finally:
            settings.clear()
            password = None

    async def settings(self):
        paths = (await self.bus.call(NM, ROOT + "/Settings", SETTINGS, "ListConnections"))[0]
        for path in paths:
            yield path, (await self.bus.call(NM, path, CONNECTION, "GetSettings"))[0]

    async def active_connections(self):
        result = []
        paths = (await self.bus.props(NM, ROOT, NM)).get("ActiveConnections")
        if type(paths) is not list:
            raise BackendError("observation_unavailable")
        for path in paths:
            connection_uuid = (await self.bus.props(NM, path, ACTIVE)).get("Uuid")
            if not valid_uuid(connection_uuid):
                raise BackendError("observation_unavailable")
            result.append((path, connection_uuid))
        return result

    async def find_profile(self, connection_uuid):
        result = None
        async for path, settings in self.settings():
            value = settings.get("connection", {}).get("uuid")
            if not valid_uuid(value):
                raise BackendError("observation_unavailable")
            if value == connection_uuid:
                if result is not None:
                    raise BackendError("profile_changed")
                result = (path, settings)
        return result

    async def saved(self):
        try:
            async with asyncio.timeout(self.timeout):
                if not await self.bus.owner(NM):
                    raise BackendError("service_unavailable")
                active = {value for _, value in await self.active_connections()}
                profiles, seen, truncated = [], set(), False
                paths = (await self.bus.call(NM, ROOT + "/Settings", SETTINGS, "ListConnections"))[0]
                for path in paths:
                    try:
                        settings = (await self.bus.call(NM, path, CONNECTION, "GetSettings"))[0]
                        connection = settings["connection"]
                        if connection["type"] != "802-11-wireless":
                            continue
                        value = connection["uuid"]
                        ssid = profile_ssid(settings)
                        interface = connection.get("interface-name")
                        if not valid_uuid(value) or value in seen or interface is not None and not valid_interface(interface):
                            raise ValueError()
                        if len(profiles) == 64:
                            truncated = True
                            continue
                        seen.add(value)
                        profiles.append({"connection_uuid": value, "ssid_hex": ssid.hex(),
                                         "interface": interface, "active": value in active})
                    except (KeyError, TypeError, ValueError, OverflowError):
                        truncated = True
                    except BackendError as error:
                        if error.code not in ("not_found", "permission_denied"):
                            raise
                        truncated = True
                return {"profiles": profiles, "truncated": truncated}
        except TimeoutError:
            raise BackendError("operation_timeout") from None

    async def forget(self, connection_uuid, ssid, *, guard=None):
        if not valid_uuid(connection_uuid):
            raise BackendError("invalid_connection_uuid")
        if type(ssid) is not bytes or not 1 <= len(ssid) <= 32:
            raise BackendError("invalid_ssid")
        submitted = False
        profile_absent = active_absent = None
        observed = unavailable_observation()
        deadline = asyncio.get_running_loop().time() + self.timeout
        def before_send():
            nonlocal submitted
            if asyncio.get_running_loop().time() >= deadline:
                raise TimeoutError()
            if guard is not None:
                guard()
            submitted = True
        try:
            async with asyncio.timeout_at(deadline):
                try:
                    found = await self.find_profile(connection_uuid)
                    if found is None:
                        raise BackendError("connection_not_found")
                    path, _ = found
                    # Discovery may await other profiles; re-read this object immediately before deletion.
                    settings = (await self.bus.call(NM, path, CONNECTION, "GetSettings"))[0]
                    if settings.get("connection", {}).get("uuid") != connection_uuid:
                        raise BackendError("profile_changed")
                    if settings["connection"].get("type") != "802-11-wireless":
                        raise BackendError("not_wifi_connection")
                    try:
                        matches = profile_ssid(settings) == ssid
                    except (KeyError, TypeError, ValueError, OverflowError):
                        matches = False
                    if not matches:
                        raise BackendError("profile_changed")
                    # Delete first: do not let the selected profile autoconnect between effects.
                    await self.bus.call(NM, path, CONNECTION, "Delete", before_send=before_send)
                    deactivated = set()
                    while True:
                        profile_absent = await self.find_profile(connection_uuid) is None
                        matching = [path for path, value in await self.active_connections() if value == connection_uuid]
                        active_absent = not matching
                        if profile_absent and active_absent:
                            observed = await self.observe(None)
                            return forget_result(connection_uuid, "forgotten", None, observed, True, True)
                        for active in matching:
                            if active not in deactivated:
                                await self.bus.call(NM, ROOT, NM, "DeactivateConnection", "o", [active], before_send=before_send)
                                deactivated.add(active)
                        await asyncio.sleep(.25)
                except BackendError as error:
                    if guard is not None:
                        guard()
                    observed = await self.observe(None)
                    return forget_result(connection_uuid, "unknown" if submitted else "failed",
                                         "outcome_unknown" if submitted else error.code, observed,
                                         profile_absent, active_absent)
        except TimeoutError:
            return forget_result(connection_uuid, "unknown" if submitted else "failed",
                                 "outcome_unknown" if submitted else "operation_timeout",
                                 unavailable_observation(), profile_absent, active_absent)
