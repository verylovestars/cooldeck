"""Read-only prerequisite observations matching protocol version 1."""
import asyncio
import os
from pathlib import Path
import platform
import re
from .bus import BackendError
from .network import NetworkManager, NM, ROOT
from .tailscale import Tailscale

NAMES = ("ble_peripheral", "network_manager", "tailscale", "openssh", "usb_recovery")


def observation(status, reason=None):
    return {"status": status, "reason": reason}


def unavailable(reason="service_unavailable"):
    return observation("unavailable", reason)


def usb_probe(root=Path("/")):
    controllers = []
    try:
        udc = root / "sys/class/udc"
        if not udc.exists():
            return unavailable("no_device_controller"), controllers
        ids = sorted(p.name for p in udc.iterdir())
        if not ids:
            return unavailable("no_device_controller"), controllers
        if len(ids) > 32 or any(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}", value) is None for value in ids):
            return observation("unknown", "not_probed"), controllers
        controllers = [{"id": value, "port_label": None} for value in ids]
        gadgets = root / "sys/kernel/config/usb_gadget"
        if not gadgets.is_dir():
            return unavailable("not_supported"), controllers
        occupied = set()
        for value in ids:
            # Covers legacy gadget drivers, not only ConfigFS bindings.
            if (udc / value / "function").read_text().strip():
                occupied.add(value)
        active_cooldeck = None
        state = root / "run/cooldeck/usb-recovery.json"
        if state.is_file() and (gadgets / "cooldeck-recovery").is_dir():
            try:
                active_cooldeck = (gadgets / "cooldeck-recovery/UDC").read_text().strip()
            except OSError:
                active_cooldeck = None
        for gadget in gadgets.iterdir():
            if gadget.is_dir() and gadget.name != "cooldeck-recovery":
                occupied.add((gadget / "UDC").read_text().strip())
        if all(value in occupied for value in ids) and active_cooldeck not in ids:
            return unavailable("controller_busy"), controllers
        tools = (root / "usr/sbin/ip", root / "usr/sbin/dnsmasq", root / "usr/bin/systemctl")
        if any(not path.is_file() or not os.access(path, os.X_OK) for path in tools):
            return unavailable("network_helper_unavailable"), controllers
        return observation("available"), controllers
    except PermissionError:
        return unavailable("permission_denied"), controllers
    except OSError:
        return observation("unknown", "not_probed"), controllers


async def ssh_probe():
    # A real OpenSSH server banner includes socket-activated sshd; no client-binary inference.
    for host in ("127.0.0.1", "::1"):
        writer = None
        try:
            async with asyncio.timeout(2):
                reader, writer = await asyncio.open_connection(host, 22, limit=255)
                # RFC 4253 identification is a line, not a TCP packet. Bound both
                # pre-identification notices and the complete identification line.
                for _ in range(8):
                    banner = await reader.readuntil(b"\n")
                    if len(banner) > 255:
                        break
                    if banner.startswith(b"SSH-"):
                        if re.fullmatch(rb"SSH-2\.0-OpenSSH_[!-~]+(?: [^\x00\r\n]*)?\r?\n", banner):
                            return observation("available")
                        break
        except PermissionError:
            return unavailable("permission_denied")
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            continue
        finally:
            if writer:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), 2)
                except (OSError, asyncio.TimeoutError):
                    pass
    # Custom bind addresses/ports are deliberately not guessed.
    return observation("unknown", "not_probed")


async def probe(bus=None, bus_error=None):
    result = {"version": 1, "capabilities": {}, "controllers": []}
    capabilities = result["capabilities"]
    if platform.system() != "Linux":
        result["capabilities"] = {name: unavailable("not_supported") for name in NAMES}
        return result
    if bus is None:
        reason = "permission_denied" if bus_error == "permission_denied" else "service_unavailable"
        capabilities["ble_peripheral"] = unavailable(reason)
        capabilities["network_manager"] = unavailable(reason)
    else:
        try:
            if not await bus.owner("org.bluez"):
                capabilities["ble_peripheral"] = unavailable()
            else:
                objects = (await bus.call("org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects"))[0]
                eligible = [interfaces for interfaces in objects.values() if "org.bluez.Adapter1" in interfaces]
                usable = any(i["org.bluez.Adapter1"].get("Powered") and "org.bluez.GattManager1" in i and
                             "org.bluez.LEAdvertisingManager1" in i and
                             i["org.bluez.LEAdvertisingManager1"].get("SupportedInstances", 0) > i["org.bluez.LEAdvertisingManager1"].get("ActiveInstances", 0)
                             for i in eligible)
                capabilities["ble_peripheral"] = observation("available") if usable else unavailable("not_supported")
        except BackendError as error:
            capabilities["ble_peripheral"] = unavailable("permission_denied" if error.code == "permission_denied" else "service_unavailable")
        try:
            devices = await NetworkManager(bus).devices()
            radio = await bus.props(NM, ROOT, NM)
            usable = radio.get("WirelessEnabled") and radio.get("WirelessHardwareEnabled") and any(d.get("Managed") and d.get("State", 0) >= 30 for _, d in devices)
            capabilities["network_manager"] = observation("available") if usable else unavailable("not_supported")
        except BackendError as error:
            capabilities["network_manager"] = unavailable("permission_denied" if error.code == "permission_denied" else "service_unavailable")
    tailscale = await asyncio.to_thread(Tailscale().status)
    capabilities["tailscale"] = observation("available") if tailscale["localapi"] else unavailable("permission_denied" if tailscale["state"] == "permission_denied" else "service_unavailable")
    capabilities["openssh"] = await ssh_probe()
    capabilities["usb_recovery"], result["controllers"] = usb_probe()
    return result
