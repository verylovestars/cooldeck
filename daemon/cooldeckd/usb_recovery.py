"""Fail-closed ConfigFS NCM recovery gadget with deterministic local addressing."""
import json
import os
from pathlib import Path
import re
import subprocess
import time

from .bus import BackendError
from .ownership import json_object

BOARD_ADDRESS = "192.168.77.1"
BOARD_CIDR = BOARD_ADDRESS + "/30"
HOST_ADDRESS = "192.168.77.2"
DEVICE_MAC = "02:43:44:00:00:01"
HOST_MAC = "02:43:44:00:00:02"
GADGET_NAME = "cooldeck-recovery"
USB_OPERATIONS = frozenset(("usb.enable", "usb.status", "usb.disable"))
STATE_KEYS = {"version", "board_id", "controller", "interface"}
CONTROLLER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}\Z")
REASONS = {
    "usb_unavailable", "controller_not_found", "controller_busy", "configfs_unavailable",
    "ncm_unavailable", "network_helper_unavailable", "external_power_required", "setup_failed",
    "cleanup_failed", "no_link_or_power", "not_enabled",
}


def validate_controller(value):
    if type(value) is not str or CONTROLLER.fullmatch(value) is None:
        raise BackendError("controller_not_found")
    return value

def usb_parameters(operation, parameters):
    if type(parameters) is not dict:
        raise ValueError("usb_parameters")
    if operation == "usb.enable":
        if (set(parameters) != {"controller", "external_power_confirmed"}
                or parameters["external_power_confirmed"] is not True):
            raise ValueError("usb_parameters")
    elif operation in {"usb.status", "usb.disable"}:
        if set(parameters) != {"controller"}:
            raise ValueError("usb_parameters")
    else:
        raise ValueError("usb_parameters")
    validate_controller(parameters["controller"])
    return parameters


def validate_result(value):
    if type(value) is not dict or set(value) != {
            "controller", "interface", "phase", "link_up", "board_address", "host_address", "reason"}:
        raise BackendError("backend_rejected")
    if (type(value["controller"]) is not str or CONTROLLER.fullmatch(value["controller"]) is None
            or value["interface"] is not None and
            (type(value["interface"]) is not str or INTERFACE.fullmatch(value["interface"]) is None)
            or value["phase"] not in {"unavailable", "ready", "waiting", "linked", "failed"}
            or type(value["link_up"]) is not bool
            or value["board_address"] not in {None, BOARD_ADDRESS}
            or value["host_address"] not in {None, HOST_ADDRESS}
            or value["reason"] is not None and value["reason"] not in REASONS):
        raise BackendError("backend_rejected")
    if value["phase"] == "linked" and not (
            value["link_up"] and value["board_address"] == BOARD_ADDRESS
            and value["host_address"] == HOST_ADDRESS and value["reason"] is None):
        raise BackendError("backend_rejected")
    return value


def result(controller, phase, *, interface=None, link=False, board=None, host=None, reason=None):
    return validate_result({"controller": controller, "interface": interface, "phase": phase,
                            "link_up": link, "board_address": board,
                            "host_address": host, "reason": reason})


class ConfigFSUSB:
    def __init__(self, board_id, *, root=Path("/"), runner=subprocess.run,
                 interface_reader=None, deadline_seconds=20):
        if type(board_id) is not str or re.fullmatch(r"[0-9a-f]{32}", board_id) is None:
            raise BackendError("backend_rejected")
        self.board_id = board_id
        self.root = Path(root)
        self.runner = runner
        self.interface_reader = interface_reader or (lambda path: path.read_text().strip())
        self.deadline_seconds = deadline_seconds
        self.udc_root = self.root / "sys/class/udc"
        self.gadget_root = self.root / "sys/kernel/config/usb_gadget"
        self.gadget = self.gadget_root / GADGET_NAME
        self.state_path = self.root / "run/cooldeck/usb-recovery.json"
        self.environment_path = self.root / "run/cooldeck/usb-recovery.env"
        self.lease_path = self.root / "run/cooldeck/usb-dnsmasq.leases"

    def _tool(self, path):
        candidate = self.root / path.lstrip("/")
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise BackendError("network_helper_unavailable")
        return path

    def _occupied(self, controller):
        try:
            if (self.udc_root / controller / "function").read_text().strip():
                return True
        except FileNotFoundError:
            pass
        for gadget in self.gadget_root.iterdir():
            if gadget.is_dir() and gadget != self.gadget:
                try:
                    if (gadget / "UDC").read_text().strip() == controller:
                        return True
                except OSError:
                    return True
        return False

    def prerequisites(self, controller):
        validate_controller(controller)
        if not (self.udc_root / controller).is_dir():
            raise BackendError("controller_not_found")
        if not self.gadget_root.is_dir():
            raise BackendError("configfs_unavailable")
        if self._occupied(controller):
            raise BackendError("controller_busy")
        self._tool("/usr/sbin/ip")
        self._tool("/usr/bin/systemctl")
        self._tool("/usr/sbin/dnsmasq")

    def _state(self):
        try:
            raw = self.state_path.read_bytes()
            if len(raw) > 1024:
                raise ValueError()
            value = json_object(raw)
            if (set(value) != STATE_KEYS or value["version"] != 1 or value["board_id"] != self.board_id
                    or validate_controller(value["controller"]) != value["controller"]
                    or type(value["interface"]) is not str or INTERFACE.fullmatch(value["interface"]) is None):
                raise ValueError()
            return value
        except FileNotFoundError:
            return None
        except (OSError, ValueError, TypeError, KeyError, RecursionError, BackendError):
            raise BackendError("setup_failed") from None

    def _write_state(self, controller, interface):
        self.state_path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        data = json.dumps({"version": 1, "board_id": self.board_id, "controller": controller,
                           "interface": interface}, separators=(",", ":"), sort_keys=True).encode() + b"\n"
        temporary = self.state_path.with_suffix(".tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as target:
                target.write(data)
                target.flush()
                os.fsync(target.fileno())
            os.replace(temporary, self.state_path)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

    def _run(self, command, deadline, *, capture=False):
        timeout = deadline - time.monotonic()
        if timeout <= 0:
            raise BackendError("setup_failed")
        try:
            completed = self.runner(command, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=timeout, check=False,
                                    env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
        except (OSError, subprocess.TimeoutExpired):
            raise BackendError("setup_failed") from None
        if completed.returncode:
            raise BackendError("setup_failed")
        return completed.stdout if capture else b""

    def enable(self, controller, external_power_confirmed):
        if external_power_confirmed is not True:
            raise BackendError("external_power_required")
        self.prerequisites(controller)
        if self.gadget.exists() or self._state() is not None:
            raise BackendError("setup_failed")
        deadline = time.monotonic() + self.deadline_seconds
        try:
            self.gadget.mkdir()
            for name, value in (("idVendor", "0x1d6b"), ("idProduct", "0x0104")):
                (self.gadget / name).write_text(value)
            strings = self.gadget / "strings/0x409"
            strings.mkdir(parents=True)
            (strings / "serialnumber").write_text(self.board_id)
            (strings / "manufacturer").write_text("CoolDeck")
            (strings / "product").write_text("CoolDeck Recovery Ethernet")
            config = self.gadget / "configs/c.1"
            config.mkdir(parents=True)
            config_strings = config / "strings/0x409"
            config_strings.mkdir(parents=True)
            (config_strings / "configuration").write_text("Recovery Ethernet")
            function = self.gadget / "functions/ncm.usb0"
            function.mkdir(parents=True)
            (function / "dev_addr").write_text(DEVICE_MAC)
            (function / "host_addr").write_text(HOST_MAC)
            interface = self.interface_reader(function / "ifname")
            if type(interface) is not str or INTERFACE.fullmatch(interface) is None:
                raise BackendError("ncm_unavailable")
            (config / "ncm.usb0").symlink_to("../../functions/ncm.usb0")
            (self.gadget / "UDC").write_text(controller)
            self._run(["/usr/sbin/ip", "link", "set", "dev", interface, "up"], deadline)
            self._run(["/usr/sbin/ip", "address", "replace", BOARD_CIDR, "dev", interface], deadline)
            self.environment_path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            self.environment_path.write_text("USB_INTERFACE=" + interface + "\n")
            self._write_state(controller, interface)
            self._run(["/usr/bin/systemctl", "start", "cooldeck-usb-dhcp.service"], deadline)
            return self.observe(controller)
        except BackendError:
            try:
                self._cleanup(controller)
            except BackendError:
                pass
            raise
        except OSError:
            try:
                self._cleanup(controller)
            except BackendError:
                pass
            raise BackendError("setup_failed") from None

    def observe(self, controller):
        try:
            self.prerequisites(controller)
        except BackendError as error:
            return result(controller, "unavailable", reason=error.code)
        state = self._state()
        if state is None:
            return result(controller, "ready", reason="not_enabled")
        if state["controller"] != controller:
            return result(controller, "unavailable", reason="controller_busy")
        interface = state["interface"]
        try:
            if (self.gadget / "UDC").read_text().strip() != controller:
                return result(controller, "failed", interface=interface, reason="setup_failed")
            carrier = (self.root / "sys/class/net" / interface / "carrier").read_text().strip() == "1"
            raw = self._run(["/usr/sbin/ip", "-j", "address", "show", "dev", interface],
                            time.monotonic() + 2, capture=True)
            addresses = json.loads(raw)
            board = BOARD_ADDRESS if any(
                item.get("local") == BOARD_ADDRESS
                for link in addresses if type(link) is dict
                for item in link.get("addr_info", []) if type(item) is dict) else None
            host = None
            if self.lease_path.is_file():
                for line in self.lease_path.read_text().splitlines()[:8]:
                    fields = line.split()
                    if len(fields) >= 3 and fields[1].lower() == HOST_MAC and fields[2] == HOST_ADDRESS:
                        host = HOST_ADDRESS
            if carrier and board == BOARD_ADDRESS and host == HOST_ADDRESS:
                return result(controller, "linked", interface=interface, link=True,
                              board=board, host=host)
            return result(controller, "waiting", interface=interface, link=carrier,
                          board=board, reason="no_link_or_power")
        except (OSError, ValueError, TypeError):
            return result(controller, "failed", interface=interface, reason="setup_failed")

    def disable(self, controller):
        validate_controller(controller)
        state = self._state()
        if state is None:
            return result(controller, "ready", reason="not_enabled")
        if state["controller"] != controller:
            raise BackendError("controller_busy")
        self._cleanup(controller)
        return result(controller, "ready", reason="not_enabled")

    def _cleanup(self, controller):
        state = self._state()
        if state is not None and state["controller"] != controller:
            raise BackendError("cleanup_failed")
        deadline = time.monotonic() + min(self.deadline_seconds, 5)
        try:
            if state is not None:
                self._run(["/usr/bin/systemctl", "stop", "cooldeck-usb-dhcp.service"], deadline)
                self._run(["/usr/sbin/ip", "address", "flush", "dev", state["interface"]], deadline)
            if self.gadget.exists():
                udc = self.gadget / "UDC"
                if udc.exists() and udc.read_text().strip() not in {"", controller}:
                    raise BackendError("cleanup_failed")
                if udc.exists():
                    udc.write_text("")
                link = self.gadget / "configs/c.1/ncm.usb0"
                if link.is_symlink():
                    link.unlink()
                # ConfigFS attributes vanish with their item. Plain temporary
                # filesystems used by tests need their emulated attributes removed.
                for attribute in (
                    self.gadget / "configs/c.1/strings/0x409/configuration",
                    self.gadget / "functions/ncm.usb0/dev_addr",
                    self.gadget / "functions/ncm.usb0/host_addr",
                    self.gadget / "functions/ncm.usb0/ifname",
                    self.gadget / "strings/0x409/serialnumber",
                    self.gadget / "strings/0x409/manufacturer",
                    self.gadget / "strings/0x409/product",
                    self.gadget / "idVendor",
                    self.gadget / "idProduct",
                    self.gadget / "UDC",
                ):
                    try:
                        attribute.unlink()
                    except OSError:
                        pass
                for path in (
                    self.gadget / "configs/c.1/strings/0x409",
                    self.gadget / "configs/c.1/strings",
                    self.gadget / "configs/c.1",
                    self.gadget / "functions/ncm.usb0",
                    self.gadget / "strings/0x409",
                ):
                    if path.exists():
                        path.rmdir()
                # A normal temporary filesystem does not implement ConfigFS
                # default groups, so remove its emulated empty parents.
                if self.root != Path("/"):
                    for path in (self.gadget / "configs", self.gadget / "functions", self.gadget / "strings"):
                        path.rmdir()
                self.gadget.rmdir()
            for path in (self.state_path, self.environment_path, self.lease_path):
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
        except (OSError, BackendError):
            raise BackendError("cleanup_failed") from None
