"""Read-only SSH route and host-key observation for authenticated status."""
import base64
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import stat
import pwd

ACCOUNT = "cooldeck-admin"
PORT = 22
HOST_KEY_PATH = Path("/etc/ssh/ssh_host_ed25519_key.pub")


def _safe_address(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local:
        return None
    return str(address)


def _host_fingerprint(path=HOST_KEY_PATH):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("unsafe host key")
        raw = os.read(fd, 8193)
    finally:
        os.close(fd)
    if not raw or len(raw) > 8192 or not raw.endswith(b"\n"):
        raise ValueError("invalid host key")
    fields = raw.strip().split()
    if len(fields) not in (2, 3) or fields[0] != b"ssh-ed25519":
        raise ValueError("unsupported host key")
    encoded = fields[1]
    if re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", encoded) is None:
        raise ValueError("invalid host key")
    blob = base64.b64decode(encoded, validate=True)
    if base64.b64encode(blob) != encoded:
        raise ValueError("noncanonical host key")
    algorithm_size = int.from_bytes(blob[:4], "big")
    algorithm_end = 4 + algorithm_size
    if (algorithm_size != len(b"ssh-ed25519")
            or blob[4:algorithm_end] != b"ssh-ed25519"
            or len(blob) < algorithm_end + 4):
        raise ValueError("host key algorithm mismatch")
    key_size = int.from_bytes(blob[algorithm_end:algorithm_end + 4], "big")
    if key_size != 32 or len(blob) != algorithm_end + 4 + key_size:
        raise ValueError("invalid Ed25519 host key")
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode()


def account_present():
    try:
        entry = pwd.getpwnam(ACCOUNT)
        return entry.pw_uid > 0 and entry.pw_shell not in {
            "/usr/sbin/nologin", "/sbin/nologin", "/bin/false"
        }
    except KeyError:
        return False


def observe_ssh(tailscale, wifi, *, host_key_path=HOST_KEY_PATH, account_exists=None):
    """Return only board-observed routes bound to this board's local host key."""
    if account_exists is None:
        account_exists = account_present()
    if not account_exists:
        return {"state": "blocked", "reason": "account_unavailable"}
    try:
        fingerprint = _host_fingerprint(host_key_path)
    except (OSError, ValueError):
        return {"state": "blocked", "reason": "host_key_unavailable"}

    routes = []
    if (type(tailscale) is dict and tailscale.get("state") == "connected"
            and tailscale.get("online") is True):
        for value in tailscale.get("addresses", []):
            address = _safe_address(value) if type(value) is str else None
            if address is not None:
                routes.append({
                    "kind": "tailscale", "host": address,
                    "source": "authenticated-board-status",
                })

    if type(wifi) is dict and type(wifi.get("devices")) is list:
        for device in wifi["devices"]:
            if (type(device) is not dict or device.get("state") != 100
                    or device.get("managed") is not True):
                continue
            for value in device.get("addresses", []):
                address = (
                    _safe_address(value.get("address"))
                    if type(value) is dict and type(value.get("address")) is str
                    else None
                )
                if address is not None:
                    routes.append({
                        "kind": "wifi", "host": address,
                        "source": "authenticated-board-status",
                    })

    unique = []
    seen = set()
    for route in routes:
        identity = (route["kind"], route["host"])
        if identity not in seen:
            seen.add(identity)
            unique.append(route)
        if len(unique) == 16:
            break
    return {
        "state": "ready" if unique else "no_route",
        "reason": None if unique else "no_observed_route",
        "account": ACCOUNT,
        "port": PORT,
        "host_key_fingerprint": fingerprint,
        "routes": unique,
    }


def owner_required():
    return {"state": "owner_required", "reason": "owner_authorization_required"}
