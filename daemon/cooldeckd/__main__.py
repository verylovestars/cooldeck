"""Local administrator commands and the authenticated CoolDeck v1 BLE service."""
import argparse
import asyncio
import getpass
import json
import os
import platform
import sys
from .bus import BackendError, SystemBus
from .capabilities import probe
from .network import NetworkManager
from .tailscale import Tailscale, install_plan, os_release


def parser():
    p = argparse.ArgumentParser(prog="cooldeckd", description=__doc__)
    sub = p.add_subparsers(dest="operation", required=True)
    seed = sub.add_parser("seed", help="Explicitly create a new private QR credential directory")
    seed.add_argument("--directory", required=True)
    seed.add_argument("--confirm", required=True)
    prepare = sub.add_parser("prepare-state", help="Explicitly create private board certificate and unclaimed ownership")
    prepare.add_argument("--identity", default="/var/lib/cooldeck/identity/bootstrap.json")
    prepare.add_argument("--state-directory", default="/var/lib/cooldeck/state")
    prepare.add_argument("--confirm", required=True)
    serve = sub.add_parser("serve", help="Serve authenticated status, ownership, Wi-Fi, Tailscale login and recovery terminal operations")
    serve.add_argument("--identity", default="/var/lib/cooldeck/identity/bootstrap.json")
    serve.add_argument("--state-directory", default="/var/lib/cooldeck/state")
    serve.add_argument("--adapter", default="/org/bluez/hci0")
    sub.add_parser("tls-profile", help="Check standard TLS PSK runtime; no secret or BLE activity")
    for name in ("capabilities", "wifi-status", "tailscale-status", "tailscale-install-plan"):
        sub.add_parser(name)
    for name in ("wifi-scan", "wifi-join", "wifi-forget", "tailscale-install"):
        command = sub.add_parser(name)
        command.add_argument("--confirm", required=True, help="Exact operation name; acknowledges local system changes")
        if name in {"wifi-scan", "wifi-join"}:
            command.add_argument("--interface", required=True)
        if name == "wifi-join":
            command.add_argument("--ssid-hex", required=True, help="SSID bytes as hex; supports non-UTF8 names")
            command.add_argument("--security", choices=("open", "wpa-psk", "sae"), required=True)
        if name == "wifi-forget":
            command.add_argument("--uuid", required=True, help="Saved Wi-Fi profile UUID, not display name")
    return p


async def execute(args):
    op = args.operation
    if op == "tls-profile":
        from .secure import server_context, CIPHER
        server_context("0" * 32, bytes(32))
        return {"supported": True, "version": "TLSv1.3", "cipher": CIPHER, "authorization": "bootstrap-read-only"}
    if op == "seed":
        from .identity import seed
        return seed(args.directory, args.confirm)
    if op == "prepare-state":
        from .ownership import prepare_state
        return prepare_state(args.state_directory, args.identity, args.confirm)
    if op == "serve":
        if platform.system() != "Linux":
            raise BackendError("unsupported_os")
        try:
            from .ble import serve
        except ImportError:
            raise BackendError("dependency_missing") from None
        return await serve(args.identity, args.adapter, args.state_directory)
    if hasattr(args, "confirm"):
        expected = "install-tailscale" if op == "tailscale-install" else op
        if args.confirm != expected:
            raise BackendError("confirmation_required")
        if platform.system() != "Linux":
            raise BackendError("unsupported_os")
        if os.geteuid() != 0:
            raise BackendError("permission_denied")
    ts = Tailscale()
    if op == "tailscale-status":
        return await asyncio.to_thread(ts.status)
    if op == "tailscale-install-plan":
        if platform.system() != "Linux":
            raise BackendError("unsupported_os")
        return install_plan(os_release())
    if op == "tailscale-install":
        return await asyncio.to_thread(ts.install, args.confirm)
    bus = SystemBus()
    try:
        try:
            await bus.connect()
        except BackendError as error:
            if op == "capabilities":
                return await probe(bus_error=error.code)
            raise
        if op == "capabilities":
            return await probe(bus)
        nm = NetworkManager(bus)
        if op == "wifi-status":
            return await nm.status()
        if op == "wifi-scan":
            return await nm.scan(args.interface)
        if op == "wifi-forget":
            return await nm.forget(args.uuid)
        if op == "wifi-join":
            try:
                ssid = bytes.fromhex(args.ssid_hex)
            except ValueError:
                raise BackendError("invalid_ssid") from None
            password = None
            try:
                if args.security != "open":
                    # Never allow getpass's echoing stdin fallback or a password argv option.
                    if not sys.stdin.isatty():
                        raise BackendError("password_tty_required")
                    password = getpass.getpass("Wi-Fi password (sent only to NetworkManager): ")
                return await nm.join(args.interface, ssid, args.security, password)
            finally:
                password = None
        raise BackendError("unsupported_operation")
    finally:
        bus.close()


def main():
    args = parser().parse_args()
    try:
        result = asyncio.run(execute(args))
        code = 1 if result.get("success") is False or result.get("outcome") in {"failed", "unknown"} else 0
    except BackendError as error:
        result, code = {"error": error.code}, 1
    except (KeyboardInterrupt, EOFError):
        result, code = {"error": "cancelled"}, 130
    except Exception:
        # D-Bus validation and OS errors can include user values; never print tracebacks.
        result, code = {"error": "backend_failure"}, 1
    print(json.dumps(result, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
