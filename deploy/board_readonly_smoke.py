"""Execute non-D-Bus probes in remote memory; no remote files or installation.

Usage: python3 deploy/board_readonly_smoke.py root@<board-address>
SSH destination must be trusted operator input; no Wi-Fi/Tailscale secrets are read.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@:-]*", args.destination):
        parser.error("invalid SSH destination")
    package = Path(__file__).resolve().parents[1] / "daemon/cooldeckd"
    script = ('import sys, types, asyncio, json\n'
              'pkg = types.ModuleType("cooldeckd"); pkg.__path__ = []; sys.modules["cooldeckd"] = pkg\n')
    for name in ("bus", "network", "tailscale", "capabilities"):
        source = (package / (name + ".py")).read_text()
        script += (f'm = types.ModuleType("cooldeckd.{name}"); m.__package__ = "cooldeckd"; '
                   f'sys.modules[m.__name__] = m; exec({source!r}, m.__dict__)\n')
    script += ('from cooldeckd.tailscale import Tailscale, install_plan, os_release\n'
               'from cooldeckd.capabilities import usb_probe, ssh_probe\n'
               'print(json.dumps({"tailscale": Tailscale().status(), "install_plan": install_plan(os_release()), '
               '"usb": usb_probe(), "openssh": asyncio.run(ssh_probe())}))\n')
    result = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                             args.destination, "python3 -B -"], input=script, text=True,
                            capture_output=True, timeout=30, check=False)
    if result.returncode:
        print(json.dumps({"error": "remote_smoke_failed", "exit_code": result.returncode}))
        return 1
    print(json.dumps(json.loads(result.stdout), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
