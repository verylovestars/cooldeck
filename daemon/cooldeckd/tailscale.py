"""Read-only LocalAPI status plus explicitly confirmed official apt installation.

Package installation never enrolls a node, accepts an auth key, or runs a
downloaded shell script.
"""
import http.client
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import socket
import subprocess
import time
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from .bus import BackendError

SUPPORTED = {"debian": {"bullseye", "bookworm", "trixie", "forky", "sid"},
             "ubuntu": {"focal", "jammy", "noble", "questing", "resolute"}}


def os_release(path=Path("/etc/os-release")):
    values = {}
    try:
        for line in path.read_text().splitlines():
            if "=" not in line or line.startswith("#"):
                continue
            key, value = line.split("=", 1)
            parts = shlex.split(value, comments=True)
            values[key] = parts[0] if len(parts) == 1 else ""
    except (OSError, ValueError):
        raise BackendError("os_unknown") from None
    return values


def install_plan(release):
    distro = release.get("ID")
    # Armbian normally exposes its actual Ubuntu/Debian base as ID.
    if distro == "armbian":
        if release.get("UBUNTU_CODENAME"):
            distro = "ubuntu"
        elif release.get("DEBIAN_CODENAME"):
            distro = "debian"
        else:
            raise BackendError("unsupported_os")
    codename = release.get("UBUNTU_CODENAME") if distro == "ubuntu" else release.get("DEBIAN_CODENAME")
    codename = codename or release.get("VERSION_CODENAME")
    if distro not in SUPPORTED or codename not in SUPPORTED[distro]:
        raise BackendError("unsupported_os")
    return {"distribution": distro, "codename": codename,
            "repository": f"https://pkgs.tailscale.com/stable/{distro}/{codename}",
            "confirmation": "install-tailscale", "enrollment": "security_blocked"}


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("local-tailscaled.sock", timeout=5)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def classify_status(document):
    if not isinstance(document, dict) or not isinstance(document.get("BackendState"), str):
        raise BackendError("invalid_status")
    backend = document["BackendState"]
    node = document.get("Self") or {}
    if not isinstance(node, dict):
        raise BackendError("invalid_status")
    if backend == "NeedsLogin":
        state = "signed_out"
    elif backend == "Running" and node.get("Online") is True:
        state = "connected"
    else:
        state = {"Stopped": "stopped", "NeedsMachineAuth": "needs_machine_auth",
                 "Starting": "starting", "NoState": "starting", "InUseOtherUser": "in_use_other_user",
                 "Running": "offline"}.get(backend, "unknown")
    ips = document.get("TailscaleIPs", [])
    if not isinstance(ips, list) or not all(isinstance(ip, str) for ip in ips):
        raise BackendError("invalid_status")
    # Excludes peers, users, AuthURL, keys and raw daemon diagnostics.
    return {"state": state, "localapi": True, "backend_state": backend,
            "addresses": ips, "online": node.get("Online") is True}


class Tailscale:
    def __init__(self, socket_path="/var/run/tailscale/tailscaled.sock",
                 key_path="/usr/share/keyrings/tailscale-archive-keyring.gpg",
                 source_path="/etc/apt/sources.list.d/tailscale.list"):
        self.socket_path = socket_path
        self.key_path = Path(key_path)
        self.source_path = Path(source_path)

    def status(self):
        if platform.system() != "Linux":
            return {"state": "unsupported_os", "localapi": False, "package": "unknown"}
        package = "unknown"
        if shutil.which("dpkg-query"):
            result = subprocess.run(["dpkg-query", "-W", "-f=${Status}", "tailscale"], capture_output=True, timeout=5, check=False)
            package = "installed" if result.returncode == 0 and result.stdout.decode().strip() == "install ok installed" else "absent"
        connection = UnixHTTP(self.socket_path)
        try:
            connection.request("GET", "/localapi/v0/status?peers=false")
            response = connection.getresponse()
            if response.status in {401, 403}:
                raise BackendError("permission_denied")
            if response.status != 200:
                raise BackendError("service_unavailable")
            raw = response.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise BackendError("invalid_status")
            result = classify_status(json.loads(raw))
            result["package"] = package
            return result
        except PermissionError:
            return {"state": "permission_denied", "localapi": False, "package": package}
        except (FileNotFoundError, ConnectionRefusedError):
            # Package absence is certain only when dpkg says so and no live daemon answers.
            state = "package_absent" if package == "absent" else "service_stopped" if package == "installed" else "unavailable"
            return {"state": state, "localapi": False, "package": package}
        except (OSError, http.client.HTTPException):
            return {"state": "unavailable", "localapi": False, "package": package}
        except (ValueError, BackendError) as error:
            return {"state": error.code if isinstance(error, BackendError) else "invalid_status", "localapi": False, "package": package}
        finally:
            connection.close()

    def install(self, confirmation, *, deadline_seconds=1200):
        if confirmation != "install-tailscale":
            raise BackendError("confirmation_required")
        plan = installation_preflight(self.status())
        before = plan["observed"]
        if before["package"] == "installed" or before["localapi"]:
            return install_result("unchanged", None, before)
        deadline = time.monotonic() + deadline_seconds
        try:
            key = self._download(plan["repository"] + ".noarmor.gpg", min(30, remaining(deadline)))
            sources = self._download(plan["repository"] + ".tailscale-keyring.list", min(30, remaining(deadline)))
        except BackendError as error:
            return install_result("failed", error.code, self.status())
        key_path = self.key_path
        source_path = self.source_path
        for path, data in ((key_path, key), (source_path, sources)):
            if path.exists() and path.read_bytes() != data:
                raise BackendError("repository_configuration_conflict")
        for path, data in ((key_path, key), (source_path, sources)):
            path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
                temporary.write(data)
                name = temporary.name
            try:
                os.chmod(name, 0o644)
                os.replace(name, path)
            finally:
                if os.path.exists(name):
                    os.unlink(name)
        for command in (["/usr/bin/apt-get", "update"], ["/usr/bin/apt-get", "install", "-y", "tailscale"]):
            try:
                timeout = remaining(deadline)
                result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, timeout=timeout, check=False,
                                        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                             "DEBIAN_FRONTEND": "noninteractive"})
            except subprocess.TimeoutExpired:
                return install_result("unknown", "installation_timeout", self.status())
            if result.returncode:
                return install_result("failed", "installation_failed", self.status())
        after = self.status()
        if after["package"] == "installed" and after["localapi"]:
            return install_result("installed", None, after)
        return install_result("failed", "service_unavailable", after)

    @staticmethod
    def _download(url, timeout=30):
        expected = urllib.parse.urlsplit(url)
        if (expected.scheme, expected.netloc) != ("https", "pkgs.tailscale.com") or not re.fullmatch(
                r"/stable/(?:debian|ubuntu)/[a-z0-9-]+\\.(?:noarmor\\.gpg|tailscale-keyring\\.list)",
                expected.path):
            raise BackendError("repository_download_failed")
        try:
            with urllib.request.urlopen(url, timeout=timeout) as response:
                final = urllib.parse.urlsplit(response.url)
                if (final.scheme, final.netloc, final.path, final.query, final.fragment) != (
                        expected.scheme, expected.netloc, expected.path, "", ""):
                    raise BackendError("repository_download_failed")
                data = response.read(1024 * 1024 + 1)
                if not data or len(data) > 1024 * 1024:
                    raise BackendError("repository_download_failed")
                return data
        except (OSError, TimeoutError, urllib.error.URLError, ValueError):
            raise BackendError("repository_download_failed") from None


INSTALL_RESULT_ERRORS = {
    "repository_download_failed", "installation_timeout",
    "installation_failed", "service_unavailable",
}


def install_observation(status):
    state, package, localapi = status.get("state"), status.get("package"), status.get("localapi")
    if (type(state) is not str or len(state) > 64 or
            package not in {"installed", "absent", "unknown"} or type(localapi) is not bool):
        raise BackendError("invalid_status")
    return {"state": state, "package": package, "localapi": localapi}


def install_result(outcome, error, observed):
    observed = install_observation(observed)
    if outcome == "installed":
        if error is not None or observed["package"] != "installed" or not observed["localapi"]:
            raise BackendError("invalid_status")
    elif outcome == "unchanged":
        if error is not None or observed["package"] != "installed":
            raise BackendError("invalid_status")
    elif (outcome not in {"failed", "unknown"} or type(error) is not str
          or error not in INSTALL_RESULT_ERRORS):
        raise BackendError("invalid_status")
    return {"outcome": outcome, "error": error, "observed": observed}


def installation_preflight(observed):
    if platform.system() != "Linux":
        raise BackendError("unsupported_os")
    plan = install_plan(os_release())
    if os.geteuid() != 0:
        raise BackendError("permission_denied")
    if shutil.which("apt-get") != "/usr/bin/apt-get":
        raise BackendError("unsupported_package_manager")
    return {**plan, "observed": install_observation(observed)}


def remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise BackendError("installation_timeout")
    return value
