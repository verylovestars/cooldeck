"""Fixed socket-activated official-package installer. No auth keys or shell."""
import fcntl
import json
import os
from pathlib import Path
import pwd
import signal
import socket
import struct

from .bus import BackendError
from .ownership import json_object
from .tailscale import Tailscale, install_result, installation_preflight
from .tailscale_install import ERRORS

KEY_PATH = Path("/usr/share/keyrings/tailscale-archive-keyring.gpg")
SOURCE_PATH = Path("/etc/apt/sources.list.d/tailscale.list")


class LocalInstall:
    def __init__(self, backend=None):
        self.backend = backend or Tailscale()
        self.plan = None
        self.submitted = False

    def prepare(self):
        plan = installation_preflight(self.backend.status())
        observed = plan["observed"]
        if observed["package"] == "installed":
            return install_result("unchanged", None, observed)
        if KEY_PATH.exists() or SOURCE_PATH.exists():
            raise BackendError("repository_configuration_conflict")
        self.plan = {key: plan[key] for key in ("distribution", "codename", "repository")}
        return None

    def commit(self):
        plan = installation_preflight(self.backend.status())
        observed = plan["observed"]
        if observed["package"] == "installed":
            return install_result("unchanged", None, observed)
        if ({key: plan[key] for key in self.plan} != self.plan or
                KEY_PATH.exists() or SOURCE_PATH.exists()):
            raise BackendError("repository_configuration_conflict")
        self.submitted = True
        return self.backend.install("install-tailscale", deadline_seconds=85)


def serve(connection, backend):
    stream = connection.makefile("rb")
    def receive():
        line = stream.readline(4097)
        if not line.endswith(b"\n") or len(line) > 4096:
            raise BackendError("backend_rejected")
        return json_object(line)
    def send(value):
        data = json.dumps(value, separators=(",", ":"), allow_nan=False).encode() + b"\n"
        if len(data) > 4096:
            raise BackendError("backend_rejected")
        connection.sendall(data)
    try:
        if receive() != {"operation": "install"}:
            raise BackendError("backend_rejected")
        result = backend.prepare()
        if result is None:
            send({"ready": True})
            if receive() != {"commit": True}:
                raise BackendError("backend_rejected")
            result = backend.commit()
        send({"install": result})
    except (BackendError, OSError, ValueError, TypeError, KeyError, RecursionError) as error:
        code = error.code if isinstance(error, BackendError) and error.code in ERRORS else "service_unavailable"
        try:
            send({"error": code, "submitted": backend.submitted})
        except (OSError, BackendError):
            pass
    finally:
        stream.close()


def main():
    connection = socket.socket(fileno=os.dup(0))
    lock = None
    try:
        uid = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        if uid not in (0, pwd.getpwnam("cooldeck").pw_uid):
            return
        def expired(*_):
            raise BackendError("installation_timeout")
        signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, 90)
        lock = os.open("/run/cooldeck/tailscale-install.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            connection.sendall(b'{"error":"operation_busy","submitted":false}\n')
            return
        serve(connection, LocalInstall())
    except (BackendError, OSError, ValueError, KeyError):
        return
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if lock is not None:
            os.close(lock)
        connection.close()


if __name__ == "__main__":
    main()
