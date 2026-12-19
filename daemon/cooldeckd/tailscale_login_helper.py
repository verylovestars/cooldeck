"""Fixed socket-activated browser-login operation. No auth keys or shell execution."""
import fcntl
import json
import os
import pwd
import signal
import socket
import struct
from .bus import BackendError
from .ownership import json_object
from .tailscale import UnixHTTP, classify_status
from .tailscale_login import ERRORS, valid_url, validate_login


class LocalLogin:
    def __init__(self, socket_path="/var/run/tailscale/tailscaled.sock"):
        self.socket_path = socket_path
        self.watch = None
        self.notifications = None
        self.profile = None
        self.submitted = False

    def request(self, method, path):
        connection = UnixHTTP(self.socket_path)
        try:
            connection.request(method, "/localapi/v0/" + path, body=b"" if method == "POST" else None)
            response = connection.getresponse()
            if response.status in (401, 403):
                raise BackendError("permission_denied")
            if response.status not in (200, 204):
                raise BackendError("service_unavailable")
            data = response.read(65537)
            if len(data) > 65536:
                raise BackendError("backend_rejected")
            return json_object(data) if response.status == 200 else None
        finally:
            connection.close()

    def inspect(self):
        state = classify_status(self.request("GET", "status?peers=false"))["state"]
        profile = self.request("GET", "profiles/current").get("ID")
        if type(profile) is not str or len(profile) > 128:
            raise BackendError("backend_rejected")
        prefs = self.request("GET", "prefs")
        control = prefs.get("ControlURL")
        if control not in ("", "https://controlplane.tailscale.com", "https://login.tailscale.com"):
            raise BackendError("unsupported_control_server")
        return state, profile

    @staticmethod
    def unchanged(state):
        return validate_login({"outcome": "unchanged", "state": state, "url": None})

    def prepare(self):
        state, self.profile = self.inspect()
        if state != "signed_out":
            return self.unchanged(state)
        self.watch = UnixHTTP(self.socket_path)
        # Same PID for subscription and POST: Tailscale targets BrowseToURL by actor.
        # No InitialState bit: a cached, expired AuthURL is not fresh login evidence.
        self.watch.request("GET", "/localapi/v0/watch-ipn-bus?mask=16")
        self.notifications = self.watch.getresponse()
        if self.notifications.status != 200:
            raise BackendError("service_unavailable")
        return None

    def commit(self):
        state, profile = self.inspect()
        if profile != self.profile:
            raise BackendError("backend_rejected")
        if state != "signed_out":
            return self.unchanged(state)
        self.submitted = True
        self.request("POST", "login-interactive")
        total = 0
        while total <= 262144:
            line = self.notifications.readline(65537)
            total += len(line)
            if not line or len(line) > 65536 or total > 262144 or not line.endswith(b"\n"):
                raise BackendError("backend_rejected")
            event = json_object(line)
            if "BrowseToURL" not in event:
                continue
            url = event["BrowseToURL"]
            if not valid_url(url):
                raise BackendError("unsupported_login_url")
            # An external browser/admin may complete approval while the link arrives.
            current, profile = self.inspect()
            if profile != self.profile:
                raise BackendError("backend_rejected")
            if current != "signed_out":
                return self.unchanged(current)
            return validate_login({"outcome": "authorization_required", "state": "signed_out", "url": url})
        raise BackendError("backend_rejected")

    def close(self):
        if self.notifications is not None:
            self.notifications.close()
        if self.watch is not None:
            self.watch.close()
        self.notifications = self.watch = None


def serve(connection, backend):
    stream = connection.makefile("rb")
    def receive():
        line = stream.readline(1025)
        if not line.endswith(b"\n") or len(line) > 1024:
            raise BackendError("backend_rejected")
        return json_object(line)
    def send(value):
        data = json.dumps(value, separators=(",", ":"), allow_nan=False).encode() + b"\n"
        if len(data) > 1024:
            raise BackendError("backend_rejected")
        connection.sendall(data)
    try:
        if receive() != {"operation": "login"}:
            raise BackendError("backend_rejected")
        result = backend.prepare()
        if result is None:
            send({"ready": True})
            commit = receive()
            if set(commit) != {"commit"} or commit["commit"] is not True:
                raise BackendError("backend_rejected")
            result = backend.commit()
        send({"login": result})
    except (BackendError, OSError, ValueError, TypeError, KeyError, RecursionError) as error:
        code = error.code if isinstance(error, BackendError) and error.code in ERRORS else "service_unavailable"
        try:
            send({"error": code, "submitted": backend.submitted})
        except (OSError, BackendError):
            pass
    finally:
        stream.close()
        backend.close()


def main():
    connection = socket.socket(fileno=os.dup(0))
    lock = None
    try:
        uid = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        if uid not in (0, pwd.getpwnam("cooldeck").pw_uid):
            return
        def expired(*_):
            raise BackendError("login_timeout")
        signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, 20)
        lock = os.open("/run/cooldeck/tailscale-login.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            connection.sendall(b'{"error":"operation_busy","submitted":false}\n')
            return
        serve(connection, LocalLogin())
    except (BackendError, OSError, ValueError, KeyError):
        # Unexpected runtime failures close IPC. No raw diagnostics or URL logging.
        return
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if lock is not None:
            os.close(lock)
        connection.close()


if __name__ == "__main__":
    main()
