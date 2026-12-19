"""Fixed socket-activated ConfigFS USB recovery controller."""
import fcntl
import json
import os
import pwd
import signal
import socket
import struct

from .bus import BackendError
from .ownership import json_object
from .usb_control import ERRORS
from .usb_recovery import ConfigFSUSB, validate_controller


class LocalControl:
    def __init__(self, request):
        if type(request) is not dict or type(request.get("operation")) is not str:
            raise BackendError("backend_rejected")
        self.operation = request["operation"]
        self.board_id = request.get("board_id")
        self.controller = validate_controller(request.get("controller"))
        if self.operation == "enable":
            if set(request) != {"operation", "board_id", "controller", "external_power_confirmed"}:
                raise BackendError("backend_rejected")
            if request["external_power_confirmed"] is not True:
                raise BackendError("external_power_required")
            self.external_power_confirmed = True
        elif self.operation in {"status", "disable"}:
            if set(request) != {"operation", "board_id", "controller"}:
                raise BackendError("backend_rejected")
            self.external_power_confirmed = False
        else:
            raise BackendError("backend_rejected")
        self.backend = ConfigFSUSB(self.board_id)
        self.submitted = False

    def prepare(self):
        if self.operation == "status":
            return self.backend.observe(self.controller)
        if self.operation == "enable":
            self.backend.prerequisites(self.controller)
        else:
            self.backend._state()
        return None

    def commit(self):
        self.submitted = True
        if self.operation == "enable":
            return self.backend.enable(self.controller, self.external_power_confirmed)
        return self.backend.disable(self.controller)


def serve(connection):
    stream = connection.makefile("rb")
    backend = None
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
        backend = LocalControl(receive())
        result = backend.prepare()
        if result is None:
            send({"ready": True})
            if receive() != {"commit": True}:
                raise BackendError("backend_rejected")
            result = backend.commit()
        send({"usb": result})
    except (BackendError, OSError, ValueError, TypeError, KeyError, RecursionError) as error:
        code = error.code if isinstance(error, BackendError) and error.code in ERRORS else "backend_rejected"
        try:
            send({"error": code, "submitted": backend.submitted if backend else False})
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
            raise BackendError("setup_failed")
        signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, 20)
        lock = os.open("/run/cooldeck/usb-recovery.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            connection.sendall(b'{"error":"operation_busy","submitted":false}\n')
            return
        serve(connection)
    except (BackendError, OSError, ValueError, KeyError):
        return
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if lock is not None:
            os.close(lock)
        connection.close()


if __name__ == "__main__":
    main()
