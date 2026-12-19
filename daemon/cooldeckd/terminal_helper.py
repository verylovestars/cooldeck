"""Fixed socket-activated admin shell; single-threaded, bounded, no transcript logging."""
import errno
import os
import pty
import pwd
import select
import signal
import socket
import struct
import termios
import time

from .ownership import json_object
from .terminal import HEADER, MAX_PAYLOAD, WINDOW, MAX_CREDIT, BUFFER, decode_frame, dimensions, encode_frame


class EndSession(Exception):
    def __init__(self, reason):
        self.reason = reason


def record(connection, deadline):
    data = bytearray()
    while b"\n" not in data:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or len(data) >= 512:
            raise ValueError("terminal_handshake")
        connection.settimeout(remaining)
        chunk = connection.recv(512 - len(data))
        if not chunk:
            raise EOFError()
        data.extend(chunk)
    if data[-1:] != b"\n" or data.count(b"\n") != 1:
        raise ValueError("terminal_handshake")
    return json_object(data)


def resize(master, columns, rows):
    termios.tcsetwinsize(master, (rows, columns))


def spawn(columns, rows):
    account = pwd.getpwuid(os.getuid())
    environment = {"HOME": account.pw_dir, "USER": account.pw_name, "LOGNAME": account.pw_name,
                   "SHELL": "/bin/bash", "TERM": "xterm-256color", "LANG": "C.UTF-8",
                   "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                   "HISTFILE": "/dev/null", "HISTSIZE": "1000"}
    # Python pipes are close-on-exec. EOF acknowledges exec, not just fork;
    # a setup error sends a byte so the parent cannot report an opened shell.
    error_read, error_write = os.pipe()
    try:
        pid, master = pty.fork()
    except BaseException:
        os.close(error_read)
        os.close(error_write)
        raise
    if pid == 0:
        os.close(error_read)
        try:
            termios.tcsetwinsize(0, (rows, columns))
            os.chdir(account.pw_dir)
            os.execve("/bin/bash", ["/bin/bash", "--noprofile", "--norc", "-i"], environment)
        except BaseException:
            os.write(error_write, b"\x01")
        finally:
            os._exit(127)
    os.close(error_write)
    try:
        if not select.select([error_read], [], [], 5)[0] or os.read(error_read, 1):
            raise OSError("terminal_shell_unavailable")
        os.set_blocking(master, False)
    except BaseException:
        reap(pid, master)
        raise
    finally:
        os.close(error_read)
    return pid, master


def reap(pid, master):
    # systemd additionally owns all descendants, including sudo and detached jobs.
    groups = {pid}
    try:
        foreground = os.tcgetpgrp(master)
        if foreground > 0 and os.getsid(foreground) == pid:
            groups.add(foreground)
    except (OSError, ProcessLookupError):
        pass
    os.close(master)
    for group in groups:
        try:
            os.killpg(group, signal.SIGHUP)
            os.killpg(group, signal.SIGCONT)
        except (ProcessLookupError, PermissionError):
            pass
    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline:
        ended, _ = os.waitpid(pid, os.WNOHANG)
        if ended:
            return
        time.sleep(0.01)
    for group in groups:
        try:
            os.killpg(group, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    os.waitpid(pid, 0)


def run_pty(connection, stream, master, *, idle_timeout=120):
    incoming, outgoing, input_pending = bytearray(), bytearray(), bytearray()
    rx_sequence = tx_sequence = 0
    input_credit, output_credit = WINDOW, 0
    activity = control_window = progress = input_progress = time.monotonic()
    controls = 0

    def emit(kind, payload):
        nonlocal tx_sequence, progress
        frame = encode_frame(kind, stream, tx_sequence, payload)
        if len(outgoing) + len(frame) > BUFFER:
            raise ValueError("terminal_output_bounds")
        if not outgoing:
            progress = time.monotonic()
        outgoing.extend(frame)
        tx_sequence += 1

    emit(3, WINDOW.to_bytes(4, "big"))
    connection.setblocking(False)
    reason = 0
    try:
        while True:
            now = time.monotonic()
            if now - activity >= idle_timeout:
                raise EndSession(1)
            if (outgoing and now - progress >= 10) or (input_pending and now - input_progress >= 10):
                raise EndSession(3)
            read_fds = [connection]
            if output_credit and len(outgoing) <= BUFFER - HEADER.size - MAX_PAYLOAD:
                read_fds.append(master)
            write_fds = ([connection] if outgoing else []) + ([master] if input_pending else [])
            readable, writable, _ = select.select(read_fds, write_fds, [], min(0.5, idle_timeout))
            if connection in readable:
                chunk = connection.recv(4096)
                if not chunk:
                    return
                incoming.extend(chunk)
                if len(incoming) > WINDOW:
                    raise ValueError("terminal_input_bounds")
                while len(incoming) >= HEADER.size:
                    size = HEADER.unpack_from(incoming)[4]
                    if not 1 <= size <= MAX_PAYLOAD:
                        raise ValueError("terminal_frame_bounds")
                    total = HEADER.size + size
                    if len(incoming) < total:
                        break
                    kind, received_stream, sequence, payload = decode_frame(bytes(incoming[:total]))
                    del incoming[:total]
                    if received_stream != stream or sequence != rx_sequence or kind == 2:
                        raise ValueError("terminal_frame_order")
                    rx_sequence += 1
                    if kind != 1:
                        if now - control_window >= 1:
                            control_window, controls = now, 0
                        controls += 1
                        if controls > 128:
                            raise ValueError("terminal_control_rate")
                    if kind == 1:
                        if len(payload) > input_credit:
                            raise ValueError("terminal_input_credit")
                        input_credit -= len(payload)
                        if not input_pending:
                            input_progress = now
                        input_pending.extend(payload)
                        activity = now
                    elif kind == 3:
                        output_credit += int.from_bytes(payload, "big")
                        if output_credit > MAX_CREDIT:
                            raise ValueError("terminal_output_credit")
                    elif kind == 4:
                        resize(master, *struct.unpack("!HH", payload))
                    else:
                        raise EndSession(0)
            if master in writable:
                count = os.write(master, input_pending)
                del input_pending[:count]
                if count:
                    input_credit += count
                    emit(3, count.to_bytes(4, "big"))
                    activity = input_progress = time.monotonic()
            if master in readable:
                try:
                    output = os.read(master, min(MAX_PAYLOAD, output_credit))
                except OSError as error:
                    if error.errno == errno.EIO:
                        raise EndSession(0) from None
                    raise
                if not output:
                    raise EndSession(0)
                output_credit -= len(output)
                emit(2, output)
                activity = time.monotonic()
            if connection in writable:
                count = connection.send(outgoing)
                del outgoing[:count]
                if count:
                    progress = time.monotonic()
    except EndSession as ended:
        reason = ended.reason
    except ValueError:
        reason = 2
    # Credit-independent final close; never wait indefinitely for a dead peer.
    emit(5, bytes([reason]))
    connection.settimeout(1)
    connection.sendall(outgoing)


def serve(connection, *, idle_timeout=120):
    pid = master = None
    try:
        deadline = time.monotonic() + 10
        request = record(connection, deadline)
        if (set(request) != {"stream", "columns", "rows"} or type(request["stream"]) is not int
                or not 1 <= request["stream"] <= 0xffffffff):
            raise ValueError("terminal_prepare")
        columns, rows = dimensions({key: request[key] for key in ("columns", "rows")})
        connection.sendall(b'{"ready":true}\n')
        commit = record(connection, deadline)
        if set(commit) != {"commit"} or commit["commit"] is not True:
            raise ValueError("terminal_commit")
        pid, master = spawn(columns, rows)
        connection.sendall(b'{"opened":true}\n')
        run_pty(connection, request["stream"], master, idle_timeout=idle_timeout)
    finally:
        connection.close()
        if pid is not None:
            reap(pid, master)


def main():
    connection = None
    try:
        account = pwd.getpwnam("cooldeck-admin")
        if os.getuid() != account.pw_uid:
            return
        connection = socket.socket(fileno=os.dup(0))
        _, uid, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid not in {0, pwd.getpwnam("cooldeck").pw_uid}:
            return
        serve(connection)
    except (OSError, EOFError, ValueError, KeyError):
        # Shell bytes, environment and paths must never enter the journal.
        pass
    finally:
        if connection is not None:
            connection.close()


if __name__ == "__main__":
    main()
