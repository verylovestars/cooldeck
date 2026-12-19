"""Real isolated PTYs and owner TLS; no board identity or network changes."""
import asyncio
import json
import os
import re
import select
import socket
import struct
import subprocess
import sys
import time
import unittest

from cooldeckd.bus import BackendError
from cooldeckd.terminal import HEADER, WINDOW, TerminalBridge, decode_frame, encode_frame
from test_wifi import TemporaryBoard, MemoryPeer, client_context, public_credential, signed_request


class LocalPTY:
    def __init__(self, idle=120, commit=True, setup_failure=False):
        self.connection, child = socket.socketpair()
        self.connection.settimeout(3)
        self.buffer = bytearray()
        self.tx = self.rx = 0
        self.output_credit = self.input_credit = 0
        code = """import socket, sys
from cooldeckd.terminal_helper import serve
if sys.argv[3] == "1":
    import cooldeckd.terminal_helper as helper
    def fail_setup(_):
        raise OSError("isolated setup failure")
    helper.os.chdir = fail_setup
try:
    serve(socket.socket(fileno=int(sys.argv[1])), idle_timeout=float(sys.argv[2]))
except (OSError, EOFError, ValueError):
    pass
"""
        self.worker = subprocess.Popen([sys.executable, "-c", code, str(child.fileno()), str(idle), str(int(setup_failure))],
                                       pass_fds=(child.fileno(),), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        child.close()
        self.connection.sendall(b'{"stream":7,"columns":80,"rows":24}\n')
        assert self.record() == b'{"ready":true}\n'
        if commit:
            self.connection.sendall(b'{"commit":true}\n')
            assert self.record() == b'{"opened":true}\n'
            assert self.frame()[0] == 3

    def exact(self, size):
        while len(self.buffer) < size:
            chunk = self.connection.recv(4096)
            if not chunk:
                raise EOFError()
            self.buffer.extend(chunk)
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        return data

    def record(self):
        while b"\n" not in self.buffer:
            chunk = self.connection.recv(4096)
            if not chunk:
                raise EOFError()
            self.buffer.extend(chunk)
        return self.exact(self.buffer.index(10) + 1)

    def frame(self):
        header = self.exact(HEADER.size)
        size = HEADER.unpack(header)[4]
        assert 1 <= size <= 1024
        kind, stream, sequence, payload = decode_frame(header + self.exact(size))
        assert stream == 7 and sequence == self.rx
        self.rx += 1
        if kind == 2:
            assert len(payload) <= self.output_credit
            self.output_credit -= len(payload)
        if kind == 3:
            self.input_credit += int.from_bytes(payload, "big")
        return kind, payload

    def send(self, kind, payload):
        self.connection.sendall(encode_frame(kind, 7, self.tx, payload))
        self.tx += 1
        if kind == 3:
            self.output_credit += int.from_bytes(payload, "big")
        if kind == 1:
            self.input_credit -= len(payload)

    def grant(self, count=WINDOW):
        self.send(3, count.to_bytes(4, "big"))

    def until(self, marker):
        data = bytearray()
        while marker not in data:
            kind, payload = self.frame()
            if kind == 2:
                data.extend(payload)
                assert len(data) <= 65536
                self.grant(len(payload))
            if kind == 5:
                raise AssertionError("PTY closed before command completed")
        return bytes(data)

    def close(self):
        if self.connection.fileno() == -1:
            return
        self.connection.close()
        try:
            _, errors = self.worker.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            self.worker.kill()
            self.worker.communicate()
            raise AssertionError("PTY helper did not terminate on disconnect") from None
        assert self.worker.returncode == 0, errors.decode(errors="replace")


class TerminalProcessTests(unittest.TestCase):
    def peer(self, **options):
        peer = LocalPTY(**options)
        self.addCleanup(peer.close)
        return peer

    def test_controlling_terminal_resize_and_raw_utf8_ansi(self):
        peer = self.peer()
        peer.send(4, struct.pack("!HH", 111, 37))
        peer.grant()
        peer.send(1, b"printf '\\033[31mTERMINAL_OK:\\303\\251\\033[0m\\n'; stty size\r")
        output = peer.until(b"37 111\r\n")
        self.assertIn(b"\x1b[31mTERMINAL_OK:\xc3\xa9\x1b[0m\r\n", output)

    def test_ctrl_c_interrupts_foreground_command_and_shell_remains_usable(self):
        peer = self.peer()
        peer.grant()
        peer.send(1, b"sh -c 'printf \"\\122\\125\\116\\116\\111\\116\\107\\n\"; exec sleep 30'\r")
        peer.until(b"RUNNING\r\n")
        peer.send(1, b"\x03")
        peer.until(b"# " if os.getuid() == 0 else b"$ ")
        peer.send(1, b"printf '\\111\\116\\124\\105\\122\\122\\125\\120\\124\\105\\104\\n'\r")
        peer.until(b"INTERRUPTED\r\n")

    def test_credit_starvation_stops_output_without_losing_queued_bytes(self):
        peer = self.peer()
        peer.send(1, b"printf '%16384s' x\r")
        while peer.buffer or select.select([peer.connection], [], [], 0.15)[0]:
            self.assertEqual(peer.frame()[0], 3)
        peer.grant()
        while peer.output_credit:
            peer.frame()
        self.assertFalse(peer.buffer)
        self.assertFalse(select.select([peer.connection], [], [], 0.15)[0])
        peer.grant()
        remaining = 0
        while peer.output_credit:
            kind, payload = peer.frame()
            if kind == 2:
                remaining += len(payload)
        self.assertEqual(remaining, WINDOW)

    def test_disconnect_reaps_foreground_process_group(self):
        peer = self.peer()
        peer.grant()
        peer.send(1, b"sh -c 'sleep 30 & printf \"\\120\\111\\104:%s\\n\" \"$!\"; wait'\r")
        output = peer.until(b"PID:")
        while re.search(rb"PID:([0-9]+)\r\n", output) is None:
            kind, payload = peer.frame()
            if kind == 2:
                output += payload
                peer.grant(len(payload))
        pid = int(re.search(rb"PID:([0-9]+)\r\n", output)[1])
        peer.close()
        for _ in range(100):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.01)
        self.fail("Shell job survived disconnect")

    def test_idle_expiry_does_not_need_output_credit(self):
        peer = self.peer(idle=0.15)
        self.assertEqual(peer.frame(), (5, b"\x01"))

    def test_wrong_sequence_and_excess_credit_terminate_without_output(self):
        for raw in (encode_frame(1, 7, 1, b"echo forbidden\r"),
                    encode_frame(3, 7, 0, (65536).to_bytes(4, "big")) + encode_frame(3, 7, 1, b"\0\0\0\1")):
            peer = self.peer()
            peer.connection.sendall(raw)
            self.assertEqual(peer.frame(), (5, b"\x02"))

    def test_prepare_without_commit_never_enters_shell(self):
        peer = self.peer(commit=False)
        peer.connection.shutdown(socket.SHUT_WR)
        self.assertEqual(peer.connection.recv(1), b"")

    def test_failed_child_setup_never_acknowledges_opened(self):
        peer = self.peer(commit=False, setup_failure=True)
        peer.connection.sendall(b'{"commit":true}\n')
        with self.assertRaises(EOFError):
            peer.record()


class TerminalAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.board = TemporaryBoard()
        self.addCleanup(self.board.close)
        self.credential = public_credential("owner")
        self.board.store.replace("owner.enroll", 0, self.credential[0])

    def peer(self, bootstrap=False):
        pin = self.board.store.board_der
        peer = MemoryPeer(self.board.session(), client_context() if bootstrap else client_context(pin, self.credential), None if bootstrap else pin)
        peer.status()
        return peer

    def request(self, peer, parameters=None):
        return signed_request(self.credential, peer.session.challenge, 1, "terminal.open",
                              {"columns": 80, "rows": 24} if parameters is None else parameters)

    def test_signed_open_replay_and_unsigned_bootstrap_rejected(self):
        peer = self.peer()
        request = self.request(peer)
        self.assertEqual(peer.send(request)["parameters"], {"columns": 80, "rows": 24})
        with self.assertRaises(BackendError):
            peer.send(request)
        for bootstrap, parameters in ((True, None), (False, {"columns": True, "rows": 24}),
                                      (False, {"columns": 80, "rows": 0}), (False, {"columns": 80, "rows": 24, "command": "sh"})):
            peer = self.peer(bootstrap)
            with self.assertRaises(BackendError):
                peer.send(self.request(peer, parameters))
        peer = self.peer()
        with self.assertRaises(BackendError):
            peer.send({"version": 1, "id": 2, "operation": "terminal.open"})

    def test_revoked_owner_cannot_forward_terminal_input(self):
        peer = self.peer()
        peer.send(self.request(peer))
        peer.session.pty_stream = 7
        self.board.store.replace("owner.recover", 1, public_credential("replacement")[0])
        with self.assertRaises(BackendError):
            peer.send({"version": 1, "operation": "terminal.frame", "frame": "AQEAAAAHAAAAAAABYQ"})


class TerminalCommitTests(unittest.IsolatedAsyncioTestCase):
    async def test_revocation_between_prepare_and_commit_has_zero_submission(self):
        accepted = asyncio.Event()
        submitted = []
        valid = True
        async def helper(reader, writer):
            nonlocal valid
            await reader.readline()
            valid = False
            writer.write(b'{"ready":true}\n')
            await writer.drain()
            submitted.append(await reader.read())
            writer.close()
            accepted.set()
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = directory + "/pty.sock"
            server = await asyncio.start_unix_server(helper, path)
            async with server:
                def guard():
                    if not valid:
                        raise BackendError("owner_authorization_revoked")
                with self.assertRaises(BackendError):
                    await TerminalBridge.open(7, {"columns": 80, "rows": 24}, guard=guard, socket_path=path)
                await asyncio.wait_for(accepted.wait(), 2)
        self.assertEqual(submitted, [b""])
