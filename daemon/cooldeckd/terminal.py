"""Owner-gated recovery PTY transport; command bytes are never interpreted here."""
import asyncio
import struct

from .bus import BackendError
from .ownership import json_object

SOCKET = "/run/cooldeck/recovery-terminal.sock"
HEADER = struct.Struct("!BBIIH")
MAX_PAYLOAD = 1024
WINDOW = 8192
MAX_CREDIT = 65536
BUFFER = 16384
ERRORS = {"service_unavailable", "permission_denied", "backend_rejected", "outcome_unknown"}


def dimensions(parameters):
    if (type(parameters) is not dict or set(parameters) != {"columns", "rows"}
            or any(type(parameters[key]) is not int or not 1 <= parameters[key] <= 4096
                   for key in ("columns", "rows"))):
        raise ValueError("terminal_dimensions")
    return parameters["columns"], parameters["rows"]


def decode_frame(raw):
    if not HEADER.size < len(raw) <= HEADER.size + MAX_PAYLOAD:
        raise ValueError("terminal_frame_bounds")
    version, kind, stream, sequence, size = HEADER.unpack_from(raw)
    payload = raw[HEADER.size:]
    if version != 1 or stream == 0 or size != len(payload) or kind not in (1, 2, 3, 4, 5):
        raise ValueError("terminal_frame_header")
    if kind == 3 and (size != 4 or not 1 <= int.from_bytes(payload, "big") <= MAX_CREDIT):
        raise ValueError("terminal_credit")
    if kind == 4:
        if size != 4:
            raise ValueError("terminal_resize")
        columns, rows = struct.unpack("!HH", payload)
        dimensions({"columns": columns, "rows": rows})
    if kind == 5 and (size != 1 or payload[0] > 3):
        raise ValueError("terminal_close")
    return kind, stream, sequence, payload


def encode_frame(kind, stream, sequence, payload):
    if not 0 <= sequence <= 0xffffffff:
        raise ValueError("terminal_sequence_exhausted")
    raw = HEADER.pack(1, kind, stream, sequence, len(payload)) + payload
    decode_frame(raw)
    return raw


class TerminalBridge:
    def __init__(self, reader, writer, stream, guard):
        self.reader, self.writer, self.stream, self.guard = reader, writer, stream, guard
        self.next_input = self.next_output = 0
        self.closed = False

    @classmethod
    async def open(cls, stream, parameters, *, guard, socket_path=SOCKET):
        columns, rows = dimensions(parameters)
        writer = None
        committed = False
        try:
            async with asyncio.timeout(10):
                guard()
                reader, writer = await asyncio.open_unix_connection(socket_path, limit=BUFFER)
                guard()
                writer.write((f'{{"stream":{stream},"columns":{columns},"rows":{rows}}}\n').encode())
                await writer.drain()
                if await reader.readuntil(b"\n") != b'{"ready":true}\n':
                    raise ValueError("terminal_prepare")
                guard()
                committed = True
                writer.write(b'{"commit":true}\n')
                await writer.drain()
                if await reader.readuntil(b"\n") != b'{"opened":true}\n':
                    raise ValueError("terminal_open")
                guard()
                bridge = cls(reader, writer, stream, guard)
                writer = None
                return bridge
        except asyncio.CancelledError:
            raise
        except (OSError, TimeoutError, ValueError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError) as error:
            guard()
            code = "outcome_unknown" if committed else "permission_denied" if isinstance(error, PermissionError) else "service_unavailable"
            raise BackendError(code) from None
        finally:
            if writer is not None:
                writer.close()

    def send(self, raw):
        kind, stream, sequence, _ = decode_frame(raw)
        if self.closed or kind not in (1, 3, 4, 5) or stream != self.stream or sequence != self.next_input:
            raise BackendError("terminal_frame_rejected")
        if self.writer.transport.get_write_buffer_size() + len(raw) > BUFFER:
            raise BackendError("terminal_buffer_overflow")
        self.guard()
        self.writer.write(raw)
        self.next_input += 1

    async def receive(self):
        self.guard()
        header = await self.reader.readexactly(HEADER.size)
        size = HEADER.unpack(header)[4]
        if not 1 <= size <= MAX_PAYLOAD:
            raise BackendError("terminal_frame_rejected")
        raw = header + await self.reader.readexactly(size)
        kind, stream, sequence, _ = decode_frame(raw)
        self.guard()
        if self.closed or kind not in (2, 3, 5) or stream != self.stream or sequence != self.next_output:
            raise BackendError("terminal_frame_rejected")
        self.next_output += 1
        return raw, kind

    def close(self):
        self.closed = True
        self.writer.close()
