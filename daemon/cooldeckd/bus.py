"""Bounded system D-Bus client; backend errors never contain bus payloads."""
import asyncio


class BackendError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def plain(value):
    if hasattr(value, "signature") and hasattr(value, "value"):
        return plain(value.value)
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    return value


class SystemBus:
    def __init__(self):
        self.bus = None

    async def connect(self):
        try:
            from dbus_next import BusType
            from dbus_next.aio import MessageBus
        except ImportError:
            raise BackendError("dependency_missing") from None
        try:
            self.bus = await asyncio.wait_for(MessageBus(bus_type=BusType.SYSTEM).connect(), 5)
        except PermissionError:
            raise BackendError("permission_denied") from None
        except (OSError, asyncio.TimeoutError):
            raise BackendError("service_unavailable") from None
        return self

    def close(self):
        if self.bus:
            self.bus.disconnect()

    def variant(self, signature, value):
        from dbus_next import Variant
        return Variant(signature, value)

    async def call(self, destination, path, interface, member, signature="", body=None, *, before_send=None):
        from dbus_next import Message, MessageFlag, MessageType
        try:
            message = Message(destination=destination, path=path, interface=interface, member=member,
                              signature=signature, body=body or [], flags=MessageFlag.NO_AUTOSTART)
            # No wait_for child-task scheduling gap between authorization and enqueue.
            async with asyncio.timeout(10):
                if before_send is not None:
                    before_send()
                reply = await self.bus.call(message)
        except asyncio.TimeoutError:
            raise BackendError("timeout") from None
        except (OSError, EOFError):
            raise BackendError("service_unavailable") from None
        if reply.message_type == MessageType.ERROR:
            name = reply.error_name or ""
            if name.endswith(("AccessDenied", "NotAuthorized", "PermissionDenied")):
                code = "permission_denied"
            elif name.endswith(("ServiceUnknown", "NameHasNoOwner", "Disconnected")):
                code = "service_unavailable"
            elif name.endswith(("UnknownObject", "UnknownConnection")):
                code = "not_found"
            else:
                code = "backend_rejected"
            raise BackendError(code)
        return plain(reply.body)

    async def props(self, destination, path, interface):
        return (await self.call(destination, path, "org.freedesktop.DBus.Properties", "GetAll", "s", [interface]))[0]

    async def owner(self, name):
        return (await self.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner", "s", [name]))[0]
