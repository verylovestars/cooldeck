"""Single-peer indicated TLS: ownership, provisioning and recovery operations."""
import asyncio
import signal
import time
import json
from contextlib import suppress
from dbus_next import DBusError, Message, MessageType, PropertyAccess
from dbus_next.service import ServiceInterface, dbus_property, method
from .bus import BackendError, SystemBus, plain
from .capabilities import probe
from .identity import load_identity
from .ownership import OwnerStore, b64
from .network import WIFI_OPERATIONS, NetworkManager, bound_wifi_response, safe_error, unavailable_observation
from .secure import SecureSession, server_context
from .tailscale import Tailscale
from .tailscale_login import login as tailscale_login, ERRORS as TAILSCALE_ERRORS
from .tailscale_install import install as tailscale_install, ERRORS as TAILSCALE_INSTALL_ERRORS
from .terminal import TerminalBridge, ERRORS as TERMINAL_ERRORS
from .usb_control import control as usb_control, ERRORS as USB_ERRORS
from .ssh_status import observe_ssh, owner_required as ssh_owner_required

ROOT = "/com/cooldeck"
SERVICE = ROOT + "/service0"
ADVERTISEMENT = "/com/cooldeck_advertisement"
SERVICE_UUID = "d47c0001-7d53-4b90-a0de-1c2b3e4f5061"
RX_UUID = "d47c0002-7d53-4b90-a0de-1c2b3e4f5061"
TX_UUID = "d47c0003-7d53-4b90-a0de-1c2b3e4f5061"


class GattService(ServiceInterface):
    def __init__(self):
        super().__init__("org.bluez.GattService1")

    @dbus_property(access=PropertyAccess.READ)
    def UUID(self) -> 's':
        return SERVICE_UUID

    @dbus_property(access=PropertyAccess.READ)
    def Primary(self) -> 'b':
        return True


class Advertisement(ServiceInterface):
    def __init__(self, app):
        super().__init__("org.bluez.LEAdvertisement1")
        self.app = app

    @dbus_property(access=PropertyAccess.READ)
    def Type(self) -> 's':
        return "peripheral"

    @dbus_property(access=PropertyAccess.READ)
    def ServiceUUIDs(self) -> 'as':
        return [SERVICE_UUID]

    @dbus_property(access=PropertyAccess.READ)
    def LocalName(self) -> 's':
        return "CoolDeck"

    @method()
    def Release(self):
        self.app.done.set()


class Characteristic(ServiceInterface):
    def __init__(self, app, outbound):
        super().__init__("org.bluez.GattCharacteristic1")
        self.app = app
        self.outbound = outbound
        self.value = b""

    @dbus_property(access=PropertyAccess.READ)
    def UUID(self) -> 's':
        return TX_UUID if self.outbound else RX_UUID

    @dbus_property(access=PropertyAccess.READ)
    def Service(self) -> 'o':
        return SERVICE

    @dbus_property(access=PropertyAccess.READ)
    def Flags(self) -> 'as':
        return ["indicate"] if self.outbound else ["write"]

    @dbus_property(access=PropertyAccess.READ)
    def Value(self) -> 'ay':
        return self.value

    @dbus_property(access=PropertyAccess.READ)
    def Notifying(self) -> 'b':
        return self.outbound and self.app.session is not None

    @method()
    async def StartNotify(self):
        if not self.outbound:
            raise DBusError("org.bluez.Error.NotSupported", "indications_required")
        await self.app.subscribe()

    @method()
    def StopNotify(self):
        if self.outbound:
            self.app.close("indications_stopped")

    @method()
    def Confirm(self):
        if self.outbound and self.app.pending_since is not None:
            self.app.pending_since = None
            self.app.last_activity = time.monotonic()
            self.app.flush()

    @method()
    def WriteValue(self, value: 'ay', options: 'a{sv}'):
        if self.outbound:
            raise DBusError("org.bluez.Error.NotPermitted", "rx_required")
        try:
            self.app.receive(bytes(value), plain(options))
        except BackendError as error:
            # Reject postcommit input without truncating the final success
            # indication; only its final Confirm (or link/timeout loss) closes.
            if not (self.app.session and self.app.session.committed and not self.app.store.poisoned):
                self.app.close()
            raise DBusError("org.bluez.Error.NotAuthorized", error.code) from None


class Peripheral:
    def __init__(self, bus, board_id, secret, adapter, store):
        self.bus, self.board_id, self.secret, self.adapter = bus, board_id, secret, adapter
        self.store = store
        self.session = None
        self.peer = None
        self.starting = False
        self.pending_since = None
        self.last_activity = self.started = 0
        self.chunk = 20  # ATT minimum MTU 23; increased only from BlueZ WriteValue MTU.
        self.status_task = None
        self.event_task = None
        self.event_sequence = 0
        self.observation_revision = 0
        self.wifi_operation = None
        self.done = asyncio.Event()
        self.tx = Characteristic(self, True)
        self.rx = Characteristic(self, False)
        self.owner = None
        self.pty_bridge = None
        self.pty_task = None
        self.finish_reason = None
        self.terminal_writable = asyncio.Event()

    async def subscribe(self):
        if self.session or self.starting:
            raise DBusError("org.bluez.Error.InProgress", "single_connection_required")
        self.starting = True
        try:
            self.store.ensure_healthy()
            objects = (await self.bus.call("org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects"))[0]
            peers = [path for path, interfaces in objects.items()
                     if path.startswith(self.adapter + "/") and interfaces.get("org.bluez.Device1", {}).get("Connected")]
            if len(peers) != 1:
                raise BackendError("single_connection_required")
            self.peer = peers[0]
            # A fresh context per connection also prevents in-process ticket cache reuse.
            self.session = SecureSession(server_context(self.board_id, self.secret, self.store), self.store)
            self.started = self.last_activity = time.monotonic()
            self.tx.emit_properties_changed({"Notifying": True})
        except BackendError as error:
            self.close()
            raise DBusError("org.bluez.Error.NotAuthorized", error.code) from None
        finally:
            self.starting = False

    def close(self, reason="session_closed"):
        if self.pty_bridge is not None:
            self.pty_bridge.close()
        self.pty_bridge = None
        if self.pty_task and self.pty_task is not asyncio.current_task():
            self.pty_task.cancel()
        self.pty_task = None
        self.finish_reason = None
        self.terminal_writable.set()
        if self.store.poisoned:
            self.done.set()
        if self.session is not None:
            print(json.dumps({"event": "ble_session_closed", "reason": reason,
                              "authenticated": self.session.authenticated}), flush=True)
        peer = self.peer
        self.session = None
        self.peer = None
        self.pending_since = None
        self.chunk = 20
        self.tx.value = b""
        if self.status_task and self.status_task is not asyncio.current_task():
            self.status_task.cancel()
        self.status_task = None
        if self.event_task and self.event_task is not asyncio.current_task():
            self.event_task.cancel()
        self.event_task = None
        self.event_sequence = 0
        self.observation_revision = 0
        self.wifi_operation = None
        self.tx.emit_properties_changed({"Notifying": False})
        if peer and self.bus.bus.connected:
            asyncio.create_task(self.disconnect_peer(peer))

    async def disconnect_peer(self, peer):
        try:
            await self.bus.call("org.bluez", peer, "org.bluez.Device1", "Disconnect")
        except BackendError:
            pass

    def receive(self, value, options):
        if self.session is None or options.get("device") != self.peer:
            raise BackendError("single_subscribed_connection_required")
        # BlueZ 5.85 omits type in server callbacks; RX advertises only "write".
        if options.get("type", "request") != "request" or options.get("offset", 0) != 0 or options.get("prepare-authorize", False):
            raise BackendError("write_with_response_required")
        mtu = options.get("mtu", 23)
        if type(mtu) is not int or mtu < 23:
            raise BackendError("invalid_mtu")
        self.chunk = min(180, mtu - 3)
        if not 1 <= len(value) <= self.chunk:
            raise BackendError("invalid_chunk_length")
        self.last_activity = time.monotonic()
        self.session.feed(value)
        self.flush()
        if self.session.authenticated and self.status_task is None:
            self.status_task = asyncio.create_task(self.respond(self.session))

    def flush(self):
        if self.session and self.pending_since is None and self.session.outgoing.pending:
            self.tx.value = self.session.outgoing.read(self.chunk)
            self.pending_since = time.monotonic()
            self.tx.emit_properties_changed({"Value": self.tx.value})
        if self.session and self.session.outgoing.pending <= 16384:
            self.terminal_writable.set()
        if (self.session and (self.session.committed or self.finish_reason)
                and not self.session.outgoing.pending and self.pending_since is None):
            self.close(self.finish_reason or "ownership_committed")

    def owner_authority(self, session):
        if self.session is not session or not session.authenticated or session.authorization != "owner" or session.terminal:
            raise BackendError("owner_authorization_revoked")
        session.check_authority()

    async def wifi_response(self, session, request):
        guard = lambda: self.owner_authority(session)
        guard()
        response = {"version": 1, "id": request["id"], "ok": True, "board_id": self.board_id,
                    "authorization": "owner", "operation": request["operation"]}
        parameters = request.pop("parameters")
        try:
            backend = NetworkManager(self.bus)
            if request["operation"] == "wifi.scan":
                operation = backend.scan(parameters["interface"], guard=guard)
                key = "scan"
            elif request["operation"] == "wifi.join":
                operation = backend.join(parameters["interface"], bytes.fromhex(parameters["ssid_hex"]),
                                         parameters["security"], parameters["password"], guard=guard)
                key = "join"
            elif request["operation"] == "wifi.saved":
                operation = backend.saved()
                key = "saved"
            else:
                operation = backend.forget(parameters["connection_uuid"], bytes.fromhex(parameters["ssid_hex"]), guard=guard)
                key = "forget"
            parameters.clear()
            response[key] = await operation
        except BackendError as error:
            guard()
            response.update(ok=False, error=safe_error(error.code))
        finally:
            parameters.clear()
        guard()
        return bound_wifi_response(response)

    async def observe_wifi(self, session):
        """One bounded observer; no queue and no NetworkManager mutation."""
        last_sent = None
        try:
            while self.session is session and not session.pty_opening and session.pty_stream is None:
                self.owner_authority(session)
                if not session.outgoing.pending and self.pending_since is None:
                    revision, context = self.observation_revision, self.wifi_operation
                    try:
                        async with asyncio.timeout(5):
                            observed = await NetworkManager(self.bus).observe(None)
                    except TimeoutError:
                        observed = unavailable_observation()
                    self.owner_authority(session)
                    if session.pty_opening or session.pty_stream is not None:
                        return
                    # A reply/effect boundary can overtake an asynchronous snapshot.
                    # Never move the baseline unless that snapshot actually enters TLS.
                    if (revision == self.observation_revision and not session.outgoing.pending
                            and self.pending_since is None and (revision, context, observed) != last_sent):
                        if self.event_sequence == 0xffffffff:
                            raise BackendError("event_sequence_exhausted")
                        sequence = self.event_sequence + 1
                        session.respond({"version": 1, "event": "wifi.update", "board_id": self.board_id,
                                         "authorization": "owner", "challenge": session.challenge,
                                         "epoch": session.owner_epoch, "sequence": sequence,
                                         "request_id": context[0] if context else None,
                                         "operation": context[1] if context else None,
                                         "phase": "running" if context else "observed", "wifi": observed})
                        self.event_sequence = sequence
                        last_sent = (revision, context, observed)
                        self.flush()
                await asyncio.sleep(1)
        except Exception as error:
            if self.session is session:
                self.close("wifi_events_" + type(error).__name__)
        finally:
            if self.session is session:
                self.event_task = None

    async def open_terminal(self, session, request):
        guard = lambda: self.owner_authority(session)
        guard()
        if self.event_task is not None:
            self.event_task.cancel()
            with suppress(asyncio.CancelledError):
                await self.event_task
        response = {"version": 1, "id": request["id"], "ok": True, "board_id": self.board_id,
                    "authorization": "owner", "operation": "terminal.open"}
        try:
            bridge = await TerminalBridge.open(request["id"], request["parameters"], guard=guard)
        except BackendError as error:
            guard()
            response.update(ok=False, error=error.code if error.code in TERMINAL_ERRORS else "backend_rejected")
            session.respond(response)
            self.finish_reason = "terminal_open_failed"
            self.flush()
            return
        self.pty_bridge = bridge
        session.pty_stream = request["id"]
        response["terminal"] = {"stream": request["id"], **request["parameters"]}
        session.respond(response)
        self.flush()
        self.pty_task = asyncio.create_task(self.pump_terminal(session, bridge))

    async def pump_terminal(self, session, bridge):
        try:
            while self.session is session:
                while session.outgoing.pending > 16384:
                    self.terminal_writable.clear()
                    await asyncio.wait_for(self.terminal_writable.wait(), 10)
                    self.owner_authority(session)
                raw, kind = await bridge.receive()
                self.owner_authority(session)
                session.respond({"version": 1, "event": "terminal.frame", "board_id": self.board_id,
                                 "authorization": "owner", "frame": b64(raw)})
                if kind == 2:
                    self.last_activity = time.monotonic()
                if kind == 5:
                    bridge.close()
                    self.finish_reason = "terminal_closed"
                self.flush()
                if kind == 5:
                    return
        except Exception:
            if self.session is session:
                self.close("terminal_interrupted")
        finally:
            bridge.close()

    async def respond(self, session):
        try:
            while self.session is session:
                request = session.request()
                if request is None:
                    return
                if request["operation"] == "terminal.open":
                    await self.open_terminal(session, request)
                    continue
                if request["operation"] == "terminal.frame":
                    if self.pty_bridge is None:
                        raise BackendError("terminal_not_open")
                    self.pty_bridge.send(request["frame"])
                    continue
                self.observation_revision += 1
                if request["operation"] in WIFI_OPERATIONS:
                    self.wifi_operation = (request["id"], request["operation"])
                    response = await self.wifi_response(session, request)
                    if self.session is not session:
                        return
                    self.wifi_operation = None
                    self.observation_revision += 1
                    session.respond(response)
                    self.flush()
                    continue
                if request["operation"] == "tailscale.login":
                    def guard():
                        if (self.session is not session or not session.authenticated
                                or session.authorization != "owner" or session.terminal):
                            raise BackendError("owner_authorization_revoked")
                        session.check_authority()
                    guard()
                    response = {"version": 1, "id": request["id"], "ok": True, "board_id": self.board_id,
                                "authorization": "owner", "operation": "tailscale.login"}
                    try:
                        response["login"] = await tailscale_login(guard=guard)
                    except BackendError as error:
                        guard()
                        response.update(ok=False, error=error.code if error.code in TAILSCALE_ERRORS else "backend_rejected")
                    guard()
                    session.respond(response)
                    self.flush()
                    continue
                if request["operation"] == "tailscale.install":
                    guard = lambda: self.owner_authority(session)
                    guard()
                    response = {"version": 1, "id": request["id"], "ok": True, "board_id": self.board_id,
                                "authorization": "owner", "operation": "tailscale.install"}
                    try:
                        response["install"] = await tailscale_install(guard=guard)
                    except BackendError as error:
                        guard()
                        response.update(ok=False, error=error.code if error.code in TAILSCALE_INSTALL_ERRORS else "backend_rejected")
                    guard()
                    session.respond(response)
                    self.flush()
                    continue
                if request["operation"] in {"usb.enable", "usb.status", "usb.disable"}:
                    guard = lambda: self.owner_authority(session)
                    guard()
                    response = {"version": 1, "id": request["id"], "ok": True, "board_id": self.board_id,
                                "authorization": "owner", "operation": request["operation"]}
                    try:
                        response["usb"] = await usb_control(self.board_id, request["operation"],
                                                            request["parameters"], guard=guard)
                    except BackendError as error:
                        guard()
                        response.update(ok=False, error=error.code if error.code in USB_ERRORS else "backend_rejected")
                    guard()
                    session.respond(response)
                    self.flush()
                    continue
                if request["operation"] in ("owner.enroll", "owner.recover"):
                    session.respond(session.bind_owner(request))
                    self.flush()
                    return
                capabilities = await probe(self.bus)
                try:
                    wifi = await NetworkManager(self.bus).status()
                except BackendError as error:
                    wifi = {"state": "unavailable", "reason": error.code}
                tailscale = await asyncio.to_thread(Tailscale().status)
                ssh = (
                    observe_ssh(tailscale, wifi)
                    if session.authorization == "owner"
                    else ssh_owner_required()
                )
                if self.session is not session:
                    return
                self.observation_revision += 1
                session.respond({"version": 1, "id": request["id"], "ok": True,
                                 "board_id": self.board_id, "authorization": session.authorization,
                                 "ownership": session.ownership_status(),
                                 "capabilities": capabilities, "wifi": wifi, "tailscale": tailscale,
                                 "ssh": ssh})
                self.flush()
                if session.authorization == "owner" and self.event_task is None:
                    self.event_task = asyncio.create_task(self.observe_wifi(session))
        except Exception as error:
            # Exception messages can contain status payloads; log only the category.
            if self.session is session:
                self.close("status_" + type(error).__name__)
        finally:
            if self.session is session:
                self.status_task = None

    def message(self, message):
        # Service decorators have no sender argument. Fence their dispatcher here
        # so another local D-Bus client cannot forge BlueZ device/Confirm calls.
        if message.message_type == MessageType.METHOD_CALL and message.path and (
                message.path.startswith(ROOT + "/") or message.path == ROOT or message.path == ADVERTISEMENT):
            if message.sender != self.owner:
                return Message.new_error(message, "org.freedesktop.DBus.Error.AccessDenied", "bluez_only")
        if message.message_type != MessageType.SIGNAL:
            return None
        if message.sender == "org.freedesktop.DBus" and message.member == "NameOwnerChanged" and message.body[0] == "org.bluez":
            self.close()
            self.done.set()
        if message.sender != self.owner:
            return None
        if message.interface == "org.freedesktop.DBus.Properties" and message.member == "PropertiesChanged":
            interface, changed, invalidated = plain(message.body)
            if interface == "org.bluez.Device1" and message.path == self.peer and "Connected" in invalidated:
                self.close("peer_connectivity_invalidated")
            if interface == "org.bluez.Device1" and "Connected" in changed:
                if message.path == self.peer and not changed["Connected"]:
                    self.close("peer_disconnected")
                elif message.path != self.peer and changed["Connected"]:
                    self.close("second_peer_connected")
            if message.path == self.adapter and interface == "org.bluez.Adapter1" and (changed.get("Powered") is False or "Powered" in invalidated):
                self.close()
                self.done.set()
        if message.interface == "org.freedesktop.DBus.ObjectManager" and message.member == "InterfacesRemoved":
            if message.body[0] in {self.peer, self.adapter}:
                self.close()
        return None

    async def watchdog(self):
        while not self.done.is_set():
            await asyncio.sleep(1)
            now = time.monotonic()
            if self.session:
                try:
                    self.session.check_authority()
                except BackendError:
                    self.close("owner_authorization_revoked")
                    continue
                if not self.session.authenticated and now - self.started > 30:
                    self.close("handshake_timeout")
                elif now - self.last_activity > 120:
                    self.close("idle_timeout")
                elif self.pending_since is not None and now - self.pending_since > 10:
                    self.close("indication_confirmation_timeout")


async def serve(identity_path, adapter, state_directory):
    board_id, secret = load_identity(identity_path)
    store = OwnerStore(state_directory, board_id)
    server_context(board_id, secret, store)  # Fail closed before registration/advertising.
    bus = await SystemBus().connect()
    app = Peripheral(bus, board_id, secret, adapter, store)
    timer = disconnected = stopped = None
    registered = advertised = False
    try:
        app.owner = (await bus.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetNameOwner", "s", ["org.bluez"]))[0]
        objects = (await bus.call("org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects"))[0]
        interfaces = objects.get(adapter, {})
        if not {"org.bluez.Adapter1", "org.bluez.GattManager1", "org.bluez.LEAdvertisingManager1"} <= interfaces.keys() or not interfaces["org.bluez.Adapter1"].get("Powered"):
            raise BackendError("ble_peripheral_unsupported")
        bus.bus.add_message_handler(app.message)
        for rule in ("type='signal',sender='org.bluez'", "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.bluez'"):
            await bus.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "s", [rule])
        bus.bus.export(SERVICE, GattService())
        bus.bus.export(SERVICE + "/rx", app.rx)
        bus.bus.export(SERVICE + "/tx", app.tx)
        bus.bus.export(ADVERTISEMENT, Advertisement(app))
        # dbus-next implements ObjectManager automatically over exported descendants.
        await bus.call("org.bluez", adapter, "org.bluez.GattManager1", "RegisterApplication", "oa{sv}", [ROOT, {}])
        registered = True
        await bus.call("org.bluez", adapter, "org.bluez.LEAdvertisingManager1", "RegisterAdvertisement", "oa{sv}", [ADVERTISEMENT, {}])
        advertised = True
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, app.done.set)
        timer = asyncio.create_task(app.watchdog())
        disconnected = asyncio.create_task(bus.bus.wait_for_disconnect())
        stopped = asyncio.create_task(app.done.wait())
        await asyncio.wait((disconnected, stopped), return_when=asyncio.FIRST_COMPLETED)
        store.ensure_healthy()
        return {"stopped": True}
    finally:
        app.close()
        for task in (timer, disconnected, stopped):
            if task:
                task.cancel()
        for flag, interface, member, path in (
                (advertised, "org.bluez.LEAdvertisingManager1", "UnregisterAdvertisement", ADVERTISEMENT),
                (registered, "org.bluez.GattManager1", "UnregisterApplication", ROOT)):
            if flag and bus.bus.connected:
                try:
                    await bus.call("org.bluez", adapter, interface, member, "o", [path])
                except BackendError:
                    pass
        bus.close()
