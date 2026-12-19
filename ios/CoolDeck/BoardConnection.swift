import CoreBluetooth
import Foundation
import SwiftUI
import OSLog
import Combine

extension OwnerCredential {
    func tailscaleInstallRequest(boardID: String, challenge: String, requestID: Int) throws -> Data {
        try ownerSignedRequest(boardID: boardID, challenge: challenge, requestID: requestID,
                               operation: "tailscale.install", parameters: [:])
    }
    func usbRecoveryRequest(boardID: String, challenge: String, requestID: Int,
                            action: USBRecoveryAction, controller: String,
                            externalPowerConfirmed: Bool = false) throws -> Data {
        guard !controller.isEmpty, controller.utf8.count <= 128 else {
            throw AuthenticatedStatus.Invalid.response
        }
        var parameters: [String: Any] = ["controller": controller]
        if action == .enable {
            guard externalPowerConfirmed else { throw AuthenticatedStatus.Invalid.response }
            parameters["external_power_confirmed"] = true
        }
        return try ownerSignedRequest(boardID: boardID, challenge: challenge, requestID: requestID,
                                      operation: action.rawValue, parameters: parameters)
    }
    private func ownerSignedRequest(boardID: String, challenge: String, requestID: Int,
                                    operation: String, parameters: [String: Any]) throws -> Data {
        guard (1...Int(Int32.max)).contains(epoch), (1...Int(UInt32.max)).contains(requestID),
              boardID.utf8.count == 32,
              boardID.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              try Data.canonicalBase64URL(challenge, maximum: 32).count == 32 else {
            throw AuthenticatedStatus.Invalid.response
        }
        let header = try JSONSerialization.data(withJSONObject: [
            "alg": "ES256", "typ": "cooldeck-owner-request+jws"
        ], options: [.sortedKeys])
        let payload = try JSONSerialization.data(withJSONObject: [
            "version": 1, "board_id": boardID, "operation": operation,
            "challenge": challenge, "epoch": epoch, "request_id": requestID,
            "certificate_sha256": fingerprint, "parameters": parameters
        ], options: [.sortedKeys])
        let signingInput = "\(header.base64URL).\(payload.base64URL)"
        let message = Data(signingInput.utf8)
        var signature = [UInt8](repeating: 0, count: 64)
        let signed = privateKey.withUnsafeBytes { key in
            message.withUnsafeBytes { bytes in
                cd_identity_sign(key.bindMemory(to: UInt8.self).baseAddress, key.count,
                                 bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, &signature)
            }
        }
        guard signed == 1 else { throw AuthenticatedStatus.Invalid.response }
        var request = try JSONSerialization.data(withJSONObject: [
            "version": 1, "id": requestID, "operation": operation,
            "proof": "\(signingInput).\(Data(signature).base64URL)"
        ], options: [.sortedKeys])
        request.append(10)
        guard request.count <= 4096 else { throw AuthenticatedStatus.Invalid.response }
        return request
    }
}
@MainActor
final class BoardConnection: NSObject, ObservableObject, @MainActor CBCentralManagerDelegate, @MainActor CBPeripheralDelegate {
    enum State: Equatable {
        case disconnected, discovering, connecting, authenticating, connected, ownerConnected, failed(String)
        var label: String {
            switch self {
            case .disconnected: return "Not connected"
            case .discovering: return "Looking for nearby boards…"
            case .connecting: return "Connecting…"
            case .authenticating: return "Authenticating secure connection…"
            case .connected: return "Connected · Bootstrap read-only"
            case .ownerConnected: return "Connected · Verified owner"
            case .failed(let message): return message
            }
        }
    }
    @Published private(set) var state: State = .disconnected {
        didSet { if state != oldValue { record(state.label) } }
    }
    struct LogEntry: Identifiable {
        let id = UUID()
        let timestamp = Date()
        let message: String
    }
    @Published private(set) var logs: [LogEntry] = []
    private let logger = Logger(subsystem: "app.cooldeck.iphone", category: "Connection")

    var logText: String {
        logs.map { "\($0.timestamp.ISO8601Format()) \($0.message)" }.joined(separator: "\n")
    }
    func clearLogs() { logs.removeAll() }

    // Only app-authored stages and numeric error codes enter this bounded history.
    // Never record credentials, identifiers, payloads or localized backend errors.
    private func record(_ message: String) {
        if logs.count == 200 { logs.removeFirst() }
        logs.append(LogEntry(message: message))
        logger.info("\(message, privacy: .public)")
    }
    private func recordError(_ error: Error?, operation: String) {
        guard let error else { return }
        let value = error as NSError
        let category = value.domain == CBErrorDomain ? "Bluetooth" :
            value.domain == CBATTErrorDomain ? "ATT" : "Other"
        record("\(operation): \(category) error \(value.code)")
    }
    @Published private(set) var status: AuthenticatedStatus?
    @Published private(set) var refreshing = false
    @Published private(set) var ownerFailure = false
    @Published private(set) var changingOwner = false
    let wifi = WiFiManagement()
    private var wifiChanges: AnyCancellable?
    let tailscale = TailscaleManagement()
    private var tailscaleChanges: AnyCancellable?
    private var tailscaleDeadline: TimeInterval?
    let terminal = TerminalManagement()
    private var terminalChanges: AnyCancellable?
    let usb = USBRecoveryManagement()
    private var usbChanges: AnyCancellable?

    override init() {
        super.init()
        wifiChanges = wifi.objectWillChange.sink { [weak self] in self?.objectWillChange.send() }
        tailscaleChanges = tailscale.objectWillChange.sink { [weak self] in self?.objectWillChange.send() }
        terminalChanges = terminal.objectWillChange.sink { [weak self] in self?.objectWillChange.send() }
        usbChanges = usb.objectWillChange.sink { [weak self] in self?.objectWillChange.send() }
        terminal.sendFrame = { [weak self] in self?.sendTerminalFrame($0) ?? false }
        terminal.interrupted = { [weak self] in self?.disconnect() }
    }
    var operationBusy: Bool { refreshing || changingOwner || wifi.busy || tailscale.busy || terminal.busy || usb.busy }

    private var ownerContext: OwnerSessionContext? {
        guard state == .ownerConnected, mode == .owner, let owner, let status,
              status.ownership.epoch == owner.epoch, status.ownership.owner_fingerprint == owner.fingerprint else { return nil }
        return .init(session: wifi.session, boardID: boardID, epoch: owner.epoch,
                     fingerprint: owner.fingerprint, challenge: status.ownership.challenge)
    }

    func confirmTailscale(_ confirmation: OwnerSessionContext) {
        guard !operationBusy, ownerContext == confirmation, let owner, let tls,
              requestID < Int(UInt32.max) else {
            tailscale.cancelConfirmation()
            tailscale.cancelInstallConfirmation()
            return
        }
        do {
            let nextID = requestID + 1
            let installing = tailscale.installConfirmation == confirmation
            let request: Data
            if installing {
                request = try owner.tailscaleInstallRequest(boardID: boardID,
                                                           challenge: confirmation.challenge,
                                                           requestID: nextID)
                _ = try tailscale.beginInstall(requestID: nextID, confirmed: confirmation)
            } else {
                request = try owner.tailscaleRequest(boardID: boardID,
                                                    challenge: confirmation.challenge,
                                                    requestID: nextID)
                _ = try tailscale.begin(requestID: nextID, confirmed: confirmation)
            }
            requestID = nextID
            let seconds: TimeInterval = installing ? 110 : 90
            tailscaleDeadline = ProcessInfo.processInfo.systemUptime + seconds
            deadline = Date().addingTimeInterval(seconds)
            guard request.withUnsafeBytes({
                cd_tls_write(tls, $0.bindMemory(to: UInt8.self).baseAddress, $0.count)
            }) == 1 else {
                fail(installing
                     ? "Installation outcome unknown. Reconnect and refresh owner status."
                     : "Login request interrupted. Reconnect and refresh owner status.")
                return
            }
            record(installing ? "Encrypted Tailscale install request sent" : "Encrypted Tailscale login request sent")
            drainTLS()
        } catch {
            tailscale.cancelConfirmation()
            tailscale.cancelInstallConfirmation()
        }
    }

    func enableUSB(_ controller: String) { sendUSB(.enable, controller: controller, externalPowerConfirmed: true) }
    func checkUSB(_ controller: String) { sendUSB(.status, controller: controller) }
    func disableUSB(_ controller: String) { sendUSB(.disable, controller: controller) }

    private func sendUSB(_ action: USBRecoveryAction, controller: String,
                         externalPowerConfirmed: Bool = false) {
        guard !operationBusy, ownerContext != nil, let owner, let tls,
              requestID < Int(UInt32.max) else { usb.cancelConfirmation(); return }
        do {
            let nextID = requestID + 1
            let pending = try usb.begin(action, requestID: nextID, controller: controller,
                                        externalPowerConfirmed: externalPowerConfirmed)
            let request = try owner.usbRecoveryRequest(boardID: boardID,
                                                       challenge: pending.context.challenge,
                                                       requestID: nextID, action: action,
                                                       controller: controller,
                                                       externalPowerConfirmed: externalPowerConfirmed)
            requestID = nextID
            deadline = Date().addingTimeInterval(30)
            guard request.withUnsafeBytes({
                cd_tls_write(tls, $0.bindMemory(to: UInt8.self).baseAddress, $0.count)
            }) == 1 else {
                fail("USB recovery outcome unknown. Reconnect and check status.")
                return
            }
            record("Encrypted USB recovery operation sent")
            drainTLS()
        } catch {
            usb.cancelConfirmation()
        }
    }

    func tailscaleBrowserURL() -> URL? {
        guard !operationBusy, let context = ownerContext else { return nil }
        return tailscale.browserURL(context: context)
    }

    func confirmTerminal(_ confirmation: OwnerSessionContext) {
        guard !operationBusy, ownerContext == confirmation, let owner, let tls,
              requestID < Int(UInt32.max) else { terminal.cancelConfirmation(); return }
        do {
            let request = try owner.terminalRequest(boardID: boardID, challenge: confirmation.challenge,
                                                    requestID: requestID + 1, columns: terminal.columns, rows: terminal.rows)
            let pending = try terminal.begin(requestID: requestID + 1, confirmed: confirmation)
            requestID = pending.requestID
            deadline = Date().addingTimeInterval(15)
            guard request.withUnsafeBytes({ cd_tls_write(tls, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }) == 1
            else { fail("Recovery terminal interrupted. Reconnect explicitly."); return }
            drainTLS()
        } catch { terminal.cancelConfirmation() }
    }

    private func sendTerminalFrame(_ frame: Data) -> Bool {
        guard terminal.active, terminal.context == ownerContext, let tls else { return false }
        do {
            var request = try JSONSerialization.data(withJSONObject: [
                "version": 1, "operation": "terminal.frame", "frame": frame.base64URL
            ], options: [.sortedKeys])
            request.append(10)
            guard request.count <= 2048,
                  request.withUnsafeBytes({ cd_tls_write(tls, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }) == 1
            else { return false }
            deadline = Date().addingTimeInterval(120)
            drainTLS()
            return self.tls != nil
        } catch { return false }
    }

    func scanWiFi() { sendWiFi(action: .scan(wifi.interface)) }
    func loadSavedWiFi() { sendWiFi(action: .saved) }
    func confirmWiFi(_ confirmation: WiFiManagement.Confirmation) { sendWiFi(action: confirmation.action, confirmation: confirmation) }

    private func sendWiFi(action: WiFiAction, confirmation: WiFiManagement.Confirmation? = nil) {
        guard state == .ownerConnected, mode == .owner, !operationBusy,
              let owner, let status, let tls, requestID < Int(UInt32.max),
              status.ownership.epoch == owner.epoch,
              status.ownership.owner_fingerprint == owner.fingerprint else { wifi.clearSecrets(); return }
        do {
            let pending = try wifi.begin(requestID: requestID + 1, action: action, confirmed: confirmation)
            let request: Data
            do { request = try owner.wifiRequest(boardID: boardID, challenge: status.ownership.challenge,
                                               pending: pending, password: wifi.password) }
            catch { wifi.notSent(); return }
            wifi.clearSecrets()
            requestID = pending.requestID
            deadline = Date().addingTimeInterval(110)
            wifiDeadline = ProcessInfo.processInfo.systemUptime + 110
            guard request.withUnsafeBytes({ cd_tls_write(tls, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }) == 1
            else { fail("Wi-Fi request interrupted. Reconnect and refresh owner status."); return }
            record("Encrypted Wi-Fi operation sent")
            drainTLS()
        } catch { wifi.clearSecrets() }
    }
    private var mode: AuthenticatedStatus.TransportMode = .bootstrap
    private var owner: OwnerCredential?
    private weak var registry: DeviceRegistry?
    private var device: KnownDevice?
    private var ownershipAction: String?
    private var ownershipAcknowledged = false
    var connected: Bool { state == .connected || state == .ownerConnected }
    private static let service = CBUUID(string: "d47c0001-7d53-4b90-a0de-1c2b3e4f5061")
    private static let rx = CBUUID(string: "d47c0002-7d53-4b90-a0de-1c2b3e4f5061")
    private static let tx = CBUUID(string: "d47c0003-7d53-4b90-a0de-1c2b3e4f5061")
    private var central: CBCentralManager?
    private var peripheral: CBPeripheral?
    private var receive: CBCharacteristic?
    private var transmit: CBCharacteristic?
    private var tls: OpaquePointer?
    private var boardID = ""
    private var outbound = Data()
    private var incomingFrames = AuthenticatedFrames()
    private var eventSequence = 0
    private var writePending = false
    private var requestID = 0
    private var authenticated = false
    private var deadline: Date?
    private var writeDeadline: Date?
    private var wifiDeadline: TimeInterval?
    private var timer: Timer?

    var active: Bool {
        switch state {
        case .disconnected, .failed: return false
        default: return true
        }
    }

    func connect(device: KnownDevice, registry: DeviceRegistry, recoveryQR: Bool = false) {
        disconnect()
        registry.beginObservation(for: device)
        self.registry = registry; self.device = device
        ownerFailure = false
        record("Connection attempt started")
        do {
            owner = try registry.ownerCredential(for: device)
            mode = !recoveryQR && owner != nil ? .owner : .bootstrap
            if mode == .owner {
                tls = owner?.createTLS()
                record("Owner certificate connection selected; QR authentication disabled")
            } else {
                let secret = try registry.connectionCredential(for: device)
                let identity = Array(device.id.utf8)
                tls = identity.withUnsafeBufferPointer { identity in
                    secret.withUnsafeBytes { key in
                        cd_tls_create(identity.baseAddress, identity.count, key.bindMemory(to: UInt8.self).baseAddress, key.count)
                    }
                }
                record(recoveryQR ? "Explicit recovery QR connection selected" : "Bootstrap read-only connection selected")
            }
            guard tls != nil else { fail("Secure connection could not start."); return }
        } catch { fail("Unlock this iPhone to read the saved credential."); return }
        boardID = device.id
        state = .discovering
        deadline = Date().addingTimeInterval(30)
        let timer = Timer(timeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.checkDeadline() }
        }
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
        central = CBCentralManager(delegate: self, queue: .main)
    }

    func disconnect() {
        if let device { registry?.endObservation(for: device) }
        wifi.disconnect()
        tailscale.disconnect()
        terminal.disconnect()
        usb.disconnect()
        tailscaleDeadline = nil
        wifiDeadline = nil
        timer?.invalidate(); timer = nil
        central?.stopScan()
        if let peripheral { central?.cancelPeripheralConnection(peripheral); peripheral.delegate = nil }
        central?.delegate = nil
        central = nil; peripheral = nil; receive = nil; transmit = nil
        if let tls { cd_tls_free(tls) }
        tls = nil; authenticated = false; writePending = false
        outbound.removeAll(); incomingFrames = AuthenticatedFrames(); eventSequence = 0
        boardID = ""; requestID = 0; refreshing = false; status = nil
        owner = nil; changingOwner = false; ownershipAction = nil
        ownershipAcknowledged = false
        deadline = nil; writeDeadline = nil; state = .disconnected
    }

    private func fail(_ message: String) {
        let wasOwner = mode == .owner && state != .ownerConnected
        disconnect()
        ownerFailure = wasOwner
        state = .failed(message)
    }
    private func checkDeadline() {
        if let tailscaleDeadline, ProcessInfo.processInfo.systemUptime >= tailscaleDeadline {
            fail(tailscale.installPending != nil
                 ? "Installation outcome unknown. Reconnect and refresh owner status."
                 : "Login outcome unknown. Reconnect and refresh owner status.")
            return
        }
        if let wifiDeadline, ProcessInfo.processInfo.systemUptime >= wifiDeadline {
            fail("Wi-Fi operation timed out. Reconnect and refresh owner status.")
            return
        }
        if ownershipAcknowledged, let deadline, Date() >= deadline {
            reconnectPendingOwner()
            return
        }
        if let writeDeadline, Date() >= writeDeadline { fail("Bluetooth write timed out. Move closer and reconnect.") }
        else if let deadline, Date() >= deadline { fail("Connection timed out. Check board power and reconnect.") }
    }

    func refresh() {
        guard authenticated, !operationBusy, let tls, requestID < Int(UInt32.max) else { return }
        wifi.clearSecrets()
        requestID += 1
        let request = Data("{\"version\":1,\"id\":\(requestID),\"operation\":\"status\"}\n".utf8)
        let result = request.withUnsafeBytes { cd_tls_write(tls, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
        guard result == 1 else { fail("Secure status request failed. Reconnect to try again."); return }
        refreshing = true
        record("Encrypted status request \(requestID) sent")
        deadline = Date().addingTimeInterval(30)
        drainTLS()
    }

    func changeOwnership() {
        guard mode == .bootstrap, state == .connected, !operationBusy,
              let status, let registry, let device, let tls,
              status.ownership.epoch < Int(Int32.max), requestID < Int(UInt32.max) else { return }
        do {
            let pin = try status.ownership.boardPin
            try registry.checkPin(pin, for: device)
            let action = status.ownership.state == "unclaimed" ? "owner.enroll" : "owner.recover"
            let proposed: OwnerCredential
            if registry.hasPending(device), let pending = try registry.ownerCredential(for: device) {
                // A lost reply may already have committed this key. Never advance its
                // saved epoch by attempting a same-certificate recovery.
                if status.ownership.owner_fingerprint == pending.fingerprint {
                    reconnectPendingOwner()
                    return
                }
                // Explicit confirmation retries the same key, never silently regenerates it.
                proposed = OwnerCredential(privateKey: pending.privateKey, certificate: pending.certificate,
                                           boardPin: pending.boardPin, epoch: status.ownership.epoch + 1)
            } else {
                proposed = try OwnerCredential.generate(pin: pin, epoch: status.ownership.epoch + 1)
            }
            let nextID = requestID + 1
            let request = try proposed.request(boardID: boardID, action: action, challenge: status.ownership.challenge,
                                              currentEpoch: status.ownership.epoch, requestID: nextID)
            try registry.stage(proposed, for: device, observed: status)
            // No request bytes enter TLS/BLE before the atomic Keychain write succeeds.
            changingOwner = true; ownershipAction = action; owner = proposed; requestID = nextID
            guard request.withUnsafeBytes({ cd_tls_write(tls, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }) == 1
            else { fail("Ownership request interrupted. The pending key is saved; verify it before recovery."); return }
            record("Staged ownership request sent; fresh owner verification required")
            deadline = Date().addingTimeInterval(30)
            drainTLS()
        } catch {
            record("Ownership request not sent; secure staging or proof validation failed")
            fail("Ownership was not requested. Unlock this iPhone and retry; saved identities were retained.")
        }
    }

    private func acceptOwnershipReply(_ bytes: Data) throws {
        struct Reply: Decodable {
            let version: Int; let id: Int; let ok: Bool; let board_id: String
            let authorization: String; let operation: String; let epoch: Int; let owner_fingerprint: String
        }
        try StrictJSON.validate(bytes)
        let reply = try JSONDecoder().decode(Reply.self, from: bytes)
        guard let owner, reply.version == 1, reply.id == requestID, reply.ok,
              reply.board_id == boardID, reply.authorization == "bootstrap-read-only",
              reply.operation == ownershipAction, reply.epoch == owner.epoch, reply.owner_fingerprint == owner.fingerprint,
              device != nil, registry != nil else { throw AuthenticatedStatus.Invalid.response }
        record("Ownership acknowledgment received; awaiting board close before owner verification")
        ownershipAcknowledged = true
        deadline = Date().addingTimeInterval(10)
    }

    private func reconnectPendingOwner() {
        guard let device, let registry else { fail("Reconnect to verify the saved pending key."); return }
        connect(device: device, registry: registry)
    }

    private func pumpTLS() {
        guard let tls else { return }
        if !authenticated {
            let result = cd_tls_handshake(tls)
            guard result >= 0 else { fail("Board authentication failed. Check the board and saved QR."); return }
            if result == 1 { authenticated = true; record("TLS 1.3 board authentication succeeded"); refresh() }
        }
        guard self.tls != nil else { return }
        drainTLS()
        guard authenticated, self.tls != nil else { return }
        var buffer = [UInt8](repeating: 0, count: 4096)
        while self.tls != nil {
            let count = Int(cd_tls_read(tls, &buffer, buffer.count))
            guard count >= 0 else {
                if ownershipAcknowledged { reconnectPendingOwner() }
                else { fail("Secure connection closed. Reconnect to verify any saved pending key.") }
                return
            }
            if count == 0 { break }
            do {
                let frames = try incomingFrames.append(buffer.prefix(count), maximum: refreshing || changingOwner ? 32768 : 16384)
                for (index, response) in frames.enumerated() {
                    if terminal.active {
                        guard terminal.context == ownerContext else { throw AuthenticatedStatus.Invalid.response }
                        let closed = try terminal.receiveFrame(response)
                        if closed { disconnect(); return }
                        if self.tls == nil { return }
                        deadline = Date().addingTimeInterval(120)
                        continue
                    }
                    if let event = try WiFiEvent.parseIfPresent(response, boardID: boardID, mode: mode,
                                                               challenge: status?.ownership.challenge, epoch: status?.ownership.epoch,
                                                               previousSequence: eventSequence, pending: wifi.pending) {
                        eventSequence = event.sequence
                        wifi.receive(event)
                        if !operationBusy { deadline = Date().addingTimeInterval(120) }
                        continue
                    }
                    guard !ownershipAcknowledged, refreshing || changingOwner || wifi.busy || tailscale.busy || usb.busy || terminal.pending != nil else {
                        throw AuthenticatedStatus.Invalid.response
                    }
                    if let pending = terminal.pending {
                        guard ownerContext == pending.context else { throw AuthenticatedStatus.Invalid.response }
                        try terminal.receiveOpen(response, for: pending)
                        if !terminal.active { disconnect(); return }
                        deadline = Date().addingTimeInterval(120)
                        continue
                    }
                    if let pending = usb.pending {
                        guard ownerContext == pending.context else { throw AuthenticatedStatus.Invalid.response }
                        try usb.receive(response, for: pending)
                        deadline = Date().addingTimeInterval(120)
                        continue
                    }
                    if let pending = tailscale.installPending {
                        guard ownerContext == pending.context else { throw AuthenticatedStatus.Invalid.response }
                        try tailscale.receiveInstall(response, for: pending)
                        tailscaleDeadline = nil
                        deadline = Date().addingTimeInterval(120)
                        continue
                    }
                    if let pending = tailscale.pending {
                        guard ownerContext == pending.context else { throw AuthenticatedStatus.Invalid.response }
                        try tailscale.receive(response, for: pending)
                        tailscaleDeadline = nil
                        deadline = Date().addingTimeInterval(120)
                        continue
                    }
                    if let pending = wifi.pending {
                        let reply = try WiFiReply.parse(response, boardID: boardID, mode: mode, pending: pending)
                        try wifi.receive(reply, for: pending)
                        wifiDeadline = nil
                        deadline = Date().addingTimeInterval(120)
                        continue
                    }
                    if changingOwner {
                        guard index == frames.count - 1, incomingFrames.isEmpty else { throw AuthenticatedStatus.Invalid.response }
                        try acceptOwnershipReply(response)
                        return
                    }
                    let observed = try AuthenticatedStatus.parse(response, boardID: boardID, requestID: requestID, mode: mode)
                    guard let registry, let device else { throw AuthenticatedStatus.Invalid.response }
                    let pin = try observed.ownership.boardPin
                    guard pin.withUnsafeBytes({ cd_certificate_validate($0.bindMemory(to: UInt8.self).baseAddress, $0.count, 1) }) == 1
                    else { throw AuthenticatedStatus.Invalid.response }
                    try registry.checkPin(pin, for: device)
                    if mode == .owner {
                        guard let owner else { throw AuthenticatedStatus.Invalid.response }
                        try registry.confirm(owner, status: observed, for: device)
                    }
                    try registry.recordObservation(observed, for: device, bleIdentifier: peripheral?.identifier)
                    wifi.observe(observed.wifi, owner: mode == .owner,
                                 capability: observed.capabilities.capabilities["network_manager"]?.status == "available")
                    status = observed
                    refreshing = false; state = mode == .owner ? .ownerConnected : .connected
                    tailscale.observe(context: ownerContext, state: observed.tailscale.state)
                    terminal.observe(context: ownerContext)
                    usb.observe(context: ownerContext,
                                capability: observed.capabilities.capabilities["usb_recovery"],
                                controllers: observed.capabilities.controllers)
                    deadline = Date().addingTimeInterval(120)
                }
            } catch {
                let category: String
                switch error {
                case DecodingError.typeMismatch: category = "field type mismatch"
                case DecodingError.keyNotFound: category = "required field missing"
                case DecodingError.valueNotFound: category = "required value missing"
                case DecodingError.dataCorrupted: category = "invalid field data"
                default: category = "invalid JSON or response identity"
                }
                record("Authenticated frame rejected: \(category)")
                fail("Board identity or response did not match."); return
            }
        }
        drainTLS()
    }

    private func drainTLS() {
        guard let tls else { return }
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = Int(cd_tls_drain(tls, &buffer, buffer.count))
            guard count >= 0 else { fail("Secure transport failed."); return }
            if count == 0 { break }
            guard outbound.count + count <= 65536 else { fail("Bluetooth transport exceeded its safe buffer limit."); return }
            outbound.append(contentsOf: buffer.prefix(count))
        }
        writeNext()
    }

    private func writeNext() {
        guard !writePending, !outbound.isEmpty, let peripheral, let receive else { return }
        let size = min(180, peripheral.maximumWriteValueLength(for: .withResponse), outbound.count)
        guard size > 0 else { fail("Bluetooth transport cannot write to this board."); return }
        let chunk = Data(outbound.prefix(size))
        outbound.removeFirst(size)
        writePending = true; writeDeadline = Date().addingTimeInterval(10)
        peripheral.writeValue(chunk, for: receive, type: .withResponse)
    }

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        guard central === self.central else { return }
        record("Bluetooth state \(central.state.rawValue)")
        switch central.state {
        case .poweredOn:
            central.scanForPeripherals(withServices: [Self.service], options: [CBCentralManagerScanOptionAllowDuplicatesKey: false])
        case .unknown, .resetting: break
        case .unauthorized: fail("Allow Bluetooth access in Settings to connect.")
        case .poweredOff: fail("Turn on Bluetooth to connect.")
        default: fail("Bluetooth is unavailable on this device.")
        }
    }

    func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                        advertisementData: [String: Any], rssi RSSI: NSNumber) {
        guard central === self.central, self.peripheral == nil else { return }
        // Names and addresses are not authentication evidence. A wrong candidate fails closed.
        central.stopScan(); self.peripheral = peripheral; peripheral.delegate = self
        state = .connecting
        central.connect(peripheral)
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        guard peripheral === self.peripheral else { return }
        record("Bluetooth connected; discovering service")
        peripheral.discoverServices([Self.service])
    }
    func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        guard peripheral === self.peripheral else { return }
        recordError(error, operation: "Connect")
        fail("Could not connect. Move closer to the board and try again.")
    }
    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        guard peripheral === self.peripheral else { return }
        recordError(error, operation: "Disconnect")
        if ownershipAcknowledged { reconnectPendingOwner(); return }
        fail("Board disconnected. Reconnect to refresh status.")
    }
    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard peripheral === self.peripheral else { return }
        recordError(error, operation: "Service discovery")
        guard error == nil, let service = peripheral.services?.first(where: { $0.uuid == Self.service }) else {
            fail("Board does not expose the supported service."); return
        }
        peripheral.discoverCharacteristics([Self.rx, Self.tx], for: service)
    }
    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        guard peripheral === self.peripheral else { return }
        recordError(error, operation: "Characteristic discovery")
        guard error == nil,
              let rx = service.characteristics?.first(where: { $0.uuid == Self.rx }), rx.properties.contains(.write),
              let tx = service.characteristics?.first(where: { $0.uuid == Self.tx }), tx.properties.contains(.indicate) else {
            fail("Board does not support reliable secure Bluetooth transport."); return
        }
        receive = rx; transmit = tx
        record("Secure service found; subscribing to indications")
        peripheral.setNotifyValue(true, for: tx)
    }
    func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        guard peripheral === self.peripheral, characteristic === transmit else { return }
        recordError(error, operation: "Subscribe")
        guard error == nil, characteristic.isNotifying else { fail("Could not subscribe to the secure board stream."); return }
        state = .authenticating
        deadline = Date().addingTimeInterval(30)
        pumpTLS()
    }
    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard peripheral === self.peripheral, characteristic === transmit, let tls else { return }
        recordError(error, operation: "Receive")
        guard error == nil, let bytes = characteristic.value, !bytes.isEmpty, bytes.count <= 180 else {
            fail("Board sent an invalid Bluetooth fragment."); return
        }
        let result = bytes.withUnsafeBytes { cd_tls_feed(tls, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
        guard result == 1 else { fail("Secure receive buffer rejected board data."); return }
        pumpTLS()
    }
    func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: Error?) {
        guard peripheral === self.peripheral, characteristic === receive else { return }
        recordError(error, operation: "Write")
        guard error == nil, writePending else { fail("Bluetooth write failed. Reconnect to try again."); return }
        writePending = false; writeDeadline = nil
        writeNext()
    }
}
