import Foundation
import Combine

struct TerminalFrame {
    let kind: UInt8
    let stream: UInt32
    let sequence: UInt32
    let payload: Data

    init(kind: UInt8, stream: UInt32, sequence: UInt32, payload: Data) {
        self.kind = kind; self.stream = stream; self.sequence = sequence; self.payload = payload
    }
    init(_ raw: Data) throws {
        guard (13...1036).contains(raw.count) else { throw AuthenticatedStatus.Invalid.response }
        let header = raw.withUnsafeBytes { bytes in
            (bytes[0], bytes[1], UInt32(bigEndian: bytes.loadUnaligned(fromByteOffset: 2, as: UInt32.self)),
             UInt32(bigEndian: bytes.loadUnaligned(fromByteOffset: 6, as: UInt32.self)),
             UInt16(bigEndian: bytes.loadUnaligned(fromByteOffset: 10, as: UInt16.self)))
        }
        guard header.0 == 1, Int(header.4) == raw.count - 12 else { throw AuthenticatedStatus.Invalid.response }
        kind = header.1; stream = header.2; sequence = header.3; payload = Data(raw.dropFirst(12))
        try validate()
    }
    func validate() throws {
        guard stream != 0, (1...1024).contains(payload.count), (1...5).contains(kind) else {
            throw AuthenticatedStatus.Invalid.response
        }
        if kind == 3 { guard payload.count == 4, (1...65536).contains(number) else { throw AuthenticatedStatus.Invalid.response } }
        if kind == 4 {
            guard payload.count == 4 else { throw AuthenticatedStatus.Invalid.response }
            let bytes = Array(payload)
            guard (1...4096).contains(Int(bytes[0]) * 256 + Int(bytes[1])),
                  (1...4096).contains(Int(bytes[2]) * 256 + Int(bytes[3])) else { throw AuthenticatedStatus.Invalid.response }
        }
        if kind == 5 { guard payload.count == 1, payload.first! <= 3 else { throw AuthenticatedStatus.Invalid.response } }
    }
    var number: Int { payload.reduce(0) { ($0 << 8) | Int($1) } }
    func encoded() throws -> Data {
        try validate()
        var result = Data([1, kind])
        result.reserveCapacity(12 + payload.count)
        var stream = stream.bigEndian, sequence = sequence.bigEndian
        var size = UInt16(payload.count).bigEndian
        withUnsafeBytes(of: &stream) { result.append(contentsOf: $0) }
        withUnsafeBytes(of: &sequence) { result.append(contentsOf: $0) }
        withUnsafeBytes(of: &size) { result.append(contentsOf: $0) }
        result.append(payload)
        return result
    }
    static func credit(_ amount: Int) -> Data {
        var value = UInt32(amount).bigEndian
        return withUnsafeBytes(of: &value) { Data($0) }
    }
}

/// Ghostty may produce input on its parser queue. One bounded mailbox preserves
/// bytes until credit exists; it never creates one queued task per keystroke.
final class TerminalInputBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var bytes = Data()
    private var enabled = false
    private var failed = false
    private var scheduled = false
    private var wake: (@Sendable () -> Void)?
    func setWake(_ callback: @escaping @Sendable () -> Void) {
        lock.lock(); defer { lock.unlock() }; wake = callback
    }
    func enable(_ value: Bool) {
        lock.lock(); defer { lock.unlock() }
        enabled = value; bytes.removeAll(); failed = false; scheduled = false
    }
    func append(_ data: Data) {
        lock.lock()
        guard enabled, !data.isEmpty else { lock.unlock(); return }
        if data.count > 8192 - bytes.count { failed = true; bytes.removeAll() }
        else if !failed { bytes.append(data) }
        let notify = scheduled ? nil : wake
        scheduled = true
        lock.unlock()
        notify?()
    }
    func take(_ maximum: Int) -> Data? {
        lock.lock(); defer { lock.unlock() }
        scheduled = false
        guard !failed else { return nil }
        let result = Data(bytes.prefix(maximum))
        bytes.removeFirst(result.count)
        return result
    }
}

@MainActor
final class TerminalManagement: ObservableObject {
    struct Pending: Equatable {
        let context: OwnerSessionContext
        let requestID: Int
        let columns: Int
        let rows: Int
    }
    @Published private(set) var context: OwnerSessionContext?
    @Published private(set) var confirmation: OwnerSessionContext?
    @Published private(set) var pending: Pending?
    @Published private(set) var stream: UInt32?
    @Published private(set) var message = "Connect with the saved current-owner certificate to open a Bluetooth terminal. A recovery QR cannot open a terminal."
    private(set) var input = TerminalInputBuffer()
    var sendFrame: ((Data) -> Bool)?
    var interrupted: (() -> Void)?
    var renderOutput: ((Data) -> Bool)?
    private var used = false
    private var rendering = false
    private var inputCredit = 0
    private var outputCredit = 0
    private var nextInput: UInt64 = 0
    private var nextOutput: UInt64 = 0
    private var controlStart = ProcessInfo.processInfo.systemUptime
    private var controls = 0
    private(set) var columns = 80
    private(set) var rows = 24
    var active: Bool { stream != nil }
    var busy: Bool { active || pending != nil }
    var canRequest: Bool { context != nil && !busy && !used }

    func observe(context: OwnerSessionContext?) {
        if self.context != context {
            disconnect()
            used = false
            self.context = context
            if context != nil { message = "Bluetooth is verified for the current owner. Opening the terminal still requires explicit root-equivalent consent." }
        }
    }
    func prepareConfirmation() { confirmation = canRequest ? context : nil }
    func cancelConfirmation() { confirmation = nil }
    func begin(requestID: Int, confirmed: OwnerSessionContext) throws -> Pending {
        guard canRequest, context == confirmed, confirmation == confirmed, (1...Int(UInt32.max)).contains(requestID) else {
            throw AuthenticatedStatus.Invalid.response
        }
        let value = Pending(context: confirmed, requestID: requestID, columns: columns, rows: rows)
        used = true; pending = value; confirmation = nil
        message = "Opening owner-authorized Bluetooth terminal…"
        return value
    }
    func receiveOpen(_ bytes: Data, for request: Pending) throws {
        guard pending == request, context == request.context, bytes.count + 1 <= 2048 else { throw AuthenticatedStatus.Invalid.response }
        try StrictJSON.validate(bytes, integersOnly: true)
        guard let object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] else { throw AuthenticatedStatus.Invalid.response }
        let ok = try WiFiValue.boolean(object["ok"])
        _ = try WiFiValue.object(object, keys: ["version", "id", "ok", "board_id", "authorization", "operation", ok ? "terminal" : "error"])
        guard try WiFiValue.integer(object["version"], range: 1...1) == 1,
              try WiFiValue.integer(object["id"], range: 1...Int(UInt32.max)) == request.requestID,
              object["board_id"] as? String == request.context.boardID,
              object["authorization"] as? String == "owner", object["operation"] as? String == "terminal.open" else {
            throw AuthenticatedStatus.Invalid.response
        }
        if ok {
            let terminal = try WiFiValue.object(object["terminal"], keys: ["stream", "columns", "rows"])
            guard try WiFiValue.integer(terminal["stream"], range: 1...Int(UInt32.max)) == request.requestID,
                  try WiFiValue.integer(terminal["columns"], range: 1...4096) == request.columns,
                  try WiFiValue.integer(terminal["rows"], range: 1...4096) == request.rows else { throw AuthenticatedStatus.Invalid.response }
            // Never re-enable a mailbox held by an old Ghostty surface.
            input = TerminalInputBuffer()
            input.setWake { [weak self] in
                DispatchQueue.main.async { self?.flushInput() }
            }
            input.enable(true)
            stream = UInt32(request.requestID)
            message = "Bluetooth · Owner verified · Root-equivalent administrator"
        } else {
            guard let error = object["error"] as? String,
                  ["service_unavailable", "permission_denied", "backend_rejected", "outcome_unknown"].contains(error) else {
                throw AuthenticatedStatus.Invalid.response
            }
            message = "Bluetooth terminal unavailable. The session will close; reconnect as the verified owner before retrying."
        }
        pending = nil
    }
    func rendererReady(columns: Int, rows: Int) {
        guard active, renderOutput != nil else { return }
        do {
            try resize(columns: columns, rows: rows)
            if !rendering {
                rendering = true
                outputCredit = 8192
                try emit(3, TerminalFrame.credit(8192))
            }
        } catch { abort() }
    }
    func receiveFrame(_ bytes: Data) throws -> Bool {
        guard let stream, let context, bytes.count + 1 <= 2048 else { throw AuthenticatedStatus.Invalid.response }
        try StrictJSON.validate(bytes, integersOnly: true)
        let object = try WiFiValue.object(JSONSerialization.jsonObject(with: bytes), keys: ["version", "event", "board_id", "authorization", "frame"])
        guard try WiFiValue.integer(object["version"], range: 1...1) == 1,
              object["event"] as? String == "terminal.frame", object["board_id"] as? String == context.boardID,
              object["authorization"] as? String == "owner", let encoded = object["frame"] as? String else { throw AuthenticatedStatus.Invalid.response }
        let frame = try TerminalFrame(Data.canonicalBase64URL(encoded, maximum: 1036))
        guard frame.stream == stream, UInt64(frame.sequence) == nextOutput, [2, 3, 5].contains(frame.kind) else { throw AuthenticatedStatus.Invalid.response }
        nextOutput += 1
        if frame.kind != 2 {
            let now = ProcessInfo.processInfo.systemUptime
            if now - controlStart >= 1 { controlStart = now; controls = 0 }
            controls += 1
            guard controls <= 128 else { throw AuthenticatedStatus.Invalid.response }
        }
        switch frame.kind {
        case 2:
            guard rendering, frame.payload.count <= outputCredit, let renderOutput else { throw AuthenticatedStatus.Invalid.response }
            outputCredit -= frame.payload.count
            guard renderOutput(frame.payload), self.stream == stream, self.context == context, rendering else {
                throw AuthenticatedStatus.Invalid.response
            }
            outputCredit += frame.payload.count
            try emit(3, TerminalFrame.credit(frame.payload.count))
        case 3:
            guard frame.number <= 65536 - inputCredit else { throw AuthenticatedStatus.Invalid.response }
            inputCredit += frame.number
            flushInput()
        default:
            let reason = frame.payload.first!
            disconnect()
            message = reason == 0 ? "Terminal closed. Commands are never replayed." : reason == 1 ? "Terminal expired after inactivity." : "Terminal interrupted. Commands are never replayed."
            return true
        }
        return false
    }
    private func resize(columns: Int, rows: Int) throws {
        guard (1...4096).contains(columns), (1...4096).contains(rows) else { throw AuthenticatedStatus.Invalid.response }
        guard self.columns != columns || self.rows != rows else { return }
        self.columns = columns; self.rows = rows
        try emit(4, Data([UInt8(columns >> 8), UInt8(columns & 255), UInt8(rows >> 8), UInt8(rows & 255)]))
    }
    private func emit(_ kind: UInt8, _ payload: Data) throws {
        guard let stream, nextInput <= UInt32.max, let sendFrame else { throw AuthenticatedStatus.Invalid.response }
        let bytes = try TerminalFrame(kind: kind, stream: stream, sequence: UInt32(nextInput), payload: payload).encoded()
        nextInput += 1
        guard sendFrame(bytes) else { throw AuthenticatedStatus.Invalid.response }
    }
    private func flushInput() {
        guard active else { return }
        do {
            while active {
                guard let bytes = input.take(min(1024, inputCredit)) else { throw AuthenticatedStatus.Invalid.response }
                if bytes.isEmpty { return }
                inputCredit -= bytes.count
                try emit(1, bytes)
            }
        } catch { abort() }
    }
    func close() {
        if active { try? emit(5, Data([0])) }
        disconnect()
        interrupted?()
    }
    func leaveForeground() {
        close()
    }
    private func abort() {
        disconnect()
        message = "Terminal interrupted. Unsent input discarded; commands are never replayed."
        interrupted?()
    }
    func disconnect() {
        if busy { message = "Terminal disconnected. Submitted commands may have completed; nothing is replayed." }
        input.enable(false)
        context = nil; confirmation = nil; pending = nil; stream = nil
        rendering = false; renderOutput = nil; inputCredit = 0; outputCredit = 0
        nextInput = 0; nextOutput = 0; controls = 0
        columns = 80; rows = 24
    }
}
