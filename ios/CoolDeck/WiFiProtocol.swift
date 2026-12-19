import Foundation
import CoreFoundation
import Darwin

enum WiFiSecurity: String, Equatable {
    case open, psk = "wpa-psk", sae
    var label: String { switch self { case .open: return "Open"; case .psk: return "Automatic (WPA Personal)"; case .sae: return "WPA3 Personal (only)" } }
    func accepts(_ password: String) -> Bool {
        let bytes = password.utf8
        switch self {
        case .open: return password.isEmpty
        case .psk:
            return ((8...63).contains(bytes.count) && bytes.allSatisfy { (32...126).contains($0) }) ||
                (bytes.count == 64 && bytes.allSatisfy { (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) })
        case .sae: return (1...63).contains(bytes.count) && !bytes.contains(0)
        }
    }
}

enum WiFiValue {
    static func interface(_ text: String) -> Bool {
        (1...15).contains(text.utf8.count) && text.utf8.allSatisfy {
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || [95,45,46,58].contains($0)
        }
    }
    static func ssid(_ hex: String, hidden: Bool = false) -> Data? {
        guard hex.utf8.count % 2 == 0, (hidden ? 0...64 : 2...64).contains(hex.utf8.count),
              hex.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { return nil }
        let bytes = Array(hex.utf8)
        func nibble(_ value: UInt8) -> UInt8 { value <= 57 ? value - 48 : value - 87 }
        return Data(stride(from: 0, to: bytes.count, by: 2).map { nibble(bytes[$0]) * 16 + nibble(bytes[$0 + 1]) })
    }
    static func display(_ hex: String) -> String {
        guard let bytes = ssid(hex, hidden: true), !bytes.isEmpty else { return "Hidden network (unavailable)" }
        guard let text = String(data: bytes, encoding: .utf8), text.unicodeScalars.allSatisfy({ scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .unassigned: return false
            default: return !scalar.properties.isDefaultIgnorableCodePoint
            }
        }) else { return "SSID hex: \(hex)" }
        return text
    }
    static func ip(_ text: String) -> Bool {
        guard !text.utf8.contains(0), text.utf8.count <= 45 else { return false }
        var v4 = in_addr(), v6 = in6_addr()
        return text.withCString { inet_pton(AF_INET, $0, &v4) == 1 || inet_pton(AF_INET6, $0, &v6) == 1 }
    }
    static func uuid(_ text: String) -> Bool { UUID(uuidString: text)?.uuidString.lowercased() == text }
    static let errors: Set<String> = ["service_unavailable", "permission_denied", "wifi_device_not_found", "wifi_unavailable", "scan_timeout", "operation_timeout", "invalid_ssid", "unsupported_wifi_security", "unexpected_password", "invalid_password", "activation_failed", "activation_timeout", "outcome_unknown", "observation_unavailable", "wifi_response_too_large", "backend_rejected", "timeout", "not_found", "connection_not_found", "not_wifi_connection", "profile_changed", "invalid_connection_uuid", "forget_not_observed"]
    static func message(_ code: String) -> String {
        switch code {
        case "permission_denied": return "The board denied Wi-Fi permission."
        case "wifi_device_not_found", "not_found": return "The selected Wi-Fi interface is no longer available."
        case "wifi_unavailable", "service_unavailable": return "Wi-Fi or NetworkManager is unavailable on the board."
        case "scan_timeout", "operation_timeout", "activation_timeout", "timeout": return "The board operation timed out."
        case "invalid_password", "activation_failed": return "The board could not join. Check the network and credentials."
        case "unsupported_wifi_security": return "This network security mode is unsupported."
        case "outcome_unknown", "observation_unavailable": return "The Wi-Fi operation outcome is unknown. Refresh owner status before trying again."
        case "connection_not_found": return "The saved profile no longer exists. Reload saved networks and inspect current connectivity."
        case "profile_changed": return "The saved profile changed. Reload it before confirming Forget again."
        case "not_wifi_connection", "invalid_connection_uuid": return "The selected profile is not a valid Wi-Fi target."
        case "forget_not_observed": return "Profile removal could not be verified. Refresh status and reload saved networks."
        default: return "The board rejected this operation. Refresh status and try again."
        }
    }
    static func object(_ value: Any?, keys: Set<String>) throws -> [String: Any] {
        guard let object = value as? [String: Any], Set(object.keys) == keys else { throw AuthenticatedStatus.Invalid.response }
        return object
    }
    static func integer(_ value: Any?, range: ClosedRange<Int>) throws -> Int {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              !["f", "d"].contains(String(cString: number.objCType)), range.contains(number.intValue) else { throw AuthenticatedStatus.Invalid.response }
        return number.intValue
    }
    static func boolean(_ value: Any?) throws -> Bool {
        guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { throw AuthenticatedStatus.Invalid.response }
        return number.boolValue
    }
}

struct WiFiNetwork: Equatable, Identifiable {
    let ssidHex: String
    let bssid: String
    let strength: Int
    let frequency: Int
    let flags: Int
    let wpaFlags: Int
    let rsnFlags: Int
    var id: String { bssid + ":" + ssidHex }
    var name: String { WiFiValue.display(ssidHex) }
    var securityChoices: [WiFiSecurity] {
        guard let security else { return [] }
        return security == .psk && (wpaFlags | rsnFlags) & 0x400 != 0 ? [.psk, .sae] : [security]
    }
    var security: WiFiSecurity? {
        guard WiFiValue.ssid(ssidHex) != nil else { return nil }
        let modes = wpaFlags | rsnFlags
        if modes & 0x100 != 0 { return .psk }
        if modes & 0x400 != 0 { return .sae }
        return flags & 1 == 0 && wpaFlags == 0 && rsnFlags == 0 ? .open : nil
    }
    static func parse(_ value: Any) throws -> Self {
        let fields = try WiFiValue.object(value, keys: ["ssid_hex", "bssid", "strength", "frequency", "flags", "wpa_flags", "rsn_flags"])
        guard let ssid = fields["ssid_hex"] as? String, WiFiValue.ssid(ssid, hidden: true) != nil,
              let bssid = fields["bssid"] as? String, bssid.utf8.count == 17,
              bssid.split(separator: ":", omittingEmptySubsequences: false).count == 6,
              bssid.split(separator: ":", omittingEmptySubsequences: false).allSatisfy({ $0.count == 2 && $0.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) } }) else { throw AuthenticatedStatus.Invalid.response }
        return Self(ssidHex: ssid, bssid: bssid,
                    strength: try WiFiValue.integer(fields["strength"], range: 0...100),
                    frequency: try WiFiValue.integer(fields["frequency"], range: 0...100000),
                    flags: try WiFiValue.integer(fields["flags"], range: 0...Int(UInt32.max)),
                    wpaFlags: try WiFiValue.integer(fields["wpa_flags"], range: 0...Int(UInt32.max)),
                    rsnFlags: try WiFiValue.integer(fields["rsn_flags"], range: 0...Int(UInt32.max)))
    }
}

struct WiFiObservation: Decodable {
    struct Address: Decodable { let address: String; let prefix: Int }
    struct Device: Decodable {
        let state: Int
        let interface: String
        let managed: Bool?
        let ssid_hex: String?
        let connection_uuid: String?
        let addresses: [Address]?
        var networkName: String { ssid_hex.map(WiFiValue.display) ?? "No current network" }
        var connectionLabel: String {
            switch state {
            case 10: return "Unmanaged"
            case 20: return "Unavailable"
            case 30: return "Not connected"
            case 40, 50: return "Connecting"
            case 60: return "Authentication required"
            case 70: return "Obtaining an address"
            case 80, 90: return "Checking connection"
            case 100: return "Connected"
            case 110: return "Disconnecting"
            case 120: return "Activation failed"
            default: return "Unknown"
            }
        }
        enum CodingKeys: String, CodingKey { case state, interface, managed, ssid_hex, connection_uuid, addresses }
        init(from decoder: Decoder) throws {
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            state = try fields.decode(Int.self, forKey: .state)
            interface = try fields.decode(String.self, forKey: .interface)
            managed = try fields.decodeIfPresent(Bool.self, forKey: .managed)
            ssid_hex = try fields.decodeIfPresent(String.self, forKey: .ssid_hex)
            connection_uuid = try fields.decodeIfPresent(String.self, forKey: .connection_uuid)
            addresses = try fields.decodeIfPresent([Address].self, forKey: .addresses)
            guard (0...120).contains(state), WiFiValue.interface(interface),
                  ssid_hex.map({ WiFiValue.ssid($0, hidden: true) != nil }) ?? true,
                  connection_uuid.map({ UUID(uuidString: $0) != nil }) ?? true,
                  (addresses?.count ?? 0) <= 64,
                  addresses?.allSatisfy({ WiFiValue.ip($0.address) && (0...($0.address.contains(":") ? 128 : 32)).contains($0.prefix) }) ?? true
            else { throw AuthenticatedStatus.Invalid.response }
        }
    }
    let devices: [Device]?
    let state: String?
    let reason: String?
    enum CodingKeys: String, CodingKey { case devices, state, reason }
    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        devices = try fields.decodeIfPresent([Device].self, forKey: .devices)
        state = try fields.decodeIfPresent(String.self, forKey: .state)
        reason = try fields.decodeIfPresent(String.self, forKey: .reason)
        if let devices {
            guard devices.count <= 64, Set(devices.map(\.interface)).count == devices.count, state == nil else { throw AuthenticatedStatus.Invalid.response }
        } else {
            guard state == "unavailable", reason != nil else { throw AuthenticatedStatus.Invalid.response }
        }
    }
    var label: String {
        guard let devices else { return "Unavailable" }
        if devices.isEmpty { return "No Wi-Fi device" }
        return devices.first(where: { $0.state == 100 })?.connectionLabel ?? devices[0].connectionLabel
    }
    static func parse(_ value: Any) throws -> Self {
        guard let object = value as? [String: Any] else { throw AuthenticatedStatus.Invalid.response }
        if object["devices"] == nil {
            _ = try WiFiValue.object(object, keys: ["state", "reason"])
            guard object["state"] as? String == "unavailable", object["reason"] as? String == "observation_unavailable" else { throw AuthenticatedStatus.Invalid.response }
        } else {
            _ = try WiFiValue.object(object, keys: ["devices"])
            guard let devices = object["devices"] as? [[String: Any]], devices.count <= 64 else { throw AuthenticatedStatus.Invalid.response }
            for device in devices {
                _ = try WiFiValue.object(device, keys: ["interface", "state", "state_reason", "managed", "ssid_hex", "connection_uuid", "addresses"])
                guard let interface = device["interface"] as? String, WiFiValue.interface(interface),
                      let addresses = device["addresses"] as? [[String: Any]], addresses.count <= 64 else { throw AuthenticatedStatus.Invalid.response }
                _ = try WiFiValue.integer(device["state"], range: 0...120)
                _ = try WiFiValue.boolean(device["managed"])
                if !(device["ssid_hex"] is NSNull) {
                    guard let hex = device["ssid_hex"] as? String, WiFiValue.ssid(hex, hidden: true) != nil else { throw AuthenticatedStatus.Invalid.response }
                }
                if !(device["connection_uuid"] is NSNull) {
                    guard let uuid = device["connection_uuid"] as? String, UUID(uuidString: uuid) != nil else { throw AuthenticatedStatus.Invalid.response }
                }
                if !(device["state_reason"] is NSNull) {
                    guard let reason = device["state_reason"] as? [Any], reason.count == 2 else { throw AuthenticatedStatus.Invalid.response }
                    for number in reason { _ = try WiFiValue.integer(number, range: 0...Int(UInt32.max)) }
                }
                for address in addresses {
                    _ = try WiFiValue.object(address, keys: ["address", "prefix"])
                    guard let text = address["address"] as? String, WiFiValue.ip(text) else { throw AuthenticatedStatus.Invalid.response }
                    _ = try WiFiValue.integer(address["prefix"], range: 0...(text.contains(":") ? 128 : 32))
                }
            }
        }
        return try JSONDecoder().decode(Self.self, from: JSONSerialization.data(withJSONObject: object))
    }
    func confirms(_ target: WiFiTarget) -> Bool {
        devices?.contains { device in
            device.interface == target.interface && device.ssid_hex == target.ssidHex && device.state == 100 &&
                device.connection_uuid.flatMap(UUID.init(uuidString:)) != nil &&
                device.addresses?.contains(where: { WiFiValue.ip($0.address) }) == true
        } == true
    }
}

struct WiFiSavedNetwork: Equatable, Identifiable {
    let id: String
    let ssidHex: String
    let interface: String?
    let active: Bool
    var name: String { WiFiValue.display(ssidHex) }
    static func parse(_ value: Any) throws -> Self {
        let fields = try WiFiValue.object(value, keys: ["connection_uuid", "ssid_hex", "interface", "active"])
        guard let id = fields["connection_uuid"] as? String, WiFiValue.uuid(id),
              let ssid = fields["ssid_hex"] as? String, WiFiValue.ssid(ssid) != nil,
              fields["interface"] is NSNull || (fields["interface"] as? String).map(WiFiValue.interface) == true
        else { throw AuthenticatedStatus.Invalid.response }
        return Self(id: id, ssidHex: ssid, interface: fields["interface"] as? String,
                    active: try WiFiValue.boolean(fields["active"]))
    }
}

struct WiFiTarget: Equatable {
    let interface: String
    let ssidHex: String
    let security: WiFiSecurity
}

enum WiFiAction: Equatable {
    case scan(String)
    case join(WiFiTarget)
    case saved
    case forget(WiFiSavedNetwork)
    var key: String {
        switch self { case .scan: return "scan"; case .join: return "join"; case .saved: return "saved"; case .forget: return "forget" }
    }
    var isMutation: Bool {
        switch self { case .join, .forget: return true; case .scan, .saved: return false }
    }
}

struct WiFiPending: Equatable {
    let session: UUID
    let requestID: Int
    let action: WiFiAction
    var operation: String { "wifi." + action.key }
}

enum WiFiReply {
    case scan([WiFiNetwork], truncated: Bool)
    case join(outcome: String, error: String?, observed: WiFiObservation)
    case saved([WiFiSavedNetwork], truncated: Bool)
    case forget(outcome: String, error: String?, observed: WiFiObservation)
    case rejected(String)
    static func parse(_ bytes: Data, boardID: String, mode: AuthenticatedStatus.TransportMode, pending: WiFiPending) throws -> Self {
        guard bytes.count + 1 <= 16384, mode == .owner else { throw AuthenticatedStatus.Invalid.response }
        try StrictJSON.validate(bytes, integersOnly: true)
        guard let object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] else { throw AuthenticatedStatus.Invalid.response }
        let ok = try WiFiValue.boolean(object["ok"])
        let common: Set<String> = ["version", "id", "ok", "board_id", "authorization", "operation"]
        _ = try WiFiValue.object(object, keys: common.union([ok ? pending.action.key : "error"]))
        guard try WiFiValue.integer(object["version"], range: 1...1) == 1,
              try WiFiValue.integer(object["id"], range: 1...Int(UInt32.max)) == pending.requestID,
              object["board_id"] as? String == boardID, object["authorization"] as? String == "owner",
              object["operation"] as? String == pending.operation else { throw AuthenticatedStatus.Invalid.response }
        if !ok {
            guard let code = object["error"] as? String, WiFiValue.errors.contains(code) else { throw AuthenticatedStatus.Invalid.response }
            return .rejected(code)
        }
        switch pending.action {
        case .join(let target):
            let join = try WiFiValue.object(object["join"], keys: ["success", "outcome", "error", "observed"])
            let success = try WiFiValue.boolean(join["success"])
            guard let outcome = join["outcome"] as? String, ["connected", "failed", "unknown"].contains(outcome),
                  success == (outcome == "connected") else { throw AuthenticatedStatus.Invalid.response }
            let error = join["error"] as? String
            guard success ? join["error"] is NSNull : (error.map(WiFiValue.errors.contains) == true) else { throw AuthenticatedStatus.Invalid.response }
            guard let observation = join["observed"] else { throw AuthenticatedStatus.Invalid.response }
            let observed = try WiFiObservation.parse(observation)
            guard !success || observed.confirms(target) else { throw AuthenticatedStatus.Invalid.response }
            return .join(outcome: outcome, error: error, observed: observed)
        case .scan(let interface):
            let scan = try WiFiValue.object(object["scan"], keys: ["interface", "networks", "truncated"])
            guard scan["interface"] as? String == interface,
                  let values = scan["networks"] as? [Any], values.count <= 64 else { throw AuthenticatedStatus.Invalid.response }
            let networks = try values.map(WiFiNetwork.parse)
            guard zip(networks, networks.dropFirst()).allSatisfy({ $0.strength >= $1.strength }), Set(networks.map(\.id)).count == networks.count else { throw AuthenticatedStatus.Invalid.response }
            return .scan(networks, truncated: try WiFiValue.boolean(scan["truncated"]))
        case .saved:
            let saved = try WiFiValue.object(object["saved"], keys: ["profiles", "truncated"])
            guard let values = saved["profiles"] as? [Any], values.count <= 64 else { throw AuthenticatedStatus.Invalid.response }
            let profiles = try values.map(WiFiSavedNetwork.parse)
            guard Set(profiles.map(\.id)).count == profiles.count else { throw AuthenticatedStatus.Invalid.response }
            return .saved(profiles, truncated: try WiFiValue.boolean(saved["truncated"]))
        case .forget(let target):
            let result = try WiFiValue.object(object["forget"], keys: ["connection_uuid", "success", "outcome", "error", "profile_absent", "active_absent", "observed"])
            let success = try WiFiValue.boolean(result["success"])
            guard result["connection_uuid"] as? String == target.id,
                  let outcome = result["outcome"] as? String, ["forgotten", "failed", "unknown"].contains(outcome),
                  success == (outcome == "forgotten") else { throw AuthenticatedStatus.Invalid.response }
            let error = result["error"] as? String
            guard success ? result["error"] is NSNull : error.map(WiFiValue.errors.contains) == true else { throw AuthenticatedStatus.Invalid.response }
            for key in ["profile_absent", "active_absent"] {
                if result[key] is NSNull {
                    guard !success else { throw AuthenticatedStatus.Invalid.response }
                } else {
                    let absent = try WiFiValue.boolean(result[key])
                    guard !success || absent else { throw AuthenticatedStatus.Invalid.response }
                }
            }
            guard let observation = result["observed"] else { throw AuthenticatedStatus.Invalid.response }
            let observed = try WiFiObservation.parse(observation)
            guard !success || observed.devices?.contains(where: { $0.connection_uuid == target.id }) != true
            else { throw AuthenticatedStatus.Invalid.response }
            return .forget(outcome: outcome, error: error, observed: observed)
        }
    }
}

/// LF framing is independent of TLS records. Keep only one bounded partial frame.
struct AuthenticatedFrames {
    private var partial = Data()
    var isEmpty: Bool { partial.isEmpty }
    mutating func append<C: Collection>(_ chunk: C, maximum: Int) throws -> [Data] where C.Element == UInt8 {
        guard partial.count < maximum else { throw AuthenticatedStatus.Invalid.response }
        var frames: [Data] = []
        var start = chunk.startIndex
        while start != chunk.endIndex {
            let newline = chunk[start...].firstIndex(of: 10)
            let end = newline ?? chunk.endIndex
            guard partial.count + chunk.distance(from: start, to: end) < maximum else {
                throw AuthenticatedStatus.Invalid.response
            }
            partial.append(contentsOf: chunk[start..<end])
            if let newline {
                guard !partial.isEmpty else { throw AuthenticatedStatus.Invalid.response }
                frames.append(partial)
                partial = Data()
                start = chunk.index(after: newline)
            } else { start = end }
        }
        return frames
    }
}

struct WiFiEvent {
    let sequence: Int
    let requestID: Int?
    let observation: WiFiObservation

    /// Ordinary replies retain their existing strict parsers and pending-request checks.
    static func parseIfPresent(_ bytes: Data, boardID: String, mode: AuthenticatedStatus.TransportMode,
                               challenge: String?, epoch: Int?, previousSequence: Int,
                               pending: WiFiPending?) throws -> Self? {
        guard let root = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] else {
            throw AuthenticatedStatus.Invalid.response
        }
        guard root["event"] != nil else { return nil }
        guard bytes.count + 1 <= 16384, mode == .owner, let challenge, let epoch,
              previousSequence < Int(UInt32.max) else { throw AuthenticatedStatus.Invalid.response }
        try StrictJSON.validate(bytes, integersOnly: true)
        let fields = try WiFiValue.object(root, keys: ["version", "event", "board_id", "authorization",
                                                     "challenge", "epoch", "sequence", "request_id", "operation", "phase", "wifi"])
        let sequence = try WiFiValue.integer(fields["sequence"], range: 1...Int(UInt32.max))
        guard try WiFiValue.integer(fields["version"], range: 1...1) == 1,
              fields["event"] as? String == "wifi.update", fields["board_id"] as? String == boardID,
              fields["authorization"] as? String == "owner", fields["challenge"] as? String == challenge,
              try WiFiValue.integer(fields["epoch"], range: 1...Int(Int32.max)) == epoch,
              sequence == previousSequence + 1 else { throw AuthenticatedStatus.Invalid.response }
        let requestID: Int?
        if fields["request_id"] is NSNull {
            guard fields["operation"] is NSNull, fields["phase"] as? String == "observed" else {
                throw AuthenticatedStatus.Invalid.response
            }
            requestID = nil
        } else {
            guard let pending,
                  try WiFiValue.integer(fields["request_id"], range: 1...Int(UInt32.max)) == pending.requestID,
                  fields["operation"] as? String == pending.operation, fields["phase"] as? String == "running" else {
                throw AuthenticatedStatus.Invalid.response
            }
            requestID = pending.requestID
        }
        return Self(sequence: sequence, requestID: requestID, observation: try WiFiObservation.parse(fields["wifi"] as Any))
    }
}
