import Foundation

struct OwnerSessionContext: Equatable, Sendable {
    let session: UUID
    let boardID: String
    let epoch: Int
    let fingerprint: String
    let challenge: String
}

struct AuthenticatedStatus: Decodable {
    enum TransportMode: String { case bootstrap = "bootstrap-read-only", owner }
    struct Ownership: Decodable {
        let state: String
        let epoch: Int
        let challenge: String
        let board_certificate: String
        let owner_fingerprint: String?
        var boardPin: Data { get throws { try Data.canonicalBase64URL(board_certificate, maximum: 4096) } }
        enum CodingKeys: String, CodingKey { case state, epoch, challenge, board_certificate, owner_fingerprint }
        init(from decoder: Decoder) throws {
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            state = try fields.decode(String.self, forKey: .state)
            epoch = try fields.decode(Int.self, forKey: .epoch)
            challenge = try fields.decode(String.self, forKey: .challenge)
            board_certificate = try fields.decode(String.self, forKey: .board_certificate)
            guard fields.contains(.owner_fingerprint) else { throw Invalid.response }
            owner_fingerprint = try fields.decodeIfPresent(String.self, forKey: .owner_fingerprint)
        }
    }
    struct Capability: Decodable {
        let status: String
        let reason: String?
        var label: String {
            switch status {
            case "available": return "Available"
            case "unavailable": return reason == "no_device_controller" ? "Unavailable · No device controller" : "Unavailable"
            default: return "Not checked"
            }
        }
    }
    struct Capabilities: Decodable {
        struct Controller: Decodable {
            let id: String
            let port_label: String?
        }
        let version: Int
        let capabilities: [String: Capability]
        let controllers: [Controller]
    }
    typealias WiFi = WiFiObservation
    struct Tailscale: Decodable {
        let state: String
        var label: String {
            switch state {
            case "connected": return "Connected"
            case "running": return "Running"
            case "stopped", "service_stopped": return "Stopped"
            case "package_absent": return "Not installed"
            case "permission_denied": return "Permission denied"
            case "signed_out", "needs_login": return "Sign-in required"
            case "needs_machine_auth": return "Device approval required"
            case "starting": return "Starting"
            case "offline": return "Offline"
            case "in_use_other_user": return "In use by another user"
            default: return "Unavailable"
            }
        }
    }
    struct SSH: Decodable, Equatable {
        struct Route: Decodable, Equatable {
            let kind: String
            let host: String
            let source: String

            var priority: Int {
                switch kind {
                case "tailscale": return 0
                case "wifi": return 1
                case "usb": return 2
                default: return Int.max
                }
            }
        }

        let state: String
        let reason: String?
        let account: String?
        let port: Int?
        let host_key_fingerprint: String?
        let routes: [Route]?

        var selectedRoute: Route? {
            routes?.enumerated().min {
                $0.element.priority == $1.element.priority
                    ? $0.offset < $1.offset
                    : $0.element.priority < $1.element.priority
            }?.element
        }

        private static func canonicalFingerprint(_ value: String) -> Data? {
            guard value.hasPrefix("SHA256:"),
                  value.unicodeScalars.allSatisfy({ !$0.properties.isWhitespace }),
                  let bytes = Data(base64Encoded: String(value.dropFirst(7))),
                  bytes.count == 32,
                  value == "SHA256:" + bytes.base64EncodedString()
            else { return nil }
            return bytes
        }
        static let legacyMetadataUnavailable = SSH(
            state: "legacy_metadata_unavailable",
            reason: "legacy_status_missing_ssh",
            account: nil,
            port: nil,
            host_key_fingerprint: nil,
            routes: nil
        )

        static let ownerRequired = SSH(
            state: "owner_required",
            reason: "owner_authorization_required",
            account: nil,
            port: nil,
            host_key_fingerprint: nil,
            routes: nil
        )


        func validate(mode: TransportMode) throws {
            if mode == .bootstrap {
                guard state == "owner_required", reason == "owner_authorization_required",
                      account == nil, port == nil, host_key_fingerprint == nil, routes == nil
                else { throw Invalid.response }
                return
            }
            if state == "legacy_metadata_unavailable" {
                guard mode == .owner, reason == "legacy_status_missing_ssh",
                      account == nil, port == nil, host_key_fingerprint == nil, routes == nil
                else { throw Invalid.response }
                return
            }
            if state == "blocked" {
                guard ["account_unavailable", "host_key_unavailable"].contains(reason),
                      account == nil, port == nil, host_key_fingerprint == nil, routes == nil
                else { throw Invalid.response }
                return
            }
            guard ["ready", "no_route"].contains(state),
                  reason == (state == "ready" ? nil : "no_observed_route"),
                  account == "cooldeck-admin", port == 22,
                  let fingerprint = host_key_fingerprint,
                  Self.canonicalFingerprint(fingerprint) != nil,
                  let routes, routes.count <= 16,
                  routes.allSatisfy({
                      ["tailscale", "wifi", "usb"].contains($0.kind) &&
                      $0.source == "authenticated-board-status" &&
                      !$0.host.isEmpty && $0.host.utf8.count <= 64 &&
                      $0.host.utf8.allSatisfy {
                          (48...57).contains($0) || (65...70).contains($0) ||
                          (97...102).contains($0) || $0 == 46 || $0 == 58
                      }
                  }),
                  Set(routes.map { "\($0.kind):\($0.host)" }).count == routes.count,
                  (state == "ready") == !routes.isEmpty
            else { throw Invalid.response }
        }
    }

    let version: Int
    let id: Int
    let ok: Bool
    let board_id: String
    let authorization: String
    let capabilities: Capabilities
    let wifi: WiFi
    let tailscale: Tailscale
    let ssh: SSH
    let ownership: Ownership
    private enum CodingKeys: String, CodingKey {
        case version, id, ok, board_id, authorization, capabilities, wifi, tailscale, ssh, ownership
    }

    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        version = try fields.decode(Int.self, forKey: .version)
        id = try fields.decode(Int.self, forKey: .id)
        ok = try fields.decode(Bool.self, forKey: .ok)
        board_id = try fields.decode(String.self, forKey: .board_id)
        authorization = try fields.decode(String.self, forKey: .authorization)
        capabilities = try fields.decode(Capabilities.self, forKey: .capabilities)
        wifi = try fields.decode(WiFi.self, forKey: .wifi)
        tailscale = try fields.decode(Tailscale.self, forKey: .tailscale)
        ownership = try fields.decode(Ownership.self, forKey: .ownership)
        if fields.contains(.ssh) {
            ssh = try fields.decode(SSH.self, forKey: .ssh)
        } else {
            ssh = authorization == TransportMode.bootstrap.rawValue
                ? .ownerRequired
                : .legacyMetadataUnavailable
        }
    }


    static func parse(_ bytes: Data, boardID: String, requestID: Int, mode: TransportMode) throws -> Self {
        try StrictJSON.validate(bytes)
        let value = try JSONDecoder().decode(Self.self, from: bytes)
        let names: Set<String> = ["ble_peripheral", "network_manager", "tailscale", "openssh", "usb_recovery"]
        guard value.version == 1, value.id == requestID, value.ok,
              value.board_id == boardID, value.authorization == mode.rawValue,
              (value.wifi.devices != nil && value.wifi.state == nil) ||
                  (value.wifi.devices == nil && value.wifi.state == "unavailable" && value.wifi.reason != nil),
              value.capabilities.version == 1, Set(value.capabilities.capabilities.keys) == names,
              value.capabilities.capabilities.values.allSatisfy({ ["available", "unavailable", "unknown"].contains($0.status) })
        else { throw Invalid.response }
        let ownership = value.ownership
        guard (0...Int(Int32.max)).contains(ownership.epoch),
              try Data.canonicalBase64URL(ownership.challenge, maximum: 32).count == 32,
              (ownership.state == "unclaimed" && ownership.epoch == 0 && ownership.owner_fingerprint == nil && mode == .bootstrap) ||
                (ownership.state == "owned" && ownership.epoch > 0 && ownership.owner_fingerprint?.count == 64 &&
                 ownership.owner_fingerprint!.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }))
        else { throw Invalid.response }
        _ = try ownership.boardPin
        try value.ssh.validate(mode: mode)
        return value
    }
    enum Invalid: Error { case response }
}

// Foundation's JSON decoders collapse duplicate object keys. Validate structure and
// decoded key uniqueness first, including nested objects and escaped-equivalent keys.
enum StrictJSON {
    static func validate(_ data: Data, integersOnly: Bool = false) throws {
        guard !data.isEmpty, data.count <= 32768 else { throw AuthenticatedStatus.Invalid.response }
        let bytes = Array(data)
        var cursor = 0
        func invalid() -> AuthenticatedStatus.Invalid { .response }
        func whitespace() { while cursor < bytes.count && [9, 10, 13, 32].contains(bytes[cursor]) { cursor += 1 } }
        func string() throws -> String {
            let start = cursor
            guard cursor < bytes.count, bytes[cursor] == 34 else { throw invalid() }
            cursor += 1
            while cursor < bytes.count {
                let byte = bytes[cursor]; cursor += 1
                if byte == 92 { guard cursor < bytes.count else { throw invalid() }; cursor += 1 }
                else if byte == 34 { return try JSONDecoder().decode(String.self, from: Data(bytes[start..<cursor])) }
            }
            throw invalid()
        }
        func value(_ depth: Int) throws {
            whitespace()
            guard depth <= 16, cursor < bytes.count else { throw invalid() }
            let first = bytes[cursor]
            if first == 34 { _ = try string(); return }
            if first == 123 || first == 91 {
                cursor += 1
                let closing: UInt8 = first == 123 ? 125 : 93
                var keys = Set<String>()
                whitespace()
                if cursor < bytes.count, bytes[cursor] == closing { cursor += 1; return }
                while true {
                    whitespace()
                    if first == 123 {
                        guard keys.insert(try string()).inserted else { throw invalid() }
                        whitespace()
                        guard cursor < bytes.count, bytes[cursor] == 58 else { throw invalid() }
                        cursor += 1
                    }
                    try value(depth + 1)
                    whitespace()
                    guard cursor < bytes.count else { throw invalid() }
                    let delimiter = bytes[cursor]; cursor += 1
                    if delimiter == closing { return }
                    guard delimiter == 44 else { throw invalid() }
                }
            }
            let start = cursor
            while cursor < bytes.count && ![9, 10, 13, 32, 44, 93, 125].contains(bytes[cursor]) { cursor += 1 }
            guard cursor > start else { throw invalid() }
            if integersOnly, first == 45 || (48...57).contains(first) {
                guard bytes[start..<cursor].allSatisfy({ $0 == 45 || (48...57).contains($0) }) else { throw invalid() }
            }
            _ = try JSONSerialization.jsonObject(with: Data(bytes[start..<cursor]), options: [.fragmentsAllowed])
        }
        try value(0)
        whitespace()
        guard cursor == bytes.count else { throw invalid() }
    }
}

extension Data {
    var base64URL: String { base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
    static func canonicalBase64URL(_ text: String, maximum: Int) throws -> Data {
        guard !text.isEmpty, text.utf8.count <= (maximum * 4 + 2) / 3,
              text.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95 }),
              let value = Data(base64Encoded: text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + String(repeating: "=", count: (4 - text.count % 4) % 4)),
              value.count <= maximum, value.base64URL == text else { throw AuthenticatedStatus.Invalid.response }
        return value
    }
}
