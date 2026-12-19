import Foundation
import CryptoKit

struct SSHProfile: Codable, Identifiable, Equatable, Hashable {
    enum Authentication: Codable, Equatable, Hashable {
        case none
        case password(String)
        case privateKey(Data)

        private enum CodingKeys: String, CodingKey { case kind, password, privateKey }
        private enum Kind: String, Codable { case none, password, privateKey }

        init(from decoder: Decoder) throws {
            let values = try decoder.container(keyedBy: CodingKeys.self)
            switch try values.decode(Kind.self, forKey: .kind) {
            case .none:
                guard !values.contains(.password), !values.contains(.privateKey) else { throw DeviceRegistry.Failure.invalidArchive }
                self = .none
            case .password:
                guard !values.contains(.privateKey) else { throw DeviceRegistry.Failure.invalidArchive }
                self = .password(try values.decode(String.self, forKey: .password))
            case .privateKey:
                guard !values.contains(.password) else { throw DeviceRegistry.Failure.invalidArchive }
                self = .privateKey(try values.decode(Data.self, forKey: .privateKey))
            }
        }

        func encode(to encoder: Encoder) throws {
            var values = encoder.container(keyedBy: CodingKeys.self)
            switch self {
            case .none: try values.encode(Kind.none, forKey: .kind)
            case .password(let value): try values.encode(Kind.password, forKey: .kind); try values.encode(value, forKey: .password)
            case .privateKey(let value): try values.encode(Kind.privateKey, forKey: .kind); try values.encode(value, forKey: .privateKey)
            }
        }
    }

    let id: UUID
    let host: String
    let port: Int
    let username: String
    let authentication: Authentication
    let hostKeyFingerprint: String

    func validate() throws {
        guard host.utf8.count <= 253, username.utf8.count <= 128,
              !host.isEmpty, !username.isEmpty, (1...65535).contains(port),
              SSHProfile.safeIdentity(host), SSHProfile.safeIdentity(username),
              SSHProfile.canonicalFingerprint(hostKeyFingerprint) != nil else { throw DeviceRegistry.Failure.invalidArchive }
        switch authentication {
        case .none: break
        case .password(let password):
            guard password.utf8.count <= 1024 else { throw DeviceRegistry.Failure.invalidArchive }
        case .privateKey:
            // NIOSSH 0.15 exposes no stable PEM/OpenSSH private-key parser. Reject
            // persisted key profiles rather than accepting a credential this transport
            // cannot authenticate with.
            throw DeviceRegistry.Failure.invalidArchive
        }
    }

    static func canonicalFingerprint(_ value: String) -> Data? {
        guard value.hasPrefix("SHA256:"), value.unicodeScalars.allSatisfy({ !$0.properties.isWhitespace }),
              let bytes = Data(base64Encoded: String(value.dropFirst(7))), !bytes.isEmpty,
              value == "SHA256:" + bytes.base64EncodedString() else { return nil }
        return bytes
    }

    static func fingerprint(rawPublicKeyBlob: Data) -> String {
        "SHA256:" + Data(SHA256.hash(data: rawPublicKeyBlob)).base64EncodedString()
    }

    static func safeIdentity(_ value: String) -> Bool {
        let prohibited: Set<UInt32> = [0x202A, 0x202B, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069]
        for scalar in value.unicodeScalars {
            if scalar.value <= 0x1F || (0x7F...0x9F).contains(scalar.value) || prohibited.contains(scalar.value) { return false }
        }
        return true
    }

    private static func supportedPrivateKey(_ key: Data) -> Bool {
        guard let text = String(data: key, encoding: .utf8) else { return false }
        if text.hasPrefix("-----BEGIN EC PRIVATE KEY-----") || text.hasPrefix("-----BEGIN PRIVATE KEY-----") {
            return !text.contains("ENCRYPTED")
        }
        return text.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----") && !text.contains("bcrypt")
    }
}
extension SSHProfile {
    init?(authenticated observation: AuthenticatedStatus.SSH?) {
        guard let observation, observation.state == "ready",
              let route = observation.selectedRoute,
              let account = observation.account,
              let port = observation.port,
              let fingerprint = observation.host_key_fingerprint
        else { return nil }
        self.init(id: UUID(), host: route.host, port: port, username: account,
                  authentication: .none, hostKeyFingerprint: fingerprint)
        guard (try? validate()) != nil else { return nil }
    }
}


enum SSHHostKeyVerifier {
    static func verify(rawPublicKeyBlob: Data, profile: SSHProfile) throws {
        guard SSHProfile.fingerprint(rawPublicKeyBlob: rawPublicKeyBlob) == profile.hostKeyFingerprint else {
            throw SSHConnectionFailure.hostKeyMismatch
        }
    }
}

enum SSHConnectionFailure: LocalizedError, Equatable {
    case hostKeyMismatch
    case openTimedOut
    case closed
    case routeFailure
    case authenticationFailure

    var errorDescription: String? {
        switch self {
        case .hostKeyMismatch: return "The server host key does not match this profile’s verified fingerprint. Authentication was not attempted."
        case .openTimedOut: return "SSH connection timed out after 30 seconds."
        case .closed: return "SSH connection closed."
        case .routeFailure: return "SSH route unavailable."
        case .authenticationFailure: return "SSH authentication failed."
        }
    }
}
