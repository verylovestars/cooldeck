import Foundation
import Security
import SwiftUI
import CryptoKit

struct OwnerCredential: Codable, Equatable {
    let privateKey: Data
    let certificate: Data
    let boardPin: Data
    let epoch: Int
    var fingerprint: String { SHA256.hash(data: certificate).map { String(format: "%02x", $0) }.joined() }

    func validate() throws {
        guard (1...Int(Int32.max)).contains(epoch),
              privateKey.withUnsafeBytes({ key in certificate.withUnsafeBytes { cert in
                  cd_identity_validate(key.bindMemory(to: UInt8.self).baseAddress, key.count,
                                       cert.bindMemory(to: UInt8.self).baseAddress, cert.count)
              } }) == 1,
              boardPin.withUnsafeBytes({ cd_certificate_validate($0.bindMemory(to: UInt8.self).baseAddress, $0.count, 1) }) == 1
        else { throw AuthenticatedStatus.Invalid.response }
    }

    static func generate(pin: Data, epoch: Int) throws -> Self {
        var key = [UInt8](repeating: 0, count: 4096)
        var cert = [UInt8](repeating: 0, count: 4096)
        defer { _ = key.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
        var keyLength = key.count, certLength = cert.count
        guard cd_identity_generate(&key, &keyLength, &cert, &certLength) == 1 else { throw AuthenticatedStatus.Invalid.response }
        let value = Self(privateKey: Data(key.prefix(keyLength)), certificate: Data(cert.prefix(certLength)), boardPin: pin, epoch: epoch)
        try value.validate()
        return value
    }

    func createTLS() -> OpaquePointer? {
        privateKey.withUnsafeBytes { key in certificate.withUnsafeBytes { cert in boardPin.withUnsafeBytes { pin in
            cd_tls_create_owner(key.bindMemory(to: UInt8.self).baseAddress, key.count,
                                cert.bindMemory(to: UInt8.self).baseAddress, cert.count,
                                pin.bindMemory(to: UInt8.self).baseAddress, pin.count)
        } } }
    }

    func request(boardID: String, action: String, challenge: String, currentEpoch: Int, requestID: Int) throws -> Data {
        guard ["owner.enroll", "owner.recover"].contains(action), currentEpoch >= 0,
              boardID.utf8.count == 32, boardID.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              try Data.canonicalBase64URL(challenge, maximum: 32).count == 32,
              currentEpoch < Int(Int32.max), epoch == currentEpoch + 1,
              requestID > 0, requestID <= Int(UInt32.max) else { throw AuthenticatedStatus.Invalid.response }
        let proof = try signedProof(type: "cooldeck-owner-proof+jws", payload: [
            "version": 1, "board_id": boardID, "action": action, "challenge": challenge,
            "epoch": currentEpoch, "request_id": requestID, "certificate_sha256": fingerprint
        ])
        var result = try JSONSerialization.data(withJSONObject: [
            "version": 1, "id": requestID, "operation": action, "owner_certificate": certificate.base64URL, "proof": proof
        ], options: [.sortedKeys])
        result.append(10)
        guard result.count <= 32768 else { throw AuthenticatedStatus.Invalid.response }
        return result
    }

    func wifiRequest(boardID: String, challenge: String, pending: WiFiPending, password: String) throws -> Data {
        guard (1...Int(UInt32.max)).contains(pending.requestID) else { throw AuthenticatedStatus.Invalid.response }
        let parameters: [String: Any]
        switch pending.action {
        case .scan(let interface):
            guard WiFiValue.interface(interface), password.isEmpty else { throw AuthenticatedStatus.Invalid.response }
            parameters = ["interface": interface]
        case .join(let target):
            guard WiFiValue.interface(target.interface), WiFiValue.ssid(target.ssidHex) != nil,
                  target.security.accepts(password) else { throw AuthenticatedStatus.Invalid.response }
            parameters = ["interface": target.interface, "ssid_hex": target.ssidHex,
                          "security": target.security.rawValue,
                          "password": target.security == .open ? NSNull() : password as Any]
        case .saved:
            guard password.isEmpty else { throw AuthenticatedStatus.Invalid.response }
            parameters = [:]
        case .forget(let target):
            guard password.isEmpty, WiFiValue.uuid(target.id), WiFiValue.ssid(target.ssidHex) != nil
            else { throw AuthenticatedStatus.Invalid.response }
            parameters = ["connection_uuid": target.id, "ssid_hex": target.ssidHex]
        }
        return try ownerRequest(boardID: boardID, challenge: challenge, requestID: pending.requestID,
                                operation: pending.operation, parameters: parameters)
    }

    func tailscaleRequest(boardID: String, challenge: String, requestID: Int) throws -> Data {
        try ownerRequest(boardID: boardID, challenge: challenge, requestID: requestID,
                         operation: "tailscale.login", parameters: [:])
    }

    func terminalRequest(boardID: String, challenge: String, requestID: Int, columns: Int, rows: Int) throws -> Data {
        guard (1...4096).contains(columns), (1...4096).contains(rows) else { throw AuthenticatedStatus.Invalid.response }
        return try ownerRequest(boardID: boardID, challenge: challenge, requestID: requestID,
                                operation: "terminal.open", parameters: ["columns": columns, "rows": rows])
    }

    private func ownerRequest(boardID: String, challenge: String, requestID: Int,
                              operation: String, parameters: [String: Any]) throws -> Data {
        guard (1...Int(Int32.max)).contains(epoch), (1...Int(UInt32.max)).contains(requestID),
              boardID.utf8.count == 32, boardID.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              try Data.canonicalBase64URL(challenge, maximum: 32).count == 32 else { throw AuthenticatedStatus.Invalid.response }
        let proof = try signedProof(type: "cooldeck-owner-request+jws", payload: [
            "version": 1, "board_id": boardID, "operation": operation, "challenge": challenge,
            "epoch": epoch, "request_id": requestID, "certificate_sha256": fingerprint, "parameters": parameters
        ])
        var result = try JSONSerialization.data(withJSONObject: [
            "version": 1, "id": requestID, "operation": operation, "proof": proof
        ], options: [.sortedKeys])
        result.append(10)
        guard result.count <= 32768 else { throw AuthenticatedStatus.Invalid.response }
        return result
    }

    private func signedProof(type: String, payload fields: [String: Any]) throws -> String {
        let header = try JSONSerialization.data(withJSONObject: ["alg": "ES256", "typ": type], options: [.sortedKeys])
        let payload = try JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys])
        guard header.count <= 256, payload.count <= 2048 else { throw AuthenticatedStatus.Invalid.response }
        let signingInput = "\(header.base64URL).\(payload.base64URL)"
        let message = Data(signingInput.utf8)
        var signature = [UInt8](repeating: 0, count: 64)
        let signed = privateKey.withUnsafeBytes { key in message.withUnsafeBytes { bytes in
            cd_identity_sign(key.bindMemory(to: UInt8.self).baseAddress, key.count,
                             bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, &signature)
        } }
        guard signed == 1 else { throw AuthenticatedStatus.Invalid.response }
        let proof = "\(signingInput).\(Data(signature).base64URL)"
        guard proof.utf8.count <= 4096 else { throw AuthenticatedStatus.Invalid.response }
        return proof
    }
}

enum DeviceOnboardingState: String, Codable {
    case qrSaved
    case ownerPending
    case ownerVerified

    var label: String {
        switch self {
        case .qrSaved: return "QR saved · Ownership not verified"
        case .ownerPending: return "Owner key pending verification"
        case .ownerVerified: return "Owner verified"
        }
    }
}

struct VerifiedSSHAssociation: Codable, Equatable {
    let profileID: UUID
    let host: String
    let port: Int
    let fingerprint: String

    init(profile: SSHProfile) {
        profileID = profile.id
        host = profile.host
        port = profile.port
        fingerprint = profile.hostKeyFingerprint
    }

    func validate(profiles: [SSHProfile]) throws {
        guard let profile = profiles.first(where: { $0.id == profileID }),
              profile.host == host, profile.port == port,
              profile.hostKeyFingerprint == fingerprint,
              SSHProfile.canonicalFingerprint(fingerprint) != nil else {
            throw DeviceRegistry.Failure.invalidArchive
        }
    }
}

struct TailnetEndpoint: Codable, Equatable {
    let node: String?
    let addresses: [String]

    func validate() throws {
        guard node.map({ !$0.isEmpty && $0.utf8.count <= 253 && SSHProfile.safeIdentity($0) }) ?? true,
              addresses.count <= 8, Set(addresses).count == addresses.count,
              addresses.allSatisfy(WiFiValue.ip) else {
            throw DeviceRegistry.Failure.invalidArchive
        }
    }
}

struct CachedCapability: Codable, Equatable {
    let status: String
    let reason: String?

    var label: String {
        switch status {
        case "available": return "Available"
        case "unknown":
            return reason == "not_probed" ? "Not checked" : "Availability unknown"
        case "unavailable":
            switch reason {
            case "no_device_controller": return "Unavailable · No device controller"
            case "permission_denied": return "Unavailable · Permission denied"
            case "not_supported": return "Unavailable · Not supported"
            case "controller_busy": return "Unavailable · Controller in use"
            case "service_unavailable": return "Unavailable · Service not running"
            default: return "Unavailable"
            }
        default: return "Not checked"
        }
    }

    func validate() throws {
        guard ["available", "unavailable", "unknown"].contains(status),
              reason.map({
                  !$0.isEmpty && $0.utf8.count <= 64 &&
                  $0.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 95 }
              }) ?? true else {
            throw DeviceRegistry.Failure.invalidArchive
        }
    }
}

struct CachedController: Codable, Equatable {
    let id: String
    let portLabel: String?

    func validate() throws {
        guard !id.isEmpty, id.utf8.count <= 128, SSHProfile.safeIdentity(id),
              portLabel.map({ !$0.isEmpty && $0.utf8.count <= 80 && SSHProfile.safeIdentity($0) }) ?? true else {
            throw DeviceRegistry.Failure.invalidArchive
        }
    }
}

struct CachedDeviceObservation: Codable, Equatable {
    let observedAt: Date
    let lastReachableAt: Date
    let wifiName: String?
    let wifiState: String
    let tailscaleState: String
    let ownershipState: String
    let capabilities: [String: CachedCapability]
    let controllers: [CachedController]

    func validate() throws {
        let names: Set<String> = ["ble_peripheral", "network_manager", "tailscale", "openssh", "usb_recovery"]
        guard observedAt.timeIntervalSince1970 >= 0, lastReachableAt.timeIntervalSince1970 >= 0,
              wifiName.map({ !$0.isEmpty && $0.utf8.count <= 128 && SSHProfile.safeIdentity($0) }) ?? true,
              wifiState.utf8.count <= 64, tailscaleState.utf8.count <= 64,
              ["unclaimed", "owned"].contains(ownershipState),
              Set(capabilities.keys) == names, controllers.count <= 32 else {
            throw DeviceRegistry.Failure.invalidArchive
        }
        try capabilities.values.forEach { try $0.validate() }
        try controllers.forEach { try $0.validate() }
    }
}

struct DeviceDisplayState: Equatable {
    let onboarding: DeviceOnboardingState
    let bleIdentifier: UUID?
    let verifiedSSH: VerifiedSSHAssociation?
    let tailnet: TailnetEndpoint?
    let observation: CachedDeviceObservation?
    let checking: Bool

    func reachabilityLabel(reference: Date = Date()) -> String {
        if checking { return "Checking reachability…" }
        guard let last = observation?.lastReachableAt else { return "Unavailable · Never reached" }
        return "Offline · Last seen \(Self.relativeTime(from: last, to: reference))"
    }

    func capabilitySummary(reference: Date = Date()) -> String {
        if checking { return "Checking capabilities…" }
        guard let observation else { return "Capabilities not checked" }
        let labels = [
            ("openssh", "SSH"), ("ble_peripheral", "BLE recovery"),
            ("usb_recovery", "USB Ethernet"), ("network_manager", "Wi-Fi management"),
            ("tailscale", "Tailscale")
        ].compactMap { observation.capabilities[$0.0]?.status == "available" ? $0.1 : nil }
        let checked = Self.relativeTime(from: observation.observedAt, to: reference)
        return labels.isEmpty ? "No capabilities reported available · Checked \(checked)" :
            "\(labels.joined(separator: ", ")) available · Checked \(checked)"
    }

    private static func relativeTime(from date: Date, to reference: Date) -> String {
        let seconds = max(0, Int(reference.timeIntervalSince(date)))
        if seconds < 60 { return "just now" }
        if seconds < 3600 { return "\(seconds / 60) min ago" }
        if seconds < 86_400 { return "\(seconds / 3600) hr ago" }
        return "\(seconds / 86_400) days ago"
    }
}

struct KnownDevice: Codable, Identifiable, Hashable {
    let id: String
    let name: String
    let addedAt: Date
}

/// One Keychain item makes record + credential insertion/deletion atomic. No ordinary
/// device-list file contains credentials, and a failed save never changes visible state.
@MainActor
final class DeviceRegistry: ObservableObject {
    private struct Entry: Codable {
        let device: KnownDevice
        let bootstrapSecret: Data
        var active: OwnerCredential? = nil
        var pending: OwnerCredential? = nil
        var sshProfiles: [SSHProfile] = []
        var onboarding: DeviceOnboardingState = .qrSaved
        var bleIdentifier: UUID? = nil
        var verifiedSSH: VerifiedSSHAssociation? = nil
        var tailnet: TailnetEndpoint? = nil
        var observation: CachedDeviceObservation? = nil
        private(set) var profilesPresent = true
        private(set) var displayFieldsPresent = true

        enum CodingKeys: String, CodingKey {
            case device, bootstrapSecret, active, pending, sshProfiles
            case onboarding, bleIdentifier, verifiedSSH, tailnet, observation
        }

        init(device: KnownDevice, bootstrapSecret: Data) {
            self.device = device
            self.bootstrapSecret = bootstrapSecret
        }

        init(from decoder: Decoder) throws {
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            device = try fields.decode(KnownDevice.self, forKey: .device)
            bootstrapSecret = try fields.decode(Data.self, forKey: .bootstrapSecret)
            guard device.id.utf8.count == 32, device.id.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
                  !device.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, device.name.count <= 80,
                  bootstrapSecret.count == 32 else { throw Failure.invalidArchive }
            active = fields.contains(.active) ? try fields.decode(OwnerCredential.self, forKey: .active) : nil
            pending = fields.contains(.pending) ? try fields.decode(OwnerCredential.self, forKey: .pending) : nil
            profilesPresent = fields.contains(.sshProfiles)
            sshProfiles = profilesPresent ? try fields.decode([SSHProfile].self, forKey: .sshProfiles) : []
            displayFieldsPresent = fields.contains(.onboarding) && fields.contains(.bleIdentifier) &&
                fields.contains(.verifiedSSH) && fields.contains(.tailnet) && fields.contains(.observation)
            onboarding = fields.contains(.onboarding) ? try fields.decode(DeviceOnboardingState.self, forKey: .onboarding) :
                (pending != nil ? .ownerPending : active != nil ? .ownerVerified : .qrSaved)
            bleIdentifier = try fields.decodeIfPresent(UUID.self, forKey: .bleIdentifier)
            verifiedSSH = fields.contains(.verifiedSSH) ?
                try fields.decodeIfPresent(VerifiedSSHAssociation.self, forKey: .verifiedSSH) :
                sshProfiles.last.map(VerifiedSSHAssociation.init)
            tailnet = try fields.decodeIfPresent(TailnetEndpoint.self, forKey: .tailnet)
            observation = try fields.decodeIfPresent(CachedDeviceObservation.self, forKey: .observation)
            guard sshProfiles.count <= 4, Set(sshProfiles.map(\.id)).count == sshProfiles.count,
                  onboarding == (pending != nil ? .ownerPending : active != nil ? .ownerVerified : .qrSaved) else {
                throw Failure.invalidArchive
            }
            try active?.validate()
            try pending?.validate()
            try sshProfiles.forEach { try $0.validate() }
            try verifiedSSH?.validate(profiles: sshProfiles)
            try tailnet?.validate()
            try observation?.validate()
            if let active, let pending {
                guard active.boardPin == pending.boardPin, pending.epoch > active.epoch else { throw Failure.invalidArchive }
            }
        }

        func encode(to encoder: Encoder) throws {
            var fields = encoder.container(keyedBy: CodingKeys.self)
            try fields.encode(device, forKey: .device)
            try fields.encode(bootstrapSecret, forKey: .bootstrapSecret)
            try fields.encodeIfPresent(active, forKey: .active)
            try fields.encodeIfPresent(pending, forKey: .pending)
            try fields.encode(sshProfiles, forKey: .sshProfiles)
            try fields.encode(onboarding, forKey: .onboarding)
            if let bleIdentifier { try fields.encode(bleIdentifier, forKey: .bleIdentifier) }
            else { try fields.encodeNil(forKey: .bleIdentifier) }
            if let verifiedSSH { try fields.encode(verifiedSSH, forKey: .verifiedSSH) }
            else { try fields.encodeNil(forKey: .verifiedSSH) }
            if let tailnet { try fields.encode(tailnet, forKey: .tailnet) }
            else { try fields.encodeNil(forKey: .tailnet) }
            if let observation { try fields.encode(observation, forKey: .observation) }
            else { try fields.encodeNil(forKey: .observation) }
        }
    }
    private struct Archive: Codable {
        let version: Int
        let entries: [Entry]

        init(version: Int, entries: [Entry]) {
            self.version = version; self.entries = entries
        }
        init(from decoder: Decoder) throws {
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            version = try fields.decode(Int.self, forKey: .version)
            entries = try fields.decode([Entry].self, forKey: .entries)
            guard [1, 2, 3, 4].contains(version),
                  version != 3 || entries.allSatisfy(\.profilesPresent),
                  version != 4 || entries.allSatisfy({ $0.profilesPresent && $0.displayFieldsPresent }) else {
                throw Failure.invalidArchive
            }
        }
    }
    enum Failure: LocalizedError {
        case unavailable, invalidArchive, duplicate, invalidName, full
        var errorDescription: String? {
            switch self {
            case .unavailable: return "Secure storage is unavailable. Unlock this iPhone and try again. No local changes were saved."
            case .invalidArchive: return "The saved registry could not be read. It has not been replaced or deleted."
            case .duplicate: return "This board is already saved. Its recovery credential has not been replaced."
            case .invalidName: return "Enter a device name between 1 and 80 characters."
            case .full: return "The local registry is full. Forget an unused device before adding another."
            }
        }
    }
    @Published private(set) var devices: [KnownDevice] = []
    @Published private(set) var loadError: String?
    @Published private(set) var loaded = false
    private var entries: [Entry] = []
    @Published private(set) var checkingDeviceIDs: Set<String> = []
    // Isolated persistence seam for host fault injection; the app always uses Keychain.
    private let storageOverride: (read: () throws -> Data?, write: (Data?) throws -> Void)?
    private let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "app.cooldeck.local-registry.v1",
        kSecAttrAccount as String: "devices",
        kSecAttrSynchronizable as String: false
    ]

    init() { storageOverride = nil; reload() }
    init(readArchive: @escaping () throws -> Data?, writeArchive: @escaping (Data?) throws -> Void) {
        storageOverride = (readArchive, writeArchive)
        reload()
    }

    func reload() {
        do {
            let data: Data?
            if let storageOverride {
                data = try storageOverride.read()
            } else {
                var request = query
                request[kSecReturnData as String] = true
                request[kSecMatchLimit as String] = kSecMatchLimitOne
                var result: CFTypeRef?
                let status = SecItemCopyMatching(request as CFDictionary, &result)
                if status == errSecItemNotFound { data = nil }
                else {
                    guard status == errSecSuccess, let value = result as? Data else { throw Failure.unavailable }
                    data = value
                }
            }
            let restored: [Entry]
            if let data {
                guard data.count <= 4 * 1024 * 1024,
                      let archive = try? JSONDecoder().decode(Archive.self, from: data),
                      archive.entries.count <= 100,
                      Set(archive.entries.map { $0.device.id }).count == archive.entries.count,
                      archive.entries.allSatisfy({ $0.bootstrapSecret.count == 32 }) else { throw Failure.invalidArchive }
                restored = archive.entries
                if archive.version < 4 { try save(restored) }
            } else { restored = [] }
            entries = restored
            devices = restored.map(\.device)
            loaded = true
            loadError = nil
        } catch {
            loaded = false
            loadError = error.localizedDescription
        }
    }

    @discardableResult
    func add(name: String, qr: EnrollmentQR) throws -> KnownDevice {
        guard loaded else { throw Failure.unavailable }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 80 else { throw Failure.invalidName }
        guard !entries.contains(where: { $0.device.id == qr.boardID }) else { throw Failure.duplicate }
        guard entries.count < 100 else { throw Failure.full }
        let device = KnownDevice(id: qr.boardID, name: trimmed, addedAt: Date())
        try save(entries + [Entry(device: device, bootstrapSecret: qr.secret)])
        return device
    }

    func connectionCredential(for device: KnownDevice) throws -> Data {
        // Recheck Keychain availability rather than using stale unlocked-memory state.
        reload()
        guard loaded, let entry = entries.first(where: { $0.device.id == device.id }) else {
            throw Failure.unavailable
        }
        return entry.bootstrapSecret
    }

    func ownerCredential(for device: KnownDevice) throws -> OwnerCredential? {
        reload()
        guard loaded, let entry = entries.first(where: { $0.device.id == device.id }) else { throw Failure.unavailable }
        return entry.pending ?? entry.active
    }

    func hasPending(_ device: KnownDevice) -> Bool {
        entries.first(where: { $0.device.id == device.id })?.pending != nil
    }

    func sshProfiles(for device: KnownDevice) throws -> [SSHProfile] {
        reload()
        guard loaded, let entry = entries.first(where: { $0.device.id == device.id }) else { throw Failure.unavailable }
        return entry.sshProfiles
    }
    /// Render-safe derived state. Unlike `sshProfiles(for:)`, this never
    /// synchronously reloads Keychain or publishes while SwiftUI builds a view.
    func hasSSHProfile(_ device: KnownDevice) -> Bool {
        entries.first(where: { $0.device.id == device.id })?.sshProfiles.isEmpty == false
    }
    /// Render-safe cached display data. This never reads Keychain or publishes.
    func displayState(for device: KnownDevice) -> DeviceDisplayState? {
        guard let entry = entries.first(where: { $0.device.id == device.id }) else { return nil }
        return DeviceDisplayState(onboarding: entry.onboarding, bleIdentifier: entry.bleIdentifier,
                                  verifiedSSH: entry.verifiedSSH, tailnet: entry.tailnet,
                                  observation: entry.observation, checking: checkingDeviceIDs.contains(device.id))
    }

    func beginObservation(for device: KnownDevice) {
        guard entries.contains(where: { $0.device.id == device.id }) else { return }
        checkingDeviceIDs.insert(device.id)
    }

    func endObservation(for device: KnownDevice) {
        checkingDeviceIDs.remove(device.id)
    }

    func recordObservation(_ status: AuthenticatedStatus, for device: KnownDevice,
                           bleIdentifier: UUID?, tailnet: TailnetEndpoint? = nil,
                           at date: Date = Date()) throws {
        guard loaded, status.board_id == device.id,
              let index = entries.firstIndex(where: { $0.device.id == device.id }) else {
            throw Failure.invalidArchive
        }
        let connectedWiFi = status.wifi.devices?.first(where: { $0.state == 100 })
        let capabilities = status.capabilities.capabilities.mapValues {
            CachedCapability(status: $0.status, reason: $0.reason)
        }
        let controllers = status.capabilities.controllers.map {
            CachedController(id: $0.id, portLabel: $0.port_label)
        }
        let observation = CachedDeviceObservation(
            observedAt: date, lastReachableAt: date,
            wifiName: connectedWiFi.map(\.networkName), wifiState: status.wifi.label,
            tailscaleState: status.tailscale.state, ownershipState: status.ownership.state,
            capabilities: capabilities, controllers: controllers
        )
        try observation.validate()
        try tailnet?.validate()
        var updated = entries
        updated[index].bleIdentifier = bleIdentifier ?? updated[index].bleIdentifier
        updated[index].tailnet = tailnet ?? updated[index].tailnet
        updated[index].observation = observation
        try save(updated)
        checkingDeviceIDs.remove(device.id)
    }


    func saveSSHProfile(_ profile: SSHProfile, for device: KnownDevice) throws {
        reload()
        try profile.validate()
        guard loaded, let index = entries.firstIndex(where: { $0.device.id == device.id }) else { throw Failure.unavailable }
        var updated = entries
        let existing = updated[index].sshProfiles.firstIndex(where: { $0.id == profile.id })
        if existing == nil && updated[index].sshProfiles.count >= 4 { throw Failure.full }
        if let existing { updated[index].sshProfiles[existing] = profile } else { updated[index].sshProfiles.append(profile) }
        updated[index].verifiedSSH = VerifiedSSHAssociation(profile: profile)
        try save(updated)
    }

    func removeSSHProfile(_ profile: SSHProfile, for device: KnownDevice) throws {
        reload()
        guard loaded, let index = entries.firstIndex(where: { $0.device.id == device.id }) else { throw Failure.unavailable }
        var updated = entries
        updated[index].sshProfiles.removeAll { $0.id == profile.id }
        if updated[index].verifiedSSH?.profileID == profile.id {
            updated[index].verifiedSSH = updated[index].sshProfiles.last.map(VerifiedSSHAssociation.init)
        }
        try save(updated)
    }

    func checkPin(_ pin: Data, for device: KnownDevice) throws {
        guard loaded, let entry = entries.first(where: { $0.device.id == device.id }) else { throw Failure.unavailable }
        if let saved = entry.pending ?? entry.active, saved.boardPin != pin { throw Failure.invalidArchive }
    }

    func stage(_ proposed: OwnerCredential, for device: KnownDevice, observed: AuthenticatedStatus) throws {
        reload()
        try proposed.validate()
        try checkPin(proposed.boardPin, for: device)
        guard observed.board_id == device.id, observed.authorization == "bootstrap-read-only",
              observed.ownership.epoch < Int(Int32.max), proposed.epoch == observed.ownership.epoch + 1,
              observed.ownership.owner_fingerprint != proposed.fingerprint,
              try observed.ownership.boardPin == proposed.boardPin else { throw Failure.invalidArchive }
        guard let index = entries.firstIndex(where: { $0.device.id == device.id }) else { throw Failure.invalidArchive }
        if let pending = entries[index].pending {
            guard pending.privateKey == proposed.privateKey, pending.certificate == proposed.certificate,
                  pending.boardPin == proposed.boardPin, proposed.epoch >= pending.epoch else { throw Failure.invalidArchive }
        }
        if let active = entries[index].active, proposed.epoch <= active.epoch { throw Failure.invalidArchive }
        var updated = entries
        updated[index].pending = proposed
        updated[index].onboarding = .ownerPending
        try save(updated)
    }

    func confirm(_ credential: OwnerCredential, status: AuthenticatedStatus, for device: KnownDevice) throws {
        reload()
        guard loaded, status.authorization == "owner", status.ownership.state == "owned",
              status.ownership.epoch == credential.epoch, status.ownership.owner_fingerprint == credential.fingerprint,
              try status.ownership.boardPin == credential.boardPin,
              let index = entries.firstIndex(where: { $0.device.id == device.id }) else { throw Failure.invalidArchive }
        if let pending = entries[index].pending {
            guard pending == credential else { throw Failure.invalidArchive }
            var updated = entries
            updated[index].active = pending
            updated[index].pending = nil
            updated[index].onboarding = .ownerVerified
            try save(updated)
        } else {
            guard entries[index].active == credential else { throw Failure.invalidArchive }
        }
    }
    func forget(_ device: KnownDevice) throws {
        guard loaded else { throw Failure.unavailable }
        try save(entries.filter { $0.device.id != device.id })
    }

    private func save(_ updated: [Entry]) throws {
        let data = updated.isEmpty ? nil : try JSONEncoder().encode(Archive(version: 4, entries: updated))
        guard data == nil || data!.count <= 4 * 1024 * 1024 else { throw Failure.invalidArchive }
        if let storageOverride {
            try storageOverride.write(data)
        } else if updated.isEmpty {
            let status = SecItemDelete(query as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure.unavailable }
        } else if let data {
            let changes: [String: Any] = [kSecValueData as String: data]
            let status = SecItemUpdate(query as CFDictionary, changes as CFDictionary)
            if status == errSecItemNotFound {
                var item = query
                item[kSecValueData as String] = data
                item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
                guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw Failure.unavailable }
            } else if status != errSecSuccess { throw Failure.unavailable }
        }
        entries = updated
        devices = updated.map(\.device)
        checkingDeviceIDs = checkingDeviceIDs.intersection(Set(updated.map(\.device.id)))
    }
}
