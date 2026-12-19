import Foundation

// Host-only deterministic Keychain-archive seam. No real Keychain, Bluetooth, network, or board access.
@main
struct RegistryRegression {
    enum Fault: Error { case write }

    @MainActor static func main() throws {
        let board = "00112233445566778899aabbccddeeff"
        let secret = Data(0..<32)
        let profile = SSHProfile(
            id: UUID(uuidString: "11111111-2222-3333-4444-555555555555")!,
            host: "100.64.0.10",
            port: 22,
            username: "fixture",
            authentication: .none,
            hostKeyFingerprint: "SHA256:" + Data(repeating: 0, count: 32).base64EncodedString()
        )
        try profile.validate()
        let profileObject = try JSONSerialization.jsonObject(with: JSONEncoder().encode(profile))
        var archive: Data? = try JSONSerialization.data(withJSONObject: [
            "version": 3,
            "entries": [[
                "device": ["id": board, "name": "Migration fixture", "addedAt": 0],
                "bootstrapSecret": secret.base64EncodedString(),
                "sshProfiles": [profileObject]
            ]]
        ])
        let originalSecret = secret.base64EncodedString()
        var reads = 0
        var rejectWrites = false
        func makeRegistry() -> DeviceRegistry {
            DeviceRegistry(readArchive: {
                reads += 1
                return archive
            }, writeArchive: { updated in
                if rejectWrites { throw Fault.write }
                archive = updated
            })
        }

        let registry = makeRegistry()
        precondition(registry.loaded && registry.devices.count == 1)
        let device = registry.devices[0]
        let migrated = try JSONSerialization.jsonObject(with: archive!) as! [String: Any]
        precondition(migrated["version"] as? Int == 4)
        let migratedEntry = (migrated["entries"] as! [[String: Any]])[0]
        precondition(migratedEntry["bootstrapSecret"] as? String == originalSecret)
        precondition((migratedEntry["sshProfiles"] as? [Any])?.count == 1)
        precondition(migratedEntry["onboarding"] as? String == "qrSaved")
        precondition(migratedEntry.keys.contains("bleIdentifier") && migratedEntry["bleIdentifier"] is NSNull)
        precondition(migratedEntry.keys.contains("tailnet") && migratedEntry["tailnet"] is NSNull)
        precondition(migratedEntry.keys.contains("observation") && migratedEntry["observation"] is NSNull)

        let readsAfterMigration = reads
        for _ in 0..<100 {
            let display = registry.displayState(for: device)
            precondition(display?.verifiedSSH?.fingerprint == profile.hostKeyFingerprint)
            precondition(display?.onboarding == .qrSaved)
            precondition(display?.reachabilityLabel(reference: Date(timeIntervalSince1970: 4_660)) == "Unavailable · Never reached")
        }
        precondition(reads == readsAfterMigration, "Render-safe access unexpectedly reloaded storage")

        registry.beginObservation(for: device)
        precondition(registry.displayState(for: device)?.reachabilityLabel() == "Checking reachability…")
        precondition(registry.displayState(for: device)?.capabilitySummary() == "Checking capabilities…")
        precondition(reads == readsAfterMigration)

        let observationDate = Date(timeIntervalSince1970: 1_000)
        let status = try parsedStatus(board: board)
        let bluetooth = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!
        let tailnet = TailnetEndpoint(node: "fixture.tailnet.ts.net", addresses: ["100.64.0.10", "fd7a:115c:a1e0::10"])
        try registry.recordObservation(status, for: device, bleIdentifier: bluetooth, tailnet: tailnet, at: observationDate)
        let display = registry.displayState(for: device)!
        precondition(!display.checking && display.bleIdentifier == bluetooth && display.tailnet == tailnet)
        precondition(display.reachabilityLabel(reference: Date(timeIntervalSince1970: 4_660)) == "Offline · Last seen 1 hr ago")
        precondition(display.capabilitySummary(reference: Date(timeIntervalSince1970: 4_660)).contains("SSH, BLE recovery"))
        precondition(display.observation?.capabilities["usb_recovery"]?.label == "Unavailable · No device controller")
        precondition(display.observation?.controllers.first?.portLabel == "OTG port")
        precondition(reads == readsAfterMigration)

        let stableArchive = archive
        rejectWrites = true
        do {
            try registry.recordObservation(status, for: device, bleIdentifier: UUID(), at: Date(timeIntervalSince1970: 2_000))
            fatalError("Failed archive write changed visible cached state")
        } catch { }
        precondition(archive == stableArchive)
        precondition(registry.displayState(for: device)?.bleIdentifier == bluetooth)
        rejectWrites = false

        let restarted = makeRegistry()
        let restored = restarted.displayState(for: restarted.devices[0])!
        precondition(restored.bleIdentifier == bluetooth && restored.tailnet == tailnet)
        precondition(restored.verifiedSSH?.profileID == profile.id)
        precondition(restored.observation?.observedAt == observationDate)
        let restoredSecret = try restarted.connectionCredential(for: restarted.devices[0])
        precondition(restoredSecret == secret)

        var poisoned = try JSONSerialization.jsonObject(with: archive!) as! [String: Any]
        var poisonedEntries = poisoned["entries"] as! [[String: Any]]
        poisonedEntries[0]["verifiedSSH"] = [
            "profileID": profile.id.uuidString,
            "host": "wrong.example",
            "port": 22,
            "fingerprint": profile.hostKeyFingerprint
        ]
        poisoned["entries"] = poisonedEntries
        let poisonedData = try JSONSerialization.data(withJSONObject: poisoned)
        let rejected = DeviceRegistry(readArchive: { poisonedData }, writeArchive: { _ in fatalError("Invalid archive was overwritten") })
        precondition(!rejected.loaded && rejected.devices.isEmpty)

        print("PASS: v3-to-v4 lossless migration, atomic cached observation, strict association, and render-safe access")
    }

    private static func parsedStatus(board: String) throws -> AuthenticatedStatus {
        let capabilities: [String: Any] = [
            "ble_peripheral": ["status": "available"],
            "network_manager": ["status": "available"],
            "tailscale": ["status": "available"],
            "openssh": ["status": "available"],
            "usb_recovery": ["status": "unavailable", "reason": "no_device_controller"]
        ]
        let response: [String: Any] = [
            "version": 1,
            "id": 1,
            "ok": true,
            "board_id": board,
            "authorization": "bootstrap-read-only",
            "ownership": [
                "state": "unclaimed",
                "epoch": 0,
                "challenge": Data(repeating: 1, count: 32).base64URL,
                "board_certificate": Data("synthetic-registry-only".utf8).base64URL,
                "owner_fingerprint": NSNull()
            ],
            "capabilities": [
                "version": 1,
                "capabilities": capabilities,
                "controllers": [["id": "fixture-controller", "port_label": "OTG port"]]
            ],
            "wifi": [
                "devices": [["interface": "wlan0", "state": 100, "ssid_hex": "576f726b73686f70"]]
            ],
            "tailscale": ["state": "connected"],
            "ssh": ["state": "owner_required", "reason": "owner_authorization_required"]
        ]
        return try AuthenticatedStatus.parse(
            JSONSerialization.data(withJSONObject: response),
            boardID: board,
            requestID: 1,
            mode: .bootstrap
        )
    }
}
