import SwiftUI

/// This entry point belongs only to WiFiFixture.xcodeproj: no BLE, C bridge,
/// registry, credentials, network transport or production launch flags are linked.
@main
struct WiFiFixtureApp: App {
    var body: some Scene { WindowGroup { WiFiFixtureScreen() } }
}

@MainActor
struct WiFiFixtureScreen: View {
    @StateObject private var model = WiFiManagement()
    @State private var scenario = "connected"
    @State private var nextID = 0
    @State private var reconnectAt: Date?
    @State private var removedProfiles: Set<String> = []
    @State private var connected = false
    @State private var eventSequence = 0
    @State private var lastSample: Data?
    @State private var operationStartedAt: Date?
    private let board = "00112233445566778899aabbccddeeff"
    private func observed(ssid: String = "43616665", state: Int = 100) -> [String: Any] {
        ["devices": [["interface": "wlan0", "state": state, "managed": true, "state_reason": [state,0],
                      "ssid_hex": state == 100 ? ssid as Any : NSNull(),
                      "connection_uuid": state == 100 ? "11111111-2222-3333-4444-555555555555" as Any : NSNull(),
                      "addresses": state == 100 ? [["address": "192.0.2.2", "prefix": 24]] : []]]]
    }
    private func refresh() {
        if !connected { nextID = 0; eventSequence = 0; lastSample = nil; connected = true }
        observeFixture()
    }
    private func fixtureObservation() -> [String: Any] {
        let state: Int
        if case .join = model.pending?.action {
            state = Date().timeIntervalSince(operationStartedAt ?? Date()) < 2 ? 60 : 70
        } else {
            state = removedProfiles.contains("11111111-2222-3333-4444-555555555555") ? 30 : reconnectAt.map { Date() < $0 ? 70 : 100 } ?? 100
        }
        return observed(ssid: reconnectAt == nil ? "43616665" : "5361766564", state: state)
    }
    private func observeFixture() {
        do { model.observe(try WiFiObservation.parse(fixtureObservation()), owner: true, capability: true) }
        catch { fatalError("Invalid isolated observation fixture") }
    }
    private func stream() {
        guard connected else { return }
        do {
            let pending = model.pending
            var envelope: [String: Any] = ["version": 1, "event": "wifi.update", "board_id": board,
                "authorization": "owner", "challenge": String(repeating: "A", count: 43), "epoch": 1,
                "request_id": pending.map { $0.requestID as Any } ?? NSNull(),
                "operation": pending.map { $0.operation as Any } ?? NSNull(),
                "phase": pending == nil ? "observed" : "running", "wifi": fixtureObservation()]
            let sample = try JSONSerialization.data(withJSONObject: envelope, options: [.sortedKeys])
            guard sample != lastSample else { return }
            envelope["sequence"] = eventSequence + 1
            let event = try WiFiEvent.parseIfPresent(JSONSerialization.data(withJSONObject: envelope),
                boardID: board, mode: .owner, challenge: String(repeating: "A", count: 43), epoch: 1,
                previousSequence: eventSequence, pending: pending)!
            eventSequence = event.sequence; lastSample = sample
            model.receive(event)
        } catch { fatalError("Invalid isolated event fixture") }
    }
    private func respond(_ pending: WiFiPending, content: [String: Any]) {
        var envelope: [String: Any] = ["version": 1, "id": pending.requestID, "ok": true, "board_id": board,
                                        "authorization": "owner", "operation": pending.operation]
        envelope.merge(content) { _, new in new }
        do {
            let bytes = try JSONSerialization.data(withJSONObject: envelope)
            let reply = try WiFiReply.parse(bytes, boardID: board, mode: .owner, pending: pending)
            try model.receive(reply, for: pending)
            lastSample = nil
        } catch { fatalError("Invalid isolated response fixture") }
    }
    private func scan() {
        do {
            nextID += 1
            let pending = try model.begin(requestID: nextID, action: .scan(model.interface))
            let empty = scenario == "empty"
            Task { @MainActor in
                try? await Task.sleep(nanoseconds: 600_000_000)
                guard model.pending == pending else { return }
                if scenario == "permission" { respond(pending, content: ["ok": false, "error": "permission_denied"]); return }
                let networks: [[String: Any]] = [
                    ["ssid_hex": "43616665", "bssid": "01:02:03:04:05:06", "strength": 90, "frequency": 2412, "flags": 1, "wpa_flags": 0, "rsn_flags": 256],
                    ["ssid_hex": "d09ad0b0d184d0b5", "bssid": "01:02:03:04:05:07", "strength": 80, "frequency": 5180, "flags": 1, "wpa_flags": 0, "rsn_flags": 1280],
                    ["ssid_hex": "4775657374", "bssid": "01:02:03:04:05:08", "strength": 70, "frequency": 2412, "flags": 0, "wpa_flags": 0, "rsn_flags": 0],
                    ["ssid_hex": "456e7465727072697365", "bssid": "01:02:03:04:05:09", "strength": 60, "frequency": 5180, "flags": 1, "wpa_flags": 0, "rsn_flags": 512]
                ]
                respond(pending, content: ["scan": ["interface": "wlan0", "networks": empty ? [] : networks, "truncated": false]])
            }
        } catch { fatalError("Invalid isolated scan transition") }
    }
    private func saved() {
        do {
            nextID += 1
            let pending = try model.begin(requestID: nextID, action: .saved)
            if scenario == "permission" { respond(pending, content: ["ok": false, "error": "permission_denied"]); return }
            let values: [[String: Any]] = [
                ["connection_uuid": "11111111-2222-3333-4444-555555555555", "ssid_hex": "43616665", "interface": "wlan0", "active": true],
                ["connection_uuid": "22222222-2222-3333-4444-555555555555", "ssid_hex": "4775657374", "interface": NSNull(), "active": false]
            ]
            respond(pending, content: ["saved": ["profiles": scenario == "empty" ? [] : values.filter { !removedProfiles.contains($0["connection_uuid"] as! String) }, "truncated": false]])
        } catch { fatalError("Invalid isolated saved-profile transition") }
    }

    private func confirm(_ confirmation: WiFiManagement.Confirmation) {
        do {
            nextID += 1
            let pending = try model.begin(requestID: nextID, action: confirmation.action, confirmed: confirmation)
            operationStartedAt = Date()
            model.clearSecrets()
            if case .forget(let profile) = confirmation.action {
                Task { @MainActor in
                    try? await Task.sleep(nanoseconds: 1_000_000_000)
                    guard model.pending == pending else { return }
                    if scenario == "lost" { connected = false; model.disconnect(); return }
                    let outcome = scenario == "unknown" ? "unknown" : scenario == "failed" ? "failed" : "forgotten"
                    if outcome == "forgotten" { removedProfiles.insert(profile.id) }
                    let state = removedProfiles.contains("11111111-2222-3333-4444-555555555555") ? 30 : 100
                    respond(pending, content: ["forget": [
                        "connection_uuid": profile.id, "success": outcome == "forgotten", "outcome": outcome,
                        "error": outcome == "forgotten" ? NSNull() : (outcome == "unknown" ? "outcome_unknown" : "permission_denied") as Any,
                        "profile_absent": outcome == "unknown" ? NSNull() : (outcome == "forgotten") as Any,
                        "active_absent": outcome == "unknown" ? NSNull() : (outcome == "forgotten" || !profile.active) as Any,
                        "observed": observed(state: state)
                    ]])
                }
                return
            }
            guard case .join(let target) = confirmation.action else { fatalError("Non-mutation confirmation") }
            let outcome = scenario == "reconnect" ? "failed" : ["failed", "unknown", "lost"].contains(scenario) ? scenario : "connected"
            reconnectAt = nil
            Task { @MainActor in
                try? await Task.sleep(nanoseconds: 4_000_000_000)
                guard model.pending == pending else { return }
                if outcome == "lost" { connected = false; model.disconnect(); return }
                if scenario == "reconnect" { reconnectAt = Date().addingTimeInterval(2) }
                respond(pending, content: ["join": ["success": outcome == "connected", "outcome": outcome,
                                                      "error": outcome == "connected" ? NSNull() : (outcome == "unknown" ? "activation_timeout" : "activation_failed") as Any,
                                                      "observed": observed(ssid: target.ssidHex, state: outcome == "connected" ? 100 : 30)]])
            }
        } catch { fatalError("Invalid isolated confirmation transition") }
    }
    var body: some View {
        VStack(spacing: 0) {
            Text("ISOLATED UI FIXTURE · NO NETWORK OPERATIONS").font(.caption).padding()
            Picker("Fixture result", selection: $scenario) {
                ForEach(["connected", "failed", "unknown", "lost", "empty", "permission", "reconnect"], id: \.self) { Text($0).tag($0) }
            }.disabled(model.busy)
            HStack {
                Button("Fixture disconnect") { connected = false; model.disconnect() }
                Button("Fixture owner reconnect", action: refresh).disabled(model.busy)
            }.font(.caption)
            WiFiManagementView(model: model, otherOperationBusy: false, scan: scan, saved: saved, confirm: confirm, refresh: refresh)
        }.onAppear(perform: refresh)
        .task {
            while !Task.isCancelled {
                stream()
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }
}
