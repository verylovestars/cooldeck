import SwiftUI

enum DeviceRegistry {
    enum Failure: Error { case invalidArchive }
}

@main
struct TerminalUXFixtureApp: App {
    var body: some Scene {
        WindowGroup {
            if ProcessInfo.processInfo.arguments.contains("--legacy-owner-status") {
                LegacyOwnerStatusFixture()
            } else {
                TerminalFixtureRoot()
            }
        }
    }
}

@MainActor
private struct TerminalFixtureRoot: View {
    @StateObject private var terminal = TerminalManagement()
    private let context = OwnerSessionContext(
        session: UUID(), boardID: "00112233445566778899aabbccddeeff", epoch: 1,
        fingerprint: String(repeating: "a", count: 64),
        challenge: Data(repeating: 7, count: 32).base64URL)

    var body: some View {
        RecoveryTerminalView(
            model: terminal,
            otherOperationBusy: false,
            confirm: { confirmation in
                do {
                    try open(confirmation)
                    Task {
                        do { try await renderFixtureOutput() }
                        catch { fatalError("Invalid terminal render fixture: \(error)") }
                    }
                } catch { fatalError("Invalid terminal consent fixture: \(error)") }
            }
        )
        .task {
            let arguments = ProcessInfo.processInfo.arguments
            guard arguments.contains("--owner-ready") ||
                    arguments.contains("--ble-active") ||
                    arguments.contains("--ble-ended") else { return }
            terminal.sendFrame = { _ in true }
            terminal.observe(context: context)
            guard arguments.contains("--ble-active") || arguments.contains("--ble-ended") else { return }
            do {
                try open(context)
                if arguments.contains("--ble-ended") {
                    _ = try terminal.receiveFrame(event(kind: 5, sequence: 0, payload: Data([1])))
                } else {
                    try await renderFixtureOutput()
                }
            } catch { fatalError("Invalid terminal fixture: \(error)") }
        }
    }

    private func open(_ confirmation: OwnerSessionContext) throws {
        terminal.prepareConfirmation()
        let pending = try terminal.begin(requestID: 2, confirmed: confirmation)
        let response = try JSONSerialization.data(withJSONObject: [
            "version": 1, "id": 2, "ok": true, "board_id": confirmation.boardID,
            "authorization": "owner", "operation": "terminal.open",
            "terminal": ["stream": 2, "columns": 80, "rows": 24]
        ])
        try terminal.receiveOpen(response, for: pending)
    }

    private func renderFixtureOutput() async throws {
        try await Task.sleep(nanoseconds: 300_000_000)
        guard terminal.active else { return }
        _ = try terminal.receiveFrame(event(
            kind: 2, sequence: 0,
            payload: Data("cooldeck-admin@workshop:~$ whoami\r\ncooldeck-admin\r\n".utf8)
        ))
    }

    private func event(kind: UInt8, sequence: UInt32, payload: Data) throws -> Data {
        let frame = try TerminalFrame(kind: kind, stream: 2, sequence: sequence, payload: payload).encoded()
        return try JSONSerialization.data(withJSONObject: [
            "version": 1, "event": "terminal.frame", "board_id": context.boardID,
            "authorization": "owner", "frame": frame.base64URL
        ])
    }
}

private struct LegacyOwnerStatusFixture: View {
    var body: some View {
        NavigationStack {
            List {
                NavigationLink("Workshop Zero") {
                    LegacyOwnerDetailFixture()
                }
            }
            .navigationTitle("Devices")
        }
    }
}

private struct LegacyOwnerDetailFixture: View {
    private let ssh = AuthenticatedStatus.SSH.legacyMetadataUnavailable

    var body: some View {
        List {
            Section {
                Text("Connected · Verified owner · Legacy v1 status accepted")
                    .foregroundStyle(.secondary)
            }
            Section("Terminal") {
                Text("Bluetooth · Ready · Verified current owner")
                Text("Automatic SSH blocked · This board status predates trusted route and host-key metadata.")
                    .foregroundStyle(.secondary)
                Text("No route, account, host-key pin, or SSH trust was inferred.")
                    .foregroundStyle(.secondary)
                Button("Open verified SSH") {}
                    .disabled(SSHProfile(authenticated: ssh) == nil)
                    .accessibilityIdentifier("legacy.ssh.blocked")
            }
            Section("Device identity") {
                NavigationLink("Device controls") {
                    List {
                        Section("Board connection") {
                            Text("Connected · Verified owner")
                        }
                        Section("Terminal and recovery") {
                            Text("Automatic SSH blocked · Legacy metadata unavailable")
                            Text("Open Bluetooth terminal directly after explicit owner consent.")
                        }
                    }
                    .navigationTitle("Device controls")
                }
                .accessibilityIdentifier("legacy.device.controls")
            }
        }
        .navigationTitle("Workshop Zero")
    }
}
