import SwiftUI

enum DeviceRegistry {
    enum Failure: Error { case invalidArchive }
}

struct SSHTerminalView: View {
    let profile: SSHProfile
    var body: some View { Text("Fixture terminal is never opened") }
}

@main
struct USBFixtureApp: App {
    var body: some Scene { WindowGroup { FixtureRoot() } }
}

@MainActor
private struct FixtureRoot: View {
    @StateObject private var model = USBRecoveryManagement()
    private let context = OwnerSessionContext(
        session: UUID(), boardID: "00112233445566778899aabbccddeeff", epoch: 1,
        fingerprint: String(repeating: "a", count: 64),
        challenge: Data(repeating: 7, count: 32).base64URL)
    private let controller = AuthenticatedStatus.Capabilities.Controller(
        id: "controller0", port_label: "Board-reported OTG recovery port")
    private let profile = SSHProfile(
        id: UUID(), host: "192.0.2.1", port: 22, username: "cooldeck-admin",
        authentication: .password("public-fixture"),
        hostKeyFingerprint: "SHA256:" + Data(repeating: 9, count: 32).base64EncodedString())

    var body: some View {
        USBRecoveryView(model: model, profiles: [profile], otherOperationBusy: false,
                        enable: enable, check: check, disable: disable)
            .task {
                let available = ProcessInfo.processInfo.arguments.contains("--available")
                model.observe(context: context,
                              capability: .init(status: available ? "available" : "unavailable",
                                                reason: available ? nil : "configfs_unavailable"),
                              controllers: [controller])
                if ProcessInfo.processInfo.arguments.contains("--linked") {
                    check("controller0")
                } else if ProcessInfo.processInfo.arguments.contains("--consent") {
                    model.prepareEnable()
                }
            }
    }

    private func enable(_ controller: String) {
        do {
            let pending = try model.begin(.enable, requestID: 2, controller: controller,
                                          externalPowerConfirmed: true)
            try model.receive(response(id: 2, operation: "usb.enable", phase: "waiting",
                                       host: nil, reason: "no_link_or_power"), for: pending)
        } catch { fatalError("Invalid fixture enable: \(error)") }
    }
    private func check(_ controller: String) {
        do {
            let pending = try model.begin(.status, requestID: 3, controller: controller)
            try model.receive(response(id: 3, operation: "usb.status", phase: "linked",
                                       host: "192.168.77.2", reason: nil), for: pending)
        } catch { fatalError("Invalid fixture status: \(error)") }
    }
    private func disable(_ controller: String) {
        do {
            let pending = try model.begin(.disable, requestID: 4, controller: controller)
            try model.receive(response(id: 4, operation: "usb.disable", phase: "ready",
                                       host: nil, reason: "not_enabled"), for: pending)
        } catch { fatalError("Invalid fixture disable: \(error)") }
    }
    private func response(id: Int, operation: String, phase: String, host: String?, reason: String?) throws -> Data {
        try JSONSerialization.data(withJSONObject: [
            "version": 1, "id": id, "ok": true, "board_id": context.boardID,
            "authorization": "owner", "operation": operation,
            "usb": ["controller": "controller0", "interface": phase == "ready" ? NSNull() : "usb0",
                    "phase": phase, "link_up": phase != "ready",
                    "board_address": phase == "ready" ? NSNull() : "192.168.77.1",
                    "host_address": host.map { $0 as Any } ?? NSNull(),
                    "reason": reason.map { $0 as Any } ?? NSNull()]
        ])
    }
}
