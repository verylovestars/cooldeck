import SwiftUI

@main
struct TailscaleFixtureApp: App {
    var body: some Scene { WindowGroup { FixtureRoot() } }
}

@MainActor
private struct FixtureRoot: View {
    @StateObject private var model = TailscaleManagement()
    private let context = OwnerSessionContext(
        session: UUID(), boardID: "00112233445566778899aabbccddeeff", epoch: 1,
        fingerprint: String(repeating: "a", count: 64),
        challenge: Data(repeating: 7, count: 32).base64URL)

    var body: some View {
        TailscaleManagementView(model: model, otherOperationBusy: false, confirm: confirm,
                                refresh: refresh, browserURL: { nil })
            .task {
                model.observe(context: context, state: "package_absent")
                model.prepareInstallConfirmation()
            }
    }

    private func refresh() { model.observe(context: context, state: "package_absent") }

    private func confirm(_ confirmed: OwnerSessionContext) {
        do {
            if model.installConfirmation == confirmed {
                let pending = try model.beginInstall(requestID: 2, confirmed: confirmed)
                Task { @MainActor in
                    try? await Task.sleep(for: .seconds(1))
                    let response = try JSONSerialization.data(withJSONObject: [
                        "version": 1, "id": 2, "ok": true, "board_id": confirmed.boardID,
                        "authorization": "owner", "operation": "tailscale.install",
                        "install": ["outcome": "installed", "error": NSNull(),
                                    "observed": ["state": "signed_out", "package": "installed", "localapi": true]]
                    ])
                    try model.receiveInstall(response, for: pending)
                }
            } else {
                model.cancelConfirmation()
            }
        } catch {
            fatalError("Invalid fixture transition: \(error)")
        }
    }
}
