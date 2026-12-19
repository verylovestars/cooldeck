import Foundation

@main
struct TailscaleRegression {
    @MainActor static func main() throws {
        func rejects(_ action: () throws -> Void) { do { try action(); fatalError("Unsafe login boundary accepted") } catch {} }
        let context = OwnerSessionContext(session: UUID(), boardID: "00112233445566778899aabbccddeeff", epoch: 1,
                                                   fingerprint: String(repeating: "a", count: 64), challenge: Data(repeating: 7, count: 32).base64EncodedString())
        let model = TailscaleManagement()
        func begin() throws -> TailscaleManagement.Pending {
            model.observe(context: context, state: "signed_out")
            model.prepareConfirmation()
            precondition(model.statusLabel == "Installed · Sign-in required" && !model.needsRefresh && !model.connected)
            return try model.begin(requestID: 2, confirmed: context)
        }
        func reply(_ url: String = "https://login.tailscale.com/a/public-fixture", id: Any = 2) throws -> Data {
            try JSONSerialization.data(withJSONObject: ["version": 1, "id": id, "ok": true, "board_id": context.boardID,
                "authorization": "owner", "operation": "tailscale.login", "login": ["outcome": "authorization_required", "state": "signed_out", "url": url]])
        }
        rejects { _ = try model.begin(requestID: 2, confirmed: context) }
        let pending = try begin()
        rejects { try model.receive(reply(id: true), for: pending) }
        rejects { try model.receive(reply(id: 3), for: pending) }
        for url in ["https://login.tailscale.com:443/a/x", "https://login.tailscale.com/a/%78", "https://login.tailscale.com/a/x\n",
                    "https://login.tailscale.com/a/x?foo=bar", "https://login.tailscale.com@evil.test/a/x", "https://login.tailscale.com/a/" + String(repeating: "x", count: 257)] {
            rejects { try model.receive(reply(url), for: pending) }
        }
        try model.receive(reply(), for: pending)
        precondition(model.needsRefresh && model.statusLabel == "Result not verified · Refresh required")
        precondition(model.browserURL(context: context)?.host == "login.tailscale.com")
        let replacement = OwnerSessionContext(session: UUID(), boardID: context.boardID, epoch: 2,
                                                       fingerprint: String(repeating: "b", count: 64), challenge: context.challenge)
        precondition(model.browserURL(context: replacement) == nil)
        model.disconnect()
        precondition(model.browserURL(context: context) == nil)
        rejects { try model.receive(reply(), for: pending) }
        let interrupted = try begin()
        model.disconnect()
        precondition(model.message.contains("unknown") && !model.canRequest)
        rejects { try model.receive(reply(), for: interrupted) }
        model.observe(context: replacement, state: "signed_out")
        rejects { _ = try model.begin(requestID: 2, confirmed: context) }
        model.observe(context: replacement, state: "connected")
        precondition(model.connected && model.statusLabel == "Connected · Confirmed by the board")
        precondition(!model.canRequest && model.browserURL(context: replacement) == nil)
        model.observe(context: context, state: "package_absent")
        precondition(model.canInstall && !model.canRequest && model.statusLabel == "Not installed")
        model.prepareInstallConfirmation()
        let installPending = try model.beginInstall(requestID: 2, confirmed: context)
        func installReply(id: Int = 2, outcome: String = "installed", error: Any = NSNull(),
                          state: String = "signed_out", package: String = "installed",
                          localAPI: Bool = true) throws -> Data {
            try JSONSerialization.data(withJSONObject: [
                "version": 1, "id": id, "ok": true, "board_id": context.boardID,
                "authorization": "owner", "operation": "tailscale.install",
                "install": ["outcome": outcome, "error": error,
                            "observed": ["state": state, "package": package, "localapi": localAPI]]
            ])
        }
        rejects {
            try model.receiveInstall(installReply(package: "absent", localAPI: false), for: installPending)
        }
        try model.receiveInstall(installReply(), for: installPending)
        precondition(model.canRequest && !model.canInstall && model.message.contains("Installed"))
        model.observe(context: context, state: "package_absent")
        model.prepareInstallConfirmation()
        _ = try model.beginInstall(requestID: 3, confirmed: context)
        model.disconnect()
        precondition(model.message.contains("unknown") && !model.canInstall)
        model.observe(context: context, state: "package_absent")
        model.prepareInstallConfirmation()
        let failedInstall = try model.beginInstall(requestID: 4, confirmed: context)
        try model.receiveInstall(installReply(id: 4, outcome: "failed", error: "repository_download_failed",
                                             state: "package_absent", package: "absent", localAPI: false),
                                 for: failedInstall)
        precondition(model.message.contains("official package source") && model.canInstall)
        model.prepareInstallConfirmation()
        let unchangedInstall = try model.beginInstall(requestID: 5, confirmed: context)
        try model.receiveInstall(installReply(id: 5, outcome: "unchanged",
                                             state: "service_stopped", package: "installed", localAPI: false),
                                 for: unchangedInstall)
        precondition(model.message.contains("service is stopped") && !model.canInstall)
        print("PASS: browser approval and installation consent, strict observed results, offline/unknown lifecycle, and connected-node guard")
        if CommandLine.arguments.count == 3 {
            let fixtures = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))) as! [String: Any]
            let ownerFields = fixtures["owner"] as! [String: Any]
            let boardFields = fixtures["board"] as! [String: Any]
            let owner = OwnerCredential(
                privateKey: try Data.canonicalBase64URL(ownerFields["private_pkcs8_der"] as! String, maximum: 4096),
                certificate: try Data.canonicalBase64URL(ownerFields["certificate_der"] as! String, maximum: 4096),
                boardPin: try Data.canonicalBase64URL(boardFields["certificate_der"] as! String, maximum: 4096), epoch: 1)
            let request = try owner.tailscaleRequest(boardID: context.boardID,
                                                    challenge: Data(repeating: 7, count: 32).base64URL, requestID: 2)
            let installRequest = try owner.tailscaleInstallRequest(boardID: context.boardID,
                                                                   challenge: Data(repeating: 7, count: 32).base64URL,
                                                                   requestID: 2)
            let installObject = try JSONSerialization.jsonObject(with: installRequest.dropLast()) as! [String: Any]
            precondition(installObject["operation"] as? String == "tailscale.install" &&
                         installObject["proof"] is String && installObject["parameters"] == nil)
            try request.write(to: URL(fileURLWithPath: CommandLine.arguments[2]), options: .atomic)
        }
    }
}
