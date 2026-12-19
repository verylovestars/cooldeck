import Foundation

@main
struct USBRecoveryRegression {
    @MainActor static func main() throws {
        func rejects(_ action: () throws -> Void) {
            do { try action(); fatalError("Unsafe USB boundary accepted") } catch {}
        }
        let context = OwnerSessionContext(session: UUID(), boardID: "00112233445566778899aabbccddeeff",
                                          epoch: 1, fingerprint: String(repeating: "a", count: 64),
                                          challenge: Data(repeating: 7, count: 32).base64URL)
        let controller = AuthenticatedStatus.Capabilities.Controller(id: "controller0", port_label: "OTG recovery port")
        let unavailable = AuthenticatedStatus.Capability(status: "unavailable", reason: "configfs_unavailable")
        let available = AuthenticatedStatus.Capability(status: "available", reason: nil)
        let model = USBRecoveryManagement()
        model.observe(context: context, capability: unavailable, controllers: [controller])
        precondition(!model.canEnable && model.canCheck && model.statusLabel.contains("Unavailable"))
        model.prepareEnable()
        precondition(model.confirmation == nil)
        model.observe(context: context, capability: available, controllers: [controller])
        precondition(model.canEnable && model.selectedController == "controller0")
        model.prepareEnable()
        rejects { _ = try model.begin(.enable, requestID: 2, controller: "controller0") }
        let enabling = try model.begin(.enable, requestID: 2, controller: "controller0", externalPowerConfirmed: true)
        func response(id: Int, phase: String, link: Bool, host: Any, reason: Any) throws -> Data {
            try JSONSerialization.data(withJSONObject: [
                "version": 1, "id": id, "ok": true, "board_id": context.boardID,
                "authorization": "owner", "operation": id == 2 ? "usb.enable" : "usb.status",
                "usb": ["controller": "controller0", "interface": "usb0", "phase": phase,
                        "link_up": link, "board_address": "192.168.77.1",
                        "host_address": host, "reason": reason]
            ])
        }
        try model.receive(response(id: 2, phase: "waiting", link: true, host: NSNull(), reason: "no_link_or_power"),
                          for: enabling)
        precondition(!model.linked && model.message.contains("separate board power"))
        let checking = try model.begin(.status, requestID: 3, controller: "controller0")
        try model.receive(response(id: 3, phase: "linked", link: true, host: "192.168.77.2", reason: NSNull()),
                          for: checking)
        precondition(model.linked && model.statusLabel.contains("host observed"))
        let pin = "SHA256:" + Data(repeating: 9, count: 32).base64EncodedString()
        let profile = SSHProfile(id: UUID(), host: "100.64.0.1", port: 22, username: "owner",
                                 authentication: .password("fixture"), hostKeyFingerprint: pin)
        let route = try profile.usbRecoveryRoute()
        precondition(route.id == profile.id && route.host == "192.168.77.1" && route.port == profile.port &&
                     route.username == profile.username && route.authentication == profile.authentication &&
                     route.hostKeyFingerprint == profile.hostKeyFingerprint)
        model.observe(context: context, capability: available, controllers: [controller])
        let late = try model.begin(.status, requestID: 4, controller: "controller0")
        model.disconnect()
        rejects { try model.receive(response(id: 4, phase: "linked", link: true, host: "192.168.77.2", reason: NSNull()), for: late) }
        precondition(model.message.contains("retried automatically"))

        if CommandLine.arguments.count == 3 {
            let fixtures = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))) as! [String: Any]
            let ownerFields = fixtures["owner"] as! [String: Any]
            let boardFields = fixtures["board"] as! [String: Any]
            let owner = OwnerCredential(
                privateKey: try Data.canonicalBase64URL(ownerFields["private_pkcs8_der"] as! String, maximum: 4096),
                certificate: try Data.canonicalBase64URL(ownerFields["certificate_der"] as! String, maximum: 4096),
                boardPin: try Data.canonicalBase64URL(boardFields["certificate_der"] as! String, maximum: 4096), epoch: 1)
            let request = try owner.usbRecoveryRequest(boardID: context.boardID, challenge: context.challenge,
                                                       requestID: 2, action: .enable,
                                                       controller: "controller0", externalPowerConfirmed: true)
            let object = try JSONSerialization.jsonObject(with: request.dropLast()) as! [String: Any]
            precondition(object["operation"] as? String == "usb.enable" && object["proof"] is String && object["parameters"] == nil)
            try request.write(to: URL(fileURLWithPath: CommandLine.arguments[2]), options: .atomic)
        }
        print("PASS: USB unavailable/waiting/linked, power confirmation, exact observed host and preserved SSH pin route")
    }
}
