import Foundation

// swiftc CoolDeck/AuthenticatedStatus.swift CoolDeck/WiFiProtocol.swift Verification/status.swift -o /tmp/cooldeck-status-check
@main
struct StatusRegression {
    static func main() throws {
        let boardID = "00112233445566778899aabbccddeeff"
        let names = ["ble_peripheral", "network_manager", "tailscale", "openssh", "usb_recovery"]
        let capabilities = Dictionary(uniqueKeysWithValues: names.map { ($0, ["status": "available"]) })
        var response: [String: Any] = [
            "version": 1, "id": 1, "ok": true, "board_id": boardID,
            "authorization": "bootstrap-read-only",
            "ownership": ["state": "unclaimed", "epoch": 0, "challenge": Data(repeating: 1, count: 32).base64URL,
                          "board_certificate": Data("synthetic-status-parser-only".utf8).base64URL, "owner_fingerprint": NSNull()],
            "capabilities": ["version": 1, "capabilities": capabilities,
                             "controllers": [["id": "ff400000.usb", "port_label": NSNull()]]],
            "wifi": ["devices": [["interface": "wlan0", "state": 100]]],
            "tailscale": ["state": "connected"],
            "ssh": ["state": "owner_required", "reason": "owner_authorization_required"]
        ]
        let data = try JSONSerialization.data(withJSONObject: response)
        let status = try AuthenticatedStatus.parse(data, boardID: boardID, requestID: 1, mode: .bootstrap)
        precondition(status.wifi.label == "Connected" && status.tailscale.label == "Connected")
        precondition(status.capabilities.controllers.first?.id == "ff400000.usb")
        do {
            _ = try AuthenticatedStatus.parse(data, boardID: String(repeating: "f", count: 32), requestID: 1, mode: .bootstrap)
            fatalError("Wrong board response accepted")
        } catch AuthenticatedStatus.Invalid.response { }
        do {
            _ = try AuthenticatedStatus.parse(data, boardID: boardID, requestID: 1, mode: .owner)
            fatalError("Bootstrap status accepted over owner mode")
        } catch AuthenticatedStatus.Invalid.response { }
        response["authorization"] = "owner"
        response["ownership"] = ["state": "owned", "epoch": 1, "challenge": Data(repeating: 1, count: 32).base64URL,
                                 "board_certificate": Data("synthetic-status-parser-only".utf8).base64URL,
                                 "owner_fingerprint": String(repeating: "a", count: 64)]
        response["ssh"] = [
            "state": "ready", "reason": NSNull(),
            "account": "cooldeck-admin", "port": 22,
            "host_key_fingerprint": "SHA256:" + Data(repeating: 2, count: 32).base64EncodedString(),
            "routes": [
                ["kind": "wifi", "host": "192.168.1.10", "source": "authenticated-board-status"],
                ["kind": "tailscale", "host": "100.64.0.10", "source": "authenticated-board-status"]
            ]
        ]
        let ownerData = try JSONSerialization.data(withJSONObject: response)
        let owner = try AuthenticatedStatus.parse(ownerData, boardID: boardID, requestID: 1, mode: .owner)
        precondition(owner.capabilities.controllers.first?.id == "ff400000.usb")
        precondition(owner.ssh.selectedRoute?.kind == "tailscale")
        precondition(owner.ssh.selectedRoute?.host == "100.64.0.10")
        do {
            _ = try AuthenticatedStatus.parse(ownerData, boardID: boardID, requestID: 1, mode: .bootstrap)
            fatalError("Owner authorization accepted over bootstrap mode")
        } catch AuthenticatedStatus.Invalid.response { }
        response["authorization"] = "bootstrap-read-only"
        response["ssh"] = ["state": "owner_required", "reason": "owner_authorization_required"]
        response["capabilities"] = ["version": 1, "capabilities": capabilities,
                                    "controllers": ["ff400000.usb"]]
        do {
            _ = try AuthenticatedStatus.parse(JSONSerialization.data(withJSONObject: response), boardID: boardID, requestID: 1, mode: .bootstrap)
            fatalError("Malformed controller accepted")
        } catch DecodingError.typeMismatch { }
        print("PASS: authenticated automatic SSH route priority, controller status, wrong-board and malformed-controller rejection")
    }
}
