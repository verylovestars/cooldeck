import Foundation
import CryptoKit

enum DeviceRegistry { enum Failure: Error { case invalidArchive } }

@main struct SSHProfileVerification {
    static func main() throws {
        let rawKey = Data("isolated-host-key-blob".utf8)
        let legacyBytes = try Data(contentsOf: URL(fileURLWithPath: "../protocol/legacy-owner-status.json"))
        let legacy = try AuthenticatedStatus.parse(
            legacyBytes,
            boardID: "00112233445566778899aabbccddeeff",
            requestID: 1,
            mode: .owner
        )
        precondition(legacy.ssh.state == "legacy_metadata_unavailable")
        precondition(legacy.ssh.selectedRoute == nil)
        precondition(legacy.ssh.account == nil && legacy.ssh.host_key_fingerprint == nil)
        precondition(SSHProfile(authenticated: legacy.ssh) == nil)
        var malformed = try JSONSerialization.jsonObject(with: legacyBytes) as! [String: Any]
        malformed["ssh"] = ["state": "ready", "reason": NSNull()]
        do {
            _ = try AuthenticatedStatus.parse(
                JSONSerialization.data(withJSONObject: malformed),
                boardID: "00112233445566778899aabbccddeeff",
                requestID: 1,
                mode: .owner
            )
            fatalError("malformed present SSH metadata was accepted")
        } catch AuthenticatedStatus.Invalid.response {}
        malformed["ssh"] = NSNull()
        do {
            _ = try AuthenticatedStatus.parse(
                JSONSerialization.data(withJSONObject: malformed),
                boardID: "00112233445566778899aabbccddeeff",
                requestID: 1,
                mode: .owner
            )
            fatalError("null present SSH metadata was accepted")
        } catch DecodingError.valueNotFound {}
        var bootstrap = try JSONSerialization.jsonObject(with: legacyBytes) as! [String: Any]
        bootstrap["authorization"] = "bootstrap-read-only"
        bootstrap["ownership"] = [
            "state": "unclaimed", "epoch": 0,
            "challenge": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
            "board_certificate": "c3ludGhldGljLWxlZ2FjeS1ib2FyZC1jZXJ0aWZpY2F0ZQ",
            "owner_fingerprint": NSNull()
        ]
        let bootstrapStatus = try AuthenticatedStatus.parse(
            JSONSerialization.data(withJSONObject: bootstrap),
            boardID: "00112233445566778899aabbccddeeff",
            requestID: 1,
            mode: .bootstrap
        )
        precondition(bootstrapStatus.ssh.state == "owner_required")
        precondition(SSHProfile(authenticated: bootstrapStatus.ssh) == nil)
        let fingerprint = SSHProfile.fingerprint(rawPublicKeyBlob: rawKey)
        let profile = SSHProfile(id: UUID(), host: "ssh.example.test", port: 22, username: "operator", authentication: .none, hostKeyFingerprint: fingerprint)
        try profile.validate()
        try SSHHostKeyVerifier.verify(rawPublicKeyBlob: rawKey, profile: profile)
        do {
            try SSHHostKeyVerifier.verify(rawPublicKeyBlob: Data("wrong".utf8), profile: profile)
            fatalError("mismatched host key reached authentication boundary")
        } catch SSHConnectionFailure.hostKeyMismatch {}
        let automatic = SSHProfile(authenticated: AuthenticatedStatus.SSH(
            state: "ready", reason: nil, account: "cooldeck-admin", port: 22,
            host_key_fingerprint: fingerprint,
            routes: [
                .init(kind: "wifi", host: "192.168.1.10", source: "authenticated-board-status"),
                .init(kind: "tailscale", host: "100.64.0.10", source: "authenticated-board-status")
            ]
        ))
        guard let automatic else { fatalError("authenticated automatic route was rejected") }
        precondition(automatic.host == "100.64.0.10")
        precondition(automatic.username == "cooldeck-admin")
        try SSHHostKeyVerifier.verify(rawPublicKeyBlob: rawKey, profile: automatic)
        let invalid = SSHProfile(id: UUID(), host: "bad\nroute", port: 22, username: "operator", authentication: .none, hostKeyFingerprint: fingerprint)
        do { try invalid.validate(); fatalError("control host accepted") } catch {}
        let malformedPin = SSHProfile(id: UUID(), host: "ssh.example.test", port: 22, username: "operator", authentication: .none, hostKeyFingerprint: "SHA256:not base64")
        do { try malformedPin.validate(); fatalError("noncanonical pin accepted") } catch {}
        print("SSH profile: legacy owner status blocks automatic SSH, malformed present metadata fails, authenticated priority and host-key fence passed")
    }
}
