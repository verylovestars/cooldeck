import Foundation
import CryptoKit

// Host-only synthetic fixtures and injected memory storage; never reads the real Keychain.
@main
struct OwnershipRegression {
    enum Fault: Error { case write }
    @MainActor static func main() throws {
        let pin = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
        let vectors = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[3]))) as! [String: Any]
        func fixture(_ name: String, epoch: Int) throws -> OwnerCredential {
            let fields = vectors[name] as! [String: Any]
            let value = OwnerCredential(privateKey: try Data.canonicalBase64URL(fields["private_pkcs8_der"] as! String, maximum: 4096),
                                        certificate: try Data.canonicalBase64URL(fields["certificate_der"] as! String, maximum: 4096),
                                        boardPin: pin, epoch: epoch)
            try value.validate()
            return value
        }
        let otherPin = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[2]))
        let board = "00112233445566778899aabbccddeeff"
        let secret = Data(0..<32)
        var archive: Data? = try JSONSerialization.data(withJSONObject: [
            "version": 1, "entries": [["device": ["id": board, "name": "Synthetic fixture", "addedAt": 0],
                                        "bootstrapSecret": secret.base64EncodedString()]]
        ])
        var rejectWrites = false
        func registry() -> DeviceRegistry {
            DeviceRegistry(readArchive: { archive }, writeArchive: { data in
                if rejectWrites { throw Fault.write }
                archive = data
            })
        }
        func rejects(_ operation: () throws -> Void) {
            do { try operation(); fatalError("Boundary unexpectedly accepted") } catch { }
        }
        let first = registry()
        precondition(first.loaded && first.devices.count == 1)
        let device = first.devices[0]
        let restoredSecret = try first.connectionCredential(for: device)
        precondition(restoredSecret == secret)
        let migrated = try JSONSerialization.jsonObject(with: archive!) as! [String: Any]
        precondition(migrated["version"] as? Int == 4)
        let owner = try fixture("owner", epoch: 1)
        let initial = archive
        rejectWrites = true
        rejects { try first.stage(owner, for: device, observed: status(owner, authorization: "bootstrap-read-only", unclaimed: true)) }
        precondition(archive == initial && !first.hasPending(device))
        rejectWrites = false
        try first.stage(owner, for: device, observed: status(owner, authorization: "bootstrap-read-only", unclaimed: true))
        let pendingArchive = archive
        let restarted = registry()
        let pending = try restarted.ownerCredential(for: device)
        precondition(pending == owner && restarted.hasPending(device))

        func status(_ identity: OwnerCredential, epoch: Int? = nil, fingerprint: String? = nil,
                    boardPin: Data? = nil, authorization: String = "owner", unclaimed: Bool = false) throws -> AuthenticatedStatus {
            let names = ["ble_peripheral", "network_manager", "tailscale", "openssh", "usb_recovery"]
            let bytes = try JSONSerialization.data(withJSONObject: [
                "version": 1, "id": 1, "ok": true, "board_id": board, "authorization": authorization,
                "ownership": ["state": unclaimed ? "unclaimed" : "owned", "epoch": unclaimed ? 0 : (epoch ?? identity.epoch),
                              "challenge": Data(repeating: 1, count: 32).base64URL,
                              "board_certificate": (boardPin ?? identity.boardPin).base64URL,
                              "owner_fingerprint": unclaimed ? NSNull() : (fingerprint ?? identity.fingerprint) as Any],
                "capabilities": ["version": 1, "controllers": [["id": "fixture-controller", "port_label": NSNull()]],
                                 "capabilities": Dictionary(uniqueKeysWithValues: names.map { ($0, ["status": "available"]) })],
                "wifi": ["devices": []], "tailscale": ["state": "connected"],
                "ssh": authorization == "owner" ? [
                    "state": "no_route", "reason": "no_observed_route",
                    "account": "cooldeck-admin", "port": 22,
                    "host_key_fingerprint": "SHA256:" + Data(repeating: 2, count: 32).base64EncodedString(),
                    "routes": [Any]()
                ] as [String: Any] : ["state": "owner_required", "reason": "owner_authorization_required"] as [String: Any]
            ] as [String: Any])
            return try AuthenticatedStatus.parse(bytes, boardID: board, requestID: 1,
                                                 mode: authorization == "owner" ? .owner : .bootstrap)
        }
        // Lost commit reply followed by recovery must not overwrite the epoch
        // needed for a fresh owner connection to verify the already-committed key.
        let advanced = try fixture("owner", epoch: 2)
        rejects { try restarted.stage(advanced, for: device, observed: status(owner, authorization: "bootstrap-read-only")) }
        let preservedPending = try restarted.ownerCredential(for: device)
        precondition(archive == pendingArchive && preservedPending == owner)
        rejects { try restarted.confirm(owner, status: status(owner, epoch: 2), for: device) }
        rejects { try restarted.confirm(owner, status: status(owner, fingerprint: String(repeating: "0", count: 64)), for: device) }
        rejects { try restarted.confirm(owner, status: status(owner, boardPin: otherPin), for: device) }
        rejects { try restarted.confirm(owner, status: status(owner, authorization: "bootstrap-read-only"), for: device) }
        precondition(archive == pendingArchive)
        rejectWrites = true
        rejects { try restarted.confirm(owner, status: status(owner), for: device) }
        precondition(archive == pendingArchive && restarted.hasPending(device))
        rejectWrites = false
        try restarted.confirm(owner, status: status(owner), for: device)
        precondition(!restarted.hasPending(device))
        let active = try registry().ownerCredential(for: device)
        precondition(active == owner)
        let replacement = try fixture("replacement", epoch: 2)
        try restarted.stage(replacement, for: device, observed: status(owner, authorization: "bootstrap-read-only"))
        let stagedReplacement = archive
        rejectWrites = true
        rejects { try restarted.confirm(replacement, status: status(replacement), for: device) }
        precondition(archive == stagedReplacement)
        rejectWrites = false
        let saved = try JSONSerialization.jsonObject(with: archive!) as! [String: Any]
        let entry = (saved["entries"] as! [[String: Any]])[0]
        let savedActive = try JSONDecoder().decode(OwnerCredential.self, from: JSONSerialization.data(withJSONObject: entry["active"]!))
        let savedPending = try JSONDecoder().decode(OwnerCredential.self, from: JSONSerialization.data(withJSONObject: entry["pending"]!))
        precondition(savedActive == owner && savedPending == replacement)
        rejects { try restarted.checkPin(otherPin, for: device) }
        precondition(archive == stagedReplacement)

        let request = try replacement.request(boardID: board, action: "owner.recover", challenge: Data(repeating: 7, count: 32).base64URL,
                                              currentEpoch: 1, requestID: 2)
        let envelope = try JSONSerialization.jsonObject(with: request) as! [String: Any]
        let proof = (envelope["proof"] as! String).split(separator: ".").map(String.init)
        precondition(proof.count == 3)
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: Data.canonicalBase64URL(proof[2], maximum: 64))
        let key = try P256.Signing.PrivateKey(derRepresentation: replacement.privateKey)
        precondition(key.publicKey.isValidSignature(signature, for: Data("\(proof[0]).\(proof[1])".utf8)))
        precondition(!key.publicKey.isValidSignature(signature, for: Data("wrong-binding".utf8)))
        let payload = try JSONSerialization.jsonObject(with: Data.canonicalBase64URL(proof[1], maximum: 2048)) as! [String: Any]
        precondition(payload["certificate_sha256"] as? String == replacement.fingerprint && payload["epoch"] as? Int == 1)

        var poisoned = saved
        var badEntry = entry
        badEntry["pending"] = NSNull()
        poisoned["entries"] = [badEntry]
        archive = try JSONSerialization.data(withJSONObject: poisoned)
        let poisonBytes = archive
        let poisonedRegistry = registry()
        precondition(!poisonedRegistry.loaded && archive == poisonBytes)
        rejects { _ = try poisonedRegistry.connectionCredential(for: device) }
        print("PASS: v1 migration, staged restart, failed staging/promotion preservation, exact epoch/fingerprint/pin/mode, pending preference, ES256 JWS and poisoned archive rejection")
    }
}
