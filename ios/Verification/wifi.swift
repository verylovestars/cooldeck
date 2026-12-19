import Foundation
import CryptoKit

@main
struct WiFiRegression {
    @MainActor static func main() throws {
        func rejects(_ action: () throws -> Void) { do { try action(); fatalError("Invalid Wi-Fi boundary accepted") } catch {} }
        func data(_ value: Any) throws -> Data { try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) }
        let board = "00112233445566778899aabbccddeeff"
        let vectors = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))) as! [String: Any]
        let ownerFields = vectors["owner"] as! [String: Any]
        let boardFields = vectors["board"] as! [String: Any]
        let owner = OwnerCredential(privateKey: try Data.canonicalBase64URL(ownerFields["private_pkcs8_der"] as! String, maximum: 4096),
                                    certificate: try Data.canonicalBase64URL(ownerFields["certificate_der"] as! String, maximum: 4096),
                                    boardPin: try Data.canonicalBase64URL(boardFields["certificate_der"] as! String, maximum: 4096), epoch: 1)
        let key = try P256.Signing.PrivateKey(derRepresentation: owner.privateKey)
        let fixtures = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[2]))) as! [String: Any]
        func verifyProof(_ request: [String: Any]) throws -> [String: Any] {
            let segments = (request["proof"] as! String).split(separator: ".").map(String.init)
            precondition(segments.count == 3)
            let signature = try P256.Signing.ECDSASignature(rawRepresentation: Data.canonicalBase64URL(segments[2], maximum: 64))
            precondition(key.publicKey.isValidSignature(signature, for: Data("\(segments[0]).\(segments[1])".utf8)))
            precondition(!key.publicKey.isValidSignature(signature, for: Data("\(segments[0]).altered".utf8)))
            let header = try JSONSerialization.jsonObject(with: Data.canonicalBase64URL(segments[0], maximum: 256)) as! [String: Any]
            precondition(header["typ"] as? String == "cooldeck-owner-request+jws")
            return try JSONSerialization.jsonObject(with: Data.canonicalBase64URL(segments[1], maximum: 2048)) as! [String: Any]
        }
        var generatedCases: [[String: Any]] = []
        for fixture in fixtures["cases"] as! [[String: Any]] {
            let request = fixture["request"] as! [String: Any]
            guard ["wifi.scan", "wifi.join"].contains(request["operation"] as! String) else { continue }
            let payload = try verifyProof(request)
            precondition(NSDictionary(dictionary: payload).isEqual(to: fixture["payload"] as! [String: Any]))
            let parameters = payload["parameters"] as! [String: Any]
            let target: WiFiTarget? = (request["operation"] as? String == "wifi.join") ?
                WiFiTarget(interface: "wlan0", ssidHex: parameters["ssid_hex"] as! String, security: .psk) : nil
            let pending = WiFiPending(session: UUID(), requestID: Int(UInt32.max), action: target.map(WiFiAction.join) ?? .scan("wlan0"))
            let generated = try owner.wifiRequest(boardID: board, challenge: payload["challenge"] as! String,
                                                  pending: pending, password: parameters["password"] as? String ?? "")
            let outer = try JSONSerialization.jsonObject(with: generated) as! [String: Any]
            precondition(Set(outer.keys) == ["version", "id", "operation", "proof"])
            let signed = try verifyProof(outer)
            precondition(signed["request_id"] as? Int == Int(UInt32.max) && signed["epoch"] as? Int == owner.epoch)
            precondition(signed["certificate_sha256"] as? String == owner.fingerprint)
            precondition(NSDictionary(dictionary: signed["parameters"] as! [String: Any]).isEqual(to: parameters))
            let interopPending = WiFiPending(session: UUID(), requestID: 2, action: target.map(WiFiAction.join) ?? .scan("wlan0"))
            let interopBytes = try owner.wifiRequest(boardID: board, challenge: payload["challenge"] as! String,
                                                    pending: interopPending, password: parameters["password"] as? String ?? "")
            let interopRequest = try JSONSerialization.jsonObject(with: interopBytes) as! [String: Any]
            generatedCases.append(["request": interopRequest, "payload": try verifyProof(interopRequest)])
        }
        precondition(!WiFiSecurity.psk.accepts("парольпароль"))
        precondition(!WiFiSecurity.psk.accepts("1234567") && WiFiSecurity.psk.accepts("12345678"))
        precondition(WiFiSecurity.psk.accepts(String(repeating: "a", count: 64)) && !WiFiSecurity.psk.accepts(String(repeating: "z", count: 64)))
        precondition(WiFiSecurity.sae.accepts("пароль") && !WiFiSecurity.sae.accepts("a\0b"))
        precondition(!WiFiSecurity.sae.accepts(String(repeating: "é", count: 32)))
        precondition(WiFiSecurity.open.accepts("") && !WiFiSecurity.open.accepts("password"))
        precondition(WiFiValue.display("d09ad0b0d184d0b5") == "Кафе")
        for hex in ["ff", "610a62", "e280ae", "e2808b", "e280a8"] { precondition(WiFiValue.display(hex).hasPrefix("SSID hex:")) }
        precondition(WiFiValue.ssid("AA") == nil && WiFiValue.ssid("") == nil)
        precondition(WiFiValue.ssid("c3a9") != WiFiValue.ssid("65cc81"))
        func network(flags: Int = 1, wpa: Int = 0, rsn: Int = 256, ssid: String = "43616665") throws -> WiFiNetwork {
            try WiFiNetwork.parse(["ssid_hex": ssid, "bssid": "01:02:03:04:05:06", "strength": 80, "frequency": 2412, "flags": flags, "wpa_flags": wpa, "rsn_flags": rsn])
        }
        func expect(_ value: Bool) { precondition(value) }
        expect(try network(flags: 0, rsn: 0).security == .open)
        for flags in [0,1] { for protected in [512,2048,4096,8192] { expect(try network(flags: flags, rsn: protected).security == nil) } }
        expect(try network(rsn: 0).security == nil)
        expect(try network(ssid: "").security == nil)
        let device: [String: Any] = ["interface": "wlan0", "state": 100, "state_reason": [100,0], "managed": true,
                                     "ssid_hex": "43616665", "connection_uuid": "11111111-2222-3333-4444-555555555555",
                                     "addresses": [["address": "192.0.2.2", "prefix": 24]]]
        let observation = try WiFiObservation.parse(["devices": [device]])
        // B4: automatic negotiation is the default; explicit overrides invalidate consent.
        let mixed = try network(rsn: 1280)
        let modeState = WiFiManagement()
        modeState.observe(observation, owner: true, capability: true)
        let modeScan = try modeState.begin(requestID: 1, action: .scan("wlan0"))
        try modeState.receive(.scan([mixed], truncated: false), for: modeScan)
        modeState.choose(mixed); modeState.password = "12345678"; modeState.prepareConfirmation()
        let compatibleConfirmation = modeState.confirmation!
        let compatibleJoin = try modeState.begin(requestID: 2, action: compatibleConfirmation.action, confirmed: compatibleConfirmation)
        let compatibleRequest = try owner.wifiRequest(boardID: board, challenge: Data(repeating: 7, count: 32).base64URL,
                                                      pending: compatibleJoin, password: modeState.password)
        let compatibleProof = try verifyProof(JSONSerialization.jsonObject(with: compatibleRequest) as! [String: Any])
        precondition((compatibleProof["parameters"] as! [String: Any])["security"] as? String == "wpa-psk")
        try modeState.receive(.join(outcome: "failed", error: "activation_failed", observed: observation), for: compatibleJoin)
        precondition(modeState.selectedSecurity == .psk && modeState.pending == nil)
        modeState.chooseSecurity(.sae)
        modeState.password = "12345678"; modeState.prepareConfirmation()
        let saeConfirmation = modeState.confirmation!
        modeState.chooseSecurity(.psk)
        precondition(modeState.password.isEmpty && modeState.confirmation == nil && !modeState.canJoin)
        rejects { _ = try modeState.begin(requestID: 3, action: saeConfirmation.action, confirmed: saeConfirmation) }
        let saeOnly = try network(rsn: 1024)
        let onlyScan = try modeState.begin(requestID: 3, action: .scan("wlan0"))
        try modeState.receive(.scan([saeOnly], truncated: false), for: onlyScan)
        modeState.choose(saeOnly); modeState.chooseSecurity(.psk)
        modeState.password = "12345678"; modeState.prepareConfirmation()
        precondition(modeState.confirmation?.action == .join(WiFiTarget(interface: "wlan0", ssidHex: saeOnly.ssidHex, security: .sae)))
        modeState.disconnect()
        let target = WiFiTarget(interface: "wlan0", ssidHex: "43616665", security: .psk)
        let operation = WiFiPending(session: UUID(), requestID: 2, action: .join(target))
        let result: [String: Any] = ["success": true, "outcome": "connected", "error": NSNull(), "observed": ["devices": [device]]]
        var response: [String: Any] = ["version": 1, "id": 2, "ok": true, "board_id": board, "authorization": "owner", "operation": "wifi.join", "join": result]
        func parse(_ value: [String: Any]) throws { _ = try WiFiReply.parse(data(value), boardID: board, mode: .owner, pending: operation) }
        try parse(response)
        let fractionalID = String(data: try data(response), encoding: .utf8)!.replacingOccurrences(of: "\"id\":2", with: "\"id\":2.0")
        rejects { _ = try WiFiReply.parse(Data(fractionalID.utf8), boardID: board, mode: .owner, pending: operation) }
        for (field, bad) in ([("version", true), ("id", true), ("id", 3), ("ok", 1), ("board_id", "wrong"), ("authorization", "bootstrap-read-only"), ("operation", "wifi.scan"), ("extra", 1)] as [(String, Any)]) {
            var invalid = response; invalid[field] = bad; rejects { try parse(invalid) }
        }
        rejects { _ = try WiFiReply.parse(data(response), boardID: board, mode: .bootstrap, pending: operation) }
        for (field, bad) in ([("success", 1), ("outcome", "failed"), ("error", "activation_failed")] as [(String, Any)]) {
            var invalidResult = result; invalidResult[field] = bad
            var invalid = response; invalid["join"] = invalidResult; rejects { try parse(invalid) }
        }
        for (field, bad) in ([("ssid_hex", "00"), ("interface", "wlan1"), ("state", 30), ("addresses", [["address": "not-an-ip", "prefix": 24]]), ("addresses", []), ("connection_uuid", NSNull())] as [(String, Any)]) {
            var invalidDevice = device; invalidDevice[field] = bad
            var invalidResult = result; invalidResult["observed"] = ["devices": [invalidDevice]]
            var invalid = response; invalid["join"] = invalidResult; rejects { try parse(invalid) }
        }
        let duplicate = "{\"version\":1,\"version\":1}"
        rejects { _ = try WiFiReply.parse(Data(duplicate.utf8), boardID: board, mode: .owner, pending: operation) }
        rejects { _ = try WiFiReply.parse(Data(repeating: 32, count: 16384), boardID: board, mode: .owner, pending: operation) }
        response.removeValue(forKey: "join"); response["ok"] = false; response["error"] = "permission_denied"
        try parse(response)
        response["error"] = "password leaked here"; rejects { try parse(response) }
        let scanPending = WiFiPending(session: UUID(), requestID: 3, action: .scan("wlan0"))
        let scanNetwork: [String: Any] = ["ssid_hex": "43616665", "bssid": "01:02:03:04:05:06", "strength": 80, "frequency": 2412, "flags": 1, "wpa_flags": 0, "rsn_flags": 256]
        func parseScan(_ network: [String: Any], truncated: Any = false) throws {
            let scanResponse: [String: Any] = ["version": 1, "id": 3, "ok": true, "board_id": board, "authorization": "owner", "operation": "wifi.scan",
                                                "scan": ["interface": "wlan0", "networks": [network], "truncated": truncated]]
            _ = try WiFiReply.parse(data(scanResponse), boardID: board, mode: .owner, pending: scanPending)
        }
        try parseScan(scanNetwork)
        for (field, bad) in ([("strength", true), ("strength", 101), ("frequency", -1), ("flags", -1), ("rsn_flags", Int(UInt32.max) + 1),
                              ("ssid_hex", "FF"), ("bssid", "01:02:03:04:05:GG"), ("extra", true)] as [(String, Any)]) {
            var invalid = scanNetwork; invalid[field] = bad; rejects { try parseScan(invalid) }
        }
        rejects { try parseScan(scanNetwork, truncated: 1) }

        // B1: an activation in progress must not look like a disconnected snapshot.
        var disconnectedDevice = device
        disconnectedDevice["state"] = 30; disconnectedDevice["addresses"] = []
        let disconnectedObservation = try WiFiObservation.parse(["devices": [disconnectedDevice]])
        var progressingDevice = disconnectedDevice
        progressingDevice["state"] = 70
        let progressingObservation = try WiFiObservation.parse(["devices": [progressingDevice]])
        precondition(progressingObservation.label != disconnectedObservation.label,
                     "B1: obtaining an address is incorrectly presented as disconnected")
        precondition(progressingObservation.label != observation.label,
                     "B1: activation is not yet an observed connection")

        // B1: failure snapshot followed by NetworkManager autoconnection, without another Join.
        let recovery = WiFiManagement()
        recovery.observe(observation, owner: true, capability: true)
        let recoveryScan = try recovery.begin(requestID: 1, action: .scan("wlan0"))
        let recoveryNetwork = try network()
        try recovery.receive(.scan([recoveryNetwork], truncated: false), for: recoveryScan)
        recovery.choose(recoveryNetwork); recovery.password = "12345678"; recovery.prepareConfirmation()
        let recoveryJoin = try recovery.begin(requestID: 2, action: recovery.confirmation!.action, confirmed: recovery.confirmation!)
        try recovery.receive(.join(outcome: "failed", error: "activation_failed", observed: disconnectedObservation),
                             for: recoveryJoin)
        let failedResult = recovery.message
        recovery.observe(progressingObservation, owner: true, capability: true, preservingEntry: true)
        precondition(recovery.current?.state == 70)
        var fallbackDevice = device
        fallbackDevice["ssid_hex"] = "5361766564"
        let fallbackObservation = try WiFiObservation.parse(["devices": [fallbackDevice]])
        recovery.observe(fallbackObservation, owner: true, capability: true, preservingEntry: true)
        precondition(recovery.current?.state == 100 && recovery.current?.ssid_hex == "5361766564")
        precondition(recovery.message == failedResult && recovery.pending == nil)
        // A delayed automatic observation must not erase newly entered credentials/confirmation.
        recovery.password = "new-password"; recovery.prepareConfirmation()
        let preservedConfirmation = recovery.confirmation
        recovery.observe(fallbackObservation, owner: true, capability: true, preservingEntry: true)
        precondition(recovery.password == "new-password" && recovery.confirmation == preservedConfirmation)
        recovery.clearSecrets()
        recovery.disconnect()
        precondition(!recovery.liveUpdates && recovery.current == nil)

        let state = WiFiManagement()
        state.observe(observation, owner: false, capability: true)
        rejects { _ = try state.begin(requestID: 1, action: .scan("wlan0")) }
        state.observe(observation, owner: true, capability: true)
        let scanned = try state.begin(requestID: 2, action: .scan("wlan0"))
        rejects { _ = try state.begin(requestID: 3, action: .scan("wlan0")) }
        let chosen = try network()
        try state.receive(.scan([chosen], truncated: false), for: scanned)
        state.choose(chosen); state.password = "12345678"; state.prepareConfirmation()
        let invalidated = state.confirmation!
        state.chooseInterface("wlan1")
        rejects { _ = try state.begin(requestID: 3, action: invalidated.action, confirmed: invalidated) }
        state.observe(observation, owner: true, capability: true)
        let scanAgain = try state.begin(requestID: 3, action: .scan("wlan0"))
        try state.receive(.scan([chosen], truncated: false), for: scanAgain)
        state.choose(chosen); state.password = "12345678"; state.prepareConfirmation()
        let cancelled = state.confirmation!
        state.clearSecrets()
        rejects { _ = try state.begin(requestID: 4, action: cancelled.action, confirmed: cancelled) }
        precondition(state.pending == nil && state.password.isEmpty)
        state.choose(chosen); state.password = "12345678"; state.prepareConfirmation()
        let frozen = state.confirmation!
        let joining = try state.begin(requestID: 4, action: frozen.action, confirmed: frozen)
        state.clearSecrets()
        precondition(state.password.isEmpty && state.confirmation == nil)
        state.disconnect()
        precondition(state.requiresFreshStatus && state.password.isEmpty)
        rejects { try state.receive(.join(outcome: "connected", error: nil, observed: observation), for: joining) }
        state.observe(observation, owner: false, capability: true)
        precondition(state.requiresFreshStatus)
        state.observe(observation, owner: true, capability: true)
        precondition(!state.requiresFreshStatus)
        rejects { _ = try state.begin(requestID: 5, action: frozen.action, confirmed: frozen) }
        let finalScan = try state.begin(requestID: 5, action: .scan("wlan0"))
        try state.receive(.scan([chosen], truncated: false), for: finalScan)
        state.choose(chosen); state.password = "12345678"; state.prepareConfirmation()
        let timedOut = try state.begin(requestID: 6, action: state.confirmation!.action, confirmed: state.confirmation!)
        try state.receive(.join(outcome: "unknown", error: "activation_timeout", observed: observation), for: timedOut)
        precondition(state.requiresFreshStatus && !state.canJoin)
        state.disconnect(); precondition(state.requiresFreshStatus)
        let savedFields: [String: Any] = ["connection_uuid": "11111111-2222-3333-4444-555555555555",
                                          "ssid_hex": "43616665", "interface": "wlan0", "active": true]
        let savedProfile = try WiFiSavedNetwork.parse(savedFields)
        for action in [WiFiAction.saved, .forget(savedProfile)] {
            let pending = WiFiPending(session: UUID(), requestID: 2, action: action)
            let generated = try owner.wifiRequest(boardID: board, challenge: Data(repeating: 7, count: 32).base64URL,
                                                  pending: pending, password: "")
            let outer = try JSONSerialization.jsonObject(with: generated) as! [String: Any]
            let signed = try verifyProof(outer)
            let parameters = signed["parameters"] as! [String: Any]
            precondition(signed["operation"] as? String == pending.operation)
            if action == .saved { precondition(parameters.isEmpty) }
            else {
                precondition(Set(parameters.keys) == ["connection_uuid", "ssid_hex"])
                precondition(parameters["connection_uuid"] as? String == savedProfile.id && parameters["ssid_hex"] as? String == savedProfile.ssidHex)
            }
            generatedCases.append(["request": outer, "payload": signed])
            rejects { _ = try owner.wifiRequest(boardID: board, challenge: Data(repeating: 7, count: 32).base64URL, pending: pending, password: "not-permitted") }
        }
        let savedPending = WiFiPending(session: UUID(), requestID: 8, action: .saved)
        func parseSaved(_ profiles: [[String: Any]]) throws -> WiFiReply {
            try WiFiReply.parse(data(["version": 1, "id": 8, "ok": true, "board_id": board, "authorization": "owner",
                                     "operation": "wifi.saved", "saved": ["profiles": profiles, "truncated": false]]),
                                boardID: board, mode: .owner, pending: savedPending)
        }
        _ = try parseSaved([savedFields])
        var secretField = savedFields; secretField["password"] = "must-not-enter-list"
        rejects { _ = try parseSaved([secretField]) }
        rejects { _ = try parseSaved([savedFields, savedFields]) }
        rejects { _ = try parseSaved(Array(repeating: savedFields, count: 65)) }
        var invalidActive = savedFields; invalidActive["active"] = 1
        rejects { _ = try parseSaved([invalidActive]) }
        let forgetPending = WiFiPending(session: UUID(), requestID: 9, action: .forget(savedProfile))
        var inactiveDevice = disconnectedDevice
        inactiveDevice["connection_uuid"] = NSNull(); inactiveDevice["ssid_hex"] = NSNull()
        let inactiveObservation = try WiFiObservation.parse(["devices": [inactiveDevice]])
        let forgotten: [String: Any] = ["connection_uuid": savedProfile.id, "success": true, "outcome": "forgotten",
                                        "error": NSNull(), "profile_absent": true, "active_absent": true,
                                        "observed": ["devices": [inactiveDevice]]]
        func parseForget(_ result: [String: Any]) throws -> WiFiReply {
            try WiFiReply.parse(data(["version": 1, "id": 9, "ok": true, "board_id": board, "authorization": "owner",
                                     "operation": "wifi.forget", "forget": result]),
                                boardID: board, mode: .owner, pending: forgetPending)
        }
        _ = try parseForget(forgotten)
        for field in ["profile_absent", "active_absent"] {
            var incomplete = forgotten; incomplete[field] = NSNull()
            rejects { _ = try parseForget(incomplete) }
            incomplete[field] = false; rejects { _ = try parseForget(incomplete) }
        }
        var wrongProfile = forgotten; wrongProfile["connection_uuid"] = "22222222-2222-3333-4444-555555555555"
        rejects { _ = try parseForget(wrongProfile) }
        var contradictory = forgotten; contradictory["observed"] = ["devices": [device]]
        rejects { _ = try parseForget(contradictory) }
        let profilesState = WiFiManagement()
        profilesState.observe(observation, owner: false, capability: true)
        rejects { _ = try profilesState.begin(requestID: 1, action: .saved) }
        profilesState.observe(observation, owner: true, capability: true)
        let loaded = try profilesState.begin(requestID: 1, action: .saved)
        try profilesState.receive(.saved([savedProfile], truncated: false), for: loaded)
        profilesState.prepareForget(savedProfile)
        let cancelledForget = profilesState.confirmation!
        profilesState.clearSecrets()
        rejects { _ = try profilesState.begin(requestID: 2, action: cancelledForget.action, confirmed: cancelledForget) }
        precondition(profilesState.profiles.contains(savedProfile) && profilesState.pending == nil)
        profilesState.prepareForget(savedProfile)
        let forgetConfirmation = profilesState.confirmation!
        let forgetting = try profilesState.begin(requestID: 2, action: forgetConfirmation.action, confirmed: forgetConfirmation)
        try profilesState.receive(.forget(outcome: "unknown", error: "outcome_unknown", observed: observation), for: forgetting)
        precondition(!profilesState.canForget && profilesState.requiresSavedReload && profilesState.requiresFreshStatus)
        let earlyReload = try profilesState.begin(requestID: 3, action: .saved)
        try profilesState.receive(.saved([savedProfile], truncated: false), for: earlyReload)
        precondition(!profilesState.canForget)
        profilesState.observe(observation, owner: false, capability: true)
        precondition(profilesState.requiresFreshStatus)
        profilesState.observe(observation, owner: true, capability: true)
        precondition(!profilesState.requiresFreshStatus && !profilesState.canForget)
        profilesState.disconnect()
        profilesState.observe(observation, owner: true, capability: true)
        precondition(!profilesState.canForget)
        let reloaded = try profilesState.begin(requestID: 1, action: .saved)
        try profilesState.receive(.saved([savedProfile], truncated: false), for: reloaded)
        precondition(profilesState.canForget)
        rejects { _ = try profilesState.begin(requestID: 2, action: forgetConfirmation.action, confirmed: forgetConfirmation) }
        profilesState.prepareForget(savedProfile)
        let finalForget = try profilesState.begin(requestID: 2, action: profilesState.confirmation!.action, confirmed: profilesState.confirmation!)
        try profilesState.receive(.forget(outcome: "forgotten", error: nil, observed: inactiveObservation), for: finalForget)
        precondition(profilesState.profiles.isEmpty && profilesState.current?.connection_uuid == nil)

        // B2: owner-bound events are observations, never terminal replies.
        let challenge = Data(repeating: 7, count: 32).base64URL
        func eventFields(_ observed: [String: Any], sequence: Int = 1, pending: WiFiPending? = nil) -> [String: Any] {
            ["version": 1, "event": "wifi.update", "board_id": board, "authorization": "owner",
             "challenge": challenge, "epoch": 1, "sequence": sequence,
             "request_id": pending.map { $0.requestID as Any } ?? NSNull(),
             "operation": pending.map { $0.operation as Any } ?? NSNull(),
             "phase": pending == nil ? "observed" : "running", "wifi": observed]
        }
        func event(_ fields: [String: Any], previous: Int = 0, pending: WiFiPending? = nil) throws -> WiFiEvent {
            guard let parsed = try WiFiEvent.parseIfPresent(data(fields), boardID: board, mode: .owner,
                challenge: challenge, epoch: 1, previousSequence: previous, pending: pending) else {
                fatalError("Event treated as ordinary reply")
            }
            return parsed
        }
        let idleFields = eventFields(["devices": [device]])
        for (key, value) in ([("board_id", "wrong"), ("authorization", "bootstrap-read-only"),
                             ("challenge", "wrong"), ("epoch", 2), ("sequence", true), ("sequence", 2),
                             ("phase", "running"), ("event", "unknown"), ("password", "not-allowed")] as [(String, Any)]) {
            var invalid = idleFields; invalid[key] = value
            rejects { _ = try event(invalid) }
        }
        rejects { _ = try event(idleFields, previous: 1) }
        rejects { _ = try event(idleFields, previous: Int(UInt32.max)) }
        for mode in [AuthenticatedStatus.TransportMode.bootstrap, .owner] {
            rejects { _ = try WiFiEvent.parseIfPresent(data(idleFields), boardID: board, mode: mode,
                challenge: mode == .owner ? nil : challenge, epoch: 1, previousSequence: 0, pending: nil) }
        }
        let fractionalSequence = String(data: try data(idleFields), encoding: .utf8)!.replacingOccurrences(of: "\"sequence\":1", with: "\"sequence\":1.0")
        rejects { _ = try WiFiEvent.parseIfPresent(Data(fractionalSequence.utf8), boardID: board, mode: .owner,
            challenge: challenge, epoch: 1, previousSequence: 0, pending: nil) }
        var oversizedEvent = try data(idleFields)
        oversizedEvent.append(Data(repeating: 32, count: 16384))
        rejects { _ = try WiFiEvent.parseIfPresent(oversizedEvent, boardID: board, mode: .owner,
            challenge: challenge, epoch: 1, previousSequence: 0, pending: nil) }

        let live = WiFiManagement()
        live.observe(observation, owner: true, capability: true)
        let liveScan = try live.begin(requestID: 1, action: .scan("wlan0"))
        try live.receive(.scan([chosen], truncated: false), for: liveScan)
        live.choose(chosen); live.password = "12345678"; live.prepareConfirmation()
        let liveJoin = try live.begin(requestID: 2, action: live.confirmation!.action, confirmed: live.confirmation!)
        live.clearSecrets()
        let runningFields = eventFields(["devices": [progressingDevice]], pending: liveJoin)
        rejects { _ = try event(runningFields) } // A settled or never-issued context is not accepted.
        for (key, value) in [("request_id", 1 as Any), ("request_id", 3 as Any), ("operation", "wifi.scan" as Any)] {
            var invalid = runningFields; invalid[key] = value
            rejects { _ = try event(invalid, pending: liveJoin) }
        }
        live.receive(try event(runningFields, pending: liveJoin))
        precondition(live.current?.state == 70 && live.pending == liveJoin && !live.canJoin && live.progress != nil)
        live.receive(try event(eventFields(["devices": [device]], sequence: 2), previous: 1, pending: liveJoin))
        precondition(live.pending == liveJoin, "Even an observed connection cannot complete the requested Join")
        try live.receive(.join(outcome: "failed", error: "activation_failed", observed: disconnectedObservation), for: liveJoin)
        let terminalHistory = live.message
        live.receive(try event(eventFields(["devices": [fallbackDevice]], sequence: 3), previous: 2))
        precondition(live.current?.ssid_hex == "5361766564" && live.message == terminalHistory && live.progress == nil)
        live.password = "new-password"; live.prepareConfirmation()
        let liveConfirmation = live.confirmation
        live.receive(try event(eventFields(["devices": [progressingDevice]], sequence: 4), previous: 3))
        precondition(live.password == "new-password" && live.confirmation == liveConfirmation)

        profilesState.disconnect()
        profilesState.observe(observation, owner: true, capability: true)
        let profileLoad = try profilesState.begin(requestID: 1, action: .saved)
        try profilesState.receive(.saved([savedProfile], truncated: false), for: profileLoad)
        profilesState.prepareForget(savedProfile)
        let unknownForget = try profilesState.begin(requestID: 2, action: profilesState.confirmation!.action, confirmed: profilesState.confirmation!)
        try profilesState.receive(.forget(outcome: "unknown", error: "outcome_unknown", observed: observation), for: unknownForget)
        let prematureLoad = try profilesState.begin(requestID: 3, action: .saved)
        profilesState.receive(try event(eventFields(["devices": [device]], pending: prematureLoad), pending: prematureLoad))
        precondition(profilesState.requiresFreshStatus, "Running events cannot unlock an unknown mutation")
        try profilesState.receive(.saved([savedProfile], truncated: false), for: prematureLoad)
        profilesState.receive(try event(eventFields(["devices": [device]], sequence: 2), previous: 1))
        precondition(!profilesState.requiresFreshStatus && !profilesState.canForget)
        let explicitReload = try profilesState.begin(requestID: 4, action: .saved)
        try profilesState.receive(.saved([savedProfile], truncated: false), for: explicitReload)
        precondition(profilesState.canForget)

        // Transport records can split any byte or coalesce several application frames.
        let frameOne = try data(runningFields)
        let frameTwo = try data(idleFields)
        let wire = frameOne + Data([10]) + frameTwo + Data([10])
        for width in [1, wire.count] {
            var decoder = AuthenticatedFrames()
            var decoded: [Data] = []
            for start in stride(from: 0, to: wire.count, by: width) {
                decoded += try decoder.append(wire[start..<min(start + width, wire.count)], maximum: 16384)
            }
            precondition(decoded == [frameOne, frameTwo] && decoder.isEmpty)
        }
        var bounded = AuthenticatedFrames()
        let large = Data(repeating: 65, count: 32767)
        let small = Data(repeating: 66, count: 16383)
        expect(try bounded.append(large + Data([10]) + small + Data([10]), maximum: 32768) == [large, small])
        rejects { var decoder = AuthenticatedFrames(); _ = try decoder.append(Data(repeating: 65, count: 32768), maximum: 32768) }
        rejects { var decoder = AuthenticatedFrames(); _ = try decoder.append(Data([10]), maximum: 16384) }
        print("PASS B2: live event binding/context/sequence/bounds, fragmented/coalesced frames, pending completion separation, retained history/entry and unknown reload gate")
        print("PASS: saved/forget signatures, bounded secret-free profiles, absence evidence, exact target, explicit cancellation and unknown/reconnect/reload gate")
        if CommandLine.arguments.count > 3 {
            let exported: [String: Any] = ["warning": "PUBLIC TEST MATERIAL ONLY", "cases": generatedCases]
            try data(exported).write(to: URL(fileURLWithPath: CommandLine.arguments[3]), options: .atomic)
        }
        print("PASS: public/generated ES256 Wi-Fi proofs, strict response bindings, observed success, byte/security/password boundaries, busy/frozen-confirmation/late/lost/unknown lifecycle")
    }
}
