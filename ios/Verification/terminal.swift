import Foundation

@main struct TerminalVerification {
    @MainActor static func main() async throws {
        func rejects(_ action: () throws -> Void) {
            do { try action(); fatalError("Unsafe terminal boundary accepted") } catch {}
        }
        let context = OwnerSessionContext(session: UUID(), boardID: "00112233445566778899aabbccddeeff", epoch: 1,
                                          fingerprint: String(repeating: "a", count: 64), challenge: Data(repeating: 7, count: 32).base64URL)
        let model = TerminalManagement()
        precondition(!model.canRequest, "Terminal must be disabled without a verified current-owner connection")
        model.prepareConfirmation()
        precondition(model.confirmation == nil, "Unverified and QR-only sessions cannot reach terminal consent")
        model.observe(context: context)
        precondition(model.canRequest)
        model.prepareConfirmation()
        precondition(model.confirmation == context, "Consent must freeze the verified owner connection")
        model.cancelConfirmation()
        precondition(model.confirmation == nil && model.canRequest, "Cancel must have no terminal or transport effect")
        var sent: [TerminalFrame] = []
        model.sendFrame = { raw in
            do { sent.append(try TerminalFrame(raw)); return true } catch { return false }
        }
        func open() throws {
            model.observe(context: context)
            model.prepareConfirmation()
            let pending = try model.begin(requestID: 2, confirmed: context)
            let response = try JSONSerialization.data(withJSONObject: [
                "version": 1, "id": 2, "ok": true, "board_id": context.boardID,
                "authorization": "owner", "operation": "terminal.open",
                "terminal": ["stream": 2, "columns": 80, "rows": 24]
            ])
            try model.receiveOpen(response, for: pending)
        }
        func event(_ kind: UInt8, _ sequence: UInt32, _ payload: Data) throws -> Data {
            let frame = try TerminalFrame(kind: kind, stream: 2, sequence: sequence, payload: payload).encoded()
            return try JSONSerialization.data(withJSONObject: ["version": 1, "event": "terminal.frame", "board_id": context.boardID,
                                                               "authorization": "owner", "frame": frame.base64URL])
        }
        try open()
        model.rendererReady(columns: 80, rows: 24)
        precondition(sent.isEmpty, "No output credit before renderer attachment")
        model.input.append(Data("printf safe\r".utf8))
        await Task.yield()
        precondition(sent.isEmpty, "Input must wait for board credit")
        _ = try model.receiveFrame(event(3, 0, TerminalFrame.credit(4)))
        precondition(sent.count == 1 && sent[0].kind == 1 && sent[0].payload == Data("prin".utf8))
        _ = try model.receiveFrame(event(3, 1, TerminalFrame.credit(64)))
        precondition(sent.filter { $0.kind == 1 }.reduce(Data()) { $0 + $1.payload } == Data("printf safe\r".utf8))
        var output = Data()
        model.renderOutput = { data in output.append(data); return true }
        model.rendererReady(columns: 111, rows: 37)
        precondition(sent.contains { $0.kind == 4 && $0.payload == Data([0, 111, 0, 37]) })
        let bytes = Data("\u{1b}[31mé\u{1b}[0m\r\n".utf8)
        _ = try model.receiveFrame(event(2, 2, bytes))
        precondition(output == bytes)
        rejects { _ = try model.receiveFrame(event(2, 2, bytes)) }
        let before = sent.count
        model.renderOutput = { _ in model.disconnect(); return true }
        rejects { _ = try model.receiveFrame(event(2, 3, bytes)) }
        precondition(sent.count == before, "Renderer teardown must not return stale credit")
        model.observe(context: context)
        model.prepareConfirmation()
        let stale = model.confirmation!
        model.observe(context: OwnerSessionContext(session: UUID(), boardID: context.boardID, epoch: 2,
                                                  fingerprint: context.fingerprint, challenge: context.challenge))
        rejects { _ = try model.begin(requestID: 3, confirmed: stale) }
        model.disconnect()
        try open()
        model.input.append(Data(repeating: 65, count: 8193))
        _ = try model.receiveFrame(event(3, 0, TerminalFrame.credit(1)))
        precondition(!model.active, "Oversized queued input must terminate, never truncate and execute")
        let retiredInput = model.input
        let beforeReplacement = sent.count
        try open()
        retiredInput.append(Data("stale command\r".utf8))
        _ = try model.receiveFrame(event(3, 0, TerminalFrame.credit(8192)))
        precondition(!sent.suffix(from: beforeReplacement).contains { $0.kind == 1 },
                     "Retired renderer input must not enter a replacement session")
        let closeStart = sent.count
        model.close()
        precondition(!model.active && model.context == nil)
        precondition(sent.count == closeStart + 1 && sent.last?.kind == 5 && sent.last?.payload == Data([0]),
                     "Explicit close must emit one bounded close frame and retire the session")
        let closedInput = model.input
        closedInput.append(Data("must not replay\r".utf8))
        let afterClose = sent.count
        try open()
        let backgroundStart = sent.count
        model.leaveForeground()
        precondition(!model.active && model.context == nil)
        precondition(sent.count == backgroundStart + 1 && sent.last?.kind == 5,
                     "Leaving the foreground must close the remote terminal before cleanup")
        let afterBackground = sent.count
        model.observe(context: context)
        model.prepareConfirmation()
        model.disconnect()
        precondition(!model.busy && model.context == nil && model.confirmation == nil)
        closedInput.append(Data("still retired\r".utf8))
        precondition(afterClose < afterBackground && sent.count == afterBackground,
                     "Disconnect cleanup must discard input without replay")
        if CommandLine.arguments.count == 3 {
            let vectors = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))) as! [String: Any]
            let owner = vectors["owner"] as! [String: Any]
            let board = vectors["board"] as! [String: Any]
            let credential = OwnerCredential(
                privateKey: try Data.canonicalBase64URL(owner["private_pkcs8_der"] as! String, maximum: 4096),
                certificate: try Data.canonicalBase64URL(owner["certificate_der"] as! String, maximum: 4096),
                boardPin: try Data.canonicalBase64URL(board["certificate_der"] as! String, maximum: 4096), epoch: 1)
            let request = try credential.terminalRequest(boardID: context.boardID, challenge: context.challenge,
                                                         requestID: 2, columns: 80, rows: 24)
            try request.write(to: URL(fileURLWithPath: CommandLine.arguments[2]), options: .atomic)
        }
        print("Native Bluetooth terminal: owner-required disablement, consent/cancel, bounded credit, ordered render, close, disconnect/background cleanup, stale confirmation and no replay passed")
    }
}
