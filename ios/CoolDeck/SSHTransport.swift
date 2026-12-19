import Foundation
import Combine
import SwiftUI
import GhosttyTerminal
import NIOCore
import NIOPosix
import NIOSSH

/// The wire encoding used by `ssh-keygen -l`: the complete SSH public-key blob,
/// including its algorithm string and length fields.
enum SSHHostKeyBlob {
    static func raw(_ key: NIOSSHPublicKey) throws -> Data {
        let openSSH = String(openSSHPublicKey: key)
        let fields = openSSH.split(separator: " ", maxSplits: 1)
        guard fields.count == 2, let blob = Data(base64Encoded: String(fields[1])) else {
            throw SSHConnectionFailure.hostKeyMismatch
        }
        return blob
    }
}

private final class SSHHostKeyDelegate: NIOSSHClientServerAuthenticationDelegate {
    private let profile: SSHProfile
    private var verified = false

    init(profile: SSHProfile) { self.profile = profile }

    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        do {
            try SSHHostKeyVerifier.verify(rawPublicKeyBlob: try SSHHostKeyBlob.raw(hostKey), profile: profile)
            verified = true
            validationCompletePromise.succeed(())
        } catch {
            validationCompletePromise.fail(error)
        }
    }

    var isVerified: Bool { verified }
}

private final class SSHAuthenticationDelegate: NIOSSHClientUserAuthenticationDelegate {
    private let profile: SSHProfile
    private let hostKey: SSHHostKeyDelegate
    private var offered = false

    init(profile: SSHProfile, hostKey: SSHHostKeyDelegate) {
        self.profile = profile
        self.hostKey = hostKey
    }

    func nextAuthenticationType(availableMethods: NIOSSHAvailableUserAuthenticationMethods,
                                nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>) {
        guard hostKey.isVerified, !offered else {
            nextChallengePromise.fail(SSHConnectionFailure.authenticationFailure)
            return
        }
        offered = true
        switch profile.authentication {
        case .none:
            nextChallengePromise.succeed(NIOSSHUserAuthenticationOffer(username: profile.username, serviceName: "ssh-connection", offer: .none))
        case .password(let password):
            guard availableMethods.contains(.password) else { nextChallengePromise.fail(SSHConnectionFailure.authenticationFailure); return }
            nextChallengePromise.succeed(NIOSSHUserAuthenticationOffer(username: profile.username, serviceName: "ssh-connection", offer: .password(.init(password: password))))
        case .privateKey:
            nextChallengePromise.fail(SSHConnectionFailure.authenticationFailure)
        }
    }
}

private final class SSHTerminalChannelHandler: ChannelDuplexHandler, @unchecked Sendable {
    typealias InboundIn = SSHChannelData
    typealias OutboundIn = SSHChannelData
    typealias OutboundOut = SSHChannelData

    private let input: TerminalInputBuffer
    private let output: (Data) -> Void
    private let ready: () -> Void
    private let failed: (Error) -> Void
    private var ptyAccepted = false
    private var shellAccepted = false
    private var channel: Channel?
    private var pendingResize: (Int, Int)?

    init(input: TerminalInputBuffer, output: @escaping (Data) -> Void, ready: @escaping () -> Void, failed: @escaping (Error) -> Void) {
        self.input = input; self.output = output; self.ready = ready; self.failed = failed
    }

    func handlerAdded(context: ChannelHandlerContext) {
        channel = context.channel
        input.setWake { [weak self] in self?.channel?.eventLoop.execute { self?.flushInput() } }
        context.channel.setOption(ChannelOptions.autoRead, value: false).whenFailure { [weak self] error in self?.failed(error) }
    }

    func channelActive(context: ChannelHandlerContext) {
        let request = SSHChannelRequestEvent.PseudoTerminalRequest(wantReply: true, term: "xterm-256color", terminalCharacterWidth: 80, terminalRowHeight: 24, terminalPixelWidth: 0, terminalPixelHeight: 0, terminalModes: .init([:]))
        context.triggerUserOutboundEvent(request).whenFailure { [weak self] error in self?.failed(error) }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is ChannelSuccessEvent {
            if !ptyAccepted {
                ptyAccepted = true
                context.triggerUserOutboundEvent(SSHChannelRequestEvent.ShellRequest(wantReply: true)).whenFailure { [weak self] error in self?.failed(error) }
            } else if !shellAccepted {
                shellAccepted = true
                input.enable(true)
                ready()
                flushInput()
                context.read()
            }
        } else if event is ChannelFailureEvent {
            failed(SSHConnectionFailure.routeFailure)
        } else {
            context.fireUserInboundEventTriggered(event)
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let inbound = unwrapInboundIn(data)
        guard case .byteBuffer(let buffer) = inbound.data else { failed(SSHConnectionFailure.closed); return }
        let bytes = Data(buffer.readableBytesView)
        guard bytes.count <= 65_536 else { failed(SSHConnectionFailure.closed); return }
        output(bytes)
        // Manual reads form the output backpressure boundary. The UI asks for the next read only
        // after Ghostty has consumed this buffer.
    }

    func channelWritabilityChanged(context: ChannelHandlerContext) { flushInput() }

    func resize(columns: Int, rows: Int) {
        guard ptyAccepted, let channel else { pendingResize = (columns, rows); return }
        channel.eventLoop.execute { [weak self] in
            guard let self, self.ptyAccepted else { return }
            self.channel?.pipeline.context(handlerType: SSHTerminalChannelHandler.self).flatMap { context in
                context.triggerUserOutboundEvent(SSHChannelRequestEvent.WindowChangeRequest(terminalCharacterWidth: columns, terminalRowHeight: rows, terminalPixelWidth: 0, terminalPixelHeight: 0))
            }.whenFailure { self.failed($0) }
        }
    }

    func requestRead() { channel?.eventLoop.execute { [weak self] in self?.channel?.read() } }

    private func flushInput() {
        guard shellAccepted, let channel, channel.isWritable else { return }
        guard let bytes = input.take(8192), !bytes.isEmpty else { return }
        var buffer = channel.allocator.buffer(capacity: bytes.count)
        buffer.writeBytes(bytes)
        channel.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(buffer))).whenFailure { [weak self] error in self?.failed(error) }
        if let size = pendingResize { pendingResize = nil; resize(columns: size.0, rows: size.1) }
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) { failed(error) }
    func channelInactive(context: ChannelHandlerContext) { failed(SSHConnectionFailure.closed) }
}

final class SSHTransport: @unchecked Sendable {
    private let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
    private var parent: Channel?
    private var terminal: SSHTerminalChannelHandler?
    private let lock = NSLock()

    deinit { close() }

    func connect(profile: SSHProfile, input: TerminalInputBuffer, output: @escaping (Data) -> Void,
                 ready: @escaping () -> Void, failed: @escaping (Error) -> Void) {
        let hostKey = SSHHostKeyDelegate(profile: profile)
        let auth = SSHAuthenticationDelegate(profile: profile, hostKey: hostKey)
        let bootstrap = ClientBootstrap(group: group).channelOption(ChannelOptions.tcpOption(.tcp_nodelay), value: 1).channelInitializer { [weak self] parent in
            parent.eventLoop.makeCompletedFuture {
                try parent.pipeline.syncOperations.addHandler(NIOSSHHandler(role: .client(.init(userAuthDelegate: auth, serverAuthDelegate: hostKey)), allocator: parent.allocator, inboundChildChannelInitializer: nil))
                try parent.pipeline.syncOperations.addHandler(SSHParentFailureHandler(failed: failed))
                self?.lock.lock(); self?.parent = parent; self?.lock.unlock()
            }
        }
        bootstrap.connect(host: profile.host, port: profile.port).flatMap { [weak self] parent -> EventLoopFuture<Channel> in
            guard let self else { return parent.eventLoop.makeFailedFuture(SSHConnectionFailure.closed) }
            let promise = parent.eventLoop.makePromise(of: Channel.self)
            return parent.pipeline.handler(type: NIOSSHHandler.self).flatMap { ssh in
                ssh.createChannel(promise) { child, type in
                    guard type == .session else { return child.eventLoop.makeFailedFuture(SSHConnectionFailure.routeFailure) }
                    return child.eventLoop.makeCompletedFuture {
                        let handler = SSHTerminalChannelHandler(input: input, output: output, ready: ready, failed: failed)
                        self.lock.lock(); self.terminal = handler; self.lock.unlock()
                        try child.pipeline.syncOperations.addHandler(handler)
                    }
                }
                return promise.futureResult
            }
        }.whenFailure { error in failed(error) }
    }

    func resize(columns: Int, rows: Int) { lock.lock(); let terminal = self.terminal; lock.unlock(); terminal?.resize(columns: columns, rows: rows) }
    func readNext() { lock.lock(); let terminal = self.terminal; lock.unlock(); terminal?.requestRead() }
    func close() {
        lock.lock(); let parent = self.parent; self.parent = nil; terminal = nil; lock.unlock()
        parent?.close(promise: nil)
        try? group.syncShutdownGracefully()
    }
}

private final class SSHParentFailureHandler: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer
    private let failed: (Error) -> Void
    init(failed: @escaping (Error) -> Void) { self.failed = failed }
    func errorCaught(context: ChannelHandlerContext, error: Error) { failed(error); context.close(promise: nil) }
    func channelInactive(context: ChannelHandlerContext) { failed(SSHConnectionFailure.closed) }
}

@MainActor
final class SSHTerminalModel: ObservableObject {
    @Published private(set) var state = "Ready to connect over the authenticated automatic route."
    @Published private(set) var connected = false
    @Published private(set) var failure: SSHConnectionFailure?
    @Published private(set) var attempt = UUID()
    let profile: SSHProfile
    let input = TerminalInputBuffer()
    var renderOutput: ((Data) -> Bool)?
    private var transport: SSHTransport?
    private var deadline: DispatchSourceTimer?
    private var outputBytes = 0

    init(profile: SSHProfile) { self.profile = profile }

    func connect() {
        guard !connected, transport == nil else { return }
        let token = UUID(); attempt = token; outputBytes = 0; failure = nil; input.enable(false); state = "Connecting to \(profile.host)…"
        let transport = SSHTransport(); self.transport = transport
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now() + 30); timer.setEventHandler { [weak self] in self?.fail(SSHConnectionFailure.openTimedOut, token: token) }; timer.resume(); deadline = timer
        transport.connect(profile: profile, input: input, output: { [weak self] data in
            DispatchQueue.main.async { self?.receive(data, token: token) }
        }, ready: { [weak self] in
            DispatchQueue.main.async { guard let self, self.attempt == token, self.transport != nil else { return }; self.connected = true; self.state = "Connected · verified host key"; self.deadline?.cancel(); self.deadline = nil }
        }, failed: { [weak self] error in DispatchQueue.main.async { self?.fail(error, token: token) } })
    }

    func resize(columns: Int, rows: Int) { guard connected, columns > 0, rows > 0 else { return }; transport?.resize(columns: columns, rows: rows) }
    func close() { let active = attempt; fail(SSHConnectionFailure.closed, token: active, quiet: true) }

    private func receive(_ data: Data, token: UUID) {
        guard attempt == token, connected, outputBytes + data.count <= 65_536, renderOutput?(data) == true else { fail(SSHConnectionFailure.closed, token: token); return }
        outputBytes += data.count
        outputBytes -= data.count
        guard attempt == token, connected else { return }
        transport?.readNext()
    }

    private func fail(_ error: Error, token: UUID, quiet: Bool = false) {
        guard attempt == token else { return }
        deadline?.cancel(); deadline = nil; input.enable(false)
        let transport = self.transport; self.transport = nil; connected = false
        if !quiet {
            failure = error as? SSHConnectionFailure
            state = (error as? LocalizedError)?.errorDescription ?? "SSH connection failed."
        }
        transport?.close()
    }
}


@MainActor
private final class SSHTerminalRenderer: ObservableObject {
    let state: TerminalViewState
    let session: InMemoryTerminalSession
    private weak var model: SSHTerminalModel?
    @Published var pasteRequest: TerminalClipboardConfirmationRequest?

    init(model: SSHTerminalModel) {
        self.model = model
        TerminalDebugLog.disable()
        let terminalState = TerminalViewState(terminalConfiguration: TerminalConfiguration { $0.withFontSize(14); $0.withCustom("scrollback-limit", "1048576"); $0.withCustom("clipboard-read", "deny"); $0.withCustom("clipboard-write", "deny") })
        state = terminalState
        let input = model.input
        session = InMemoryTerminalSession(write: { data in input.append(data) }, resize: { [weak model, weak terminalState] viewport in
            DispatchQueue.main.async { guard terminalState?.surface != nil else { return }; model?.resize(columns: Int(viewport.columns), rows: Int(viewport.rows)) }
        }, suppressesPixelOnlyResizes: true)
        state.configuration = TerminalSurfaceOptions(backend: .inMemory(session), fontSize: 14)
        state.onClose = { [weak model] _ in model?.close() }
        state.onClipboardConfirmationRequest = { [weak self] request in guard let self, self.model?.connected == true, request.kind == .paste else { request.respond(allow: false); return }; self.pasteRequest = request }
        model.renderOutput = { [weak self] data in guard let self, self.model?.connected == true, self.state.surface != nil else { return false }; self.session.receive(data); self.session.waitForPendingOutput(); return self.model?.connected == true }
    }
    func confirmPaste(_ allow: Bool) {
        let request = pasteRequest
        pasteRequest = nil
        request?.respond(allow: allow && model?.connected == true)
    }

    func stop() {
        confirmPaste(false)
        model?.renderOutput = nil
        state.isSurfaceVisible = false
    }
}

struct SSHTerminalView: View {
    @StateObject private var model: SSHTerminalModel
    @StateObject private var renderer: SSHTerminalRenderer
    private let openRecovery: (() -> Void)?
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    init(profile: SSHProfile, openRecovery: (() -> Void)? = nil) {
        let model = SSHTerminalModel(profile: profile)
        _model = StateObject(wrappedValue: model)
        _renderer = StateObject(wrappedValue: SSHTerminalRenderer(model: model))
        self.openRecovery = openRecovery
    }

    var body: some View {
        NavigationStack {
            Group {
                if model.connected {
                    VStack(spacing: 0) {
                        Text("Transport · SSH · Verified host key\n\(model.profile.username)@\(model.profile.host):\(model.profile.port)")
                            .font(.caption)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                            .accessibilityLabel("Terminal transport")
                            .accessibilityValue("SSH with verified host key. \(model.profile.username) at \(model.profile.host), port \(model.profile.port).")
                        TerminalSurfaceView(context: renderer.state)
                            .accessibilityElement(children: .ignore)
                            .accessibilityLabel("SSH terminal output")
                            .accessibilityValue("Continuous terminal output is not announced automatically.")
                            .accessibilityHint("Use Focus input below to type. Closing never replays input.")
                            .accessibilityIdentifier("ssh.terminal.surface")
                            .frame(minHeight: 160)
                            .layoutPriority(1)
                        Divider()
                        TerminalAccessoryBar(state: renderer.state, transport: "SSH")
                    }
                } else {
                    Form {
                        Section("Transport") {
                            LabeledContent("Method", value: "SSH · Verified host key")
                            Text("BLE recovery is a separate owner-authorized transport and is never opened automatically.")
                                .foregroundStyle(.secondary)
                        }
                        Section("Saved route identity") {
                            LabeledContent("Endpoint", value: "\(model.profile.host):\(model.profile.port)")
                            LabeledContent("Account", value: model.profile.username)
                            Text(model.profile.hostKeyFingerprint)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                                .accessibilityLabel("Pinned SSH host-key fingerprint")
                                .accessibilityValue(model.profile.hostKeyFingerprint)
                        }
                        if let failure = model.failure {
                            SSHConnectionFailureDetail(failure: failure, profile: model.profile,
                                                       openRecovery: openRecovery)
                        } else {
                            Section("Connection") {
                                Text(model.state)
                                    .accessibilityLabel("SSH connection status")
                                    .accessibilityValue(model.state)
                                Button(model.state.hasPrefix("Connecting") ? "Connecting…" : "Connect over saved route") {
                                    model.connect()
                                }
                                .disabled(model.state.hasPrefix("Connecting"))
                                .accessibilityIdentifier("ssh.connect")
                            }
                        }
                        Section("Recovery") {
                            Text("If this verified route fails, close it or choose recovery explicitly. Nothing switches to BLE or USB automatically.")
                            if let openRecovery {
                                Button("Choose explicit recovery", action: openRecovery)
                                    .accessibilityIdentifier("ssh.recovery.choice")
                            }
                        }
                    }
                }
            }
            .navigationTitle("SSH terminal")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(model.connected ? "Disconnect" : "Close") {
                        model.close()
                        dismiss()
                    }
                    .accessibilityIdentifier("ssh.close")
                }
            }
            .onAppear { if model.connected { renderer.state.requestFocus() } }
            .onDisappear { renderer.stop(); model.close() }
            .onChange(of: scenePhase) { if $0 != .active { model.close() } }
            .alert("Paste into verified SSH shell?", isPresented: Binding(
                get: { renderer.pasteRequest != nil },
                set: { if !$0 { renderer.confirmPaste(false) } }
            )) {
                Button("Paste") { renderer.confirmPaste(true) }
                Button("Cancel", role: .cancel) { renderer.confirmPaste(false) }
            } message: {
                Text("This paste contains protected content or multiple lines. Commands are sent only to the displayed verified SSH route.")
            }
        }
    }
}

struct SSHTerminalProfilePicker: View {
    let observation: AuthenticatedStatus.SSH?
    let openRecovery: (() -> Void)?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section("Automatic trusted route") {
                    if let observation, let profile = SSHProfile(authenticated: observation),
                       let route = observation.selectedRoute {
                        LabeledContent("Route", value: "\(route.kind.capitalized) · \(profile.host):\(profile.port)")
                        LabeledContent("Account", value: profile.username)
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Host-key pin")
                            Text(profile.hostKeyFingerprint)
                                .font(.footnote.monospaced())
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                        .accessibilityElement(children: .combine)
                        Text("Selected automatically from authenticated board status. The server key must match this pin before authentication.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        NavigationLink("Open verified SSH") {
                            SSHTerminalView(profile: profile, openRecovery: openRecovery)
                        }
                        .accessibilityIdentifier("ssh.automatic.open")
                    } else {
                        Text(blockedMessage)
                            .foregroundStyle(.secondary)
                        Text("No manual endpoint, route override, or Trust Anyway action is available.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                Section("Explicit fallback") {
                    Text("An SSH failure never executes Bluetooth recovery. Choose it explicitly after leaving SSH.")
                    if let openRecovery {
                        Button("Choose Bluetooth recovery options", action: openRecovery)
                            .accessibilityIdentifier("ssh.recovery.choice")
                    }
                }
            }
            .navigationTitle("Open terminal")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }

    private var blockedMessage: String {
        switch observation?.state {
        case "no_route":
            return "Blocked: no trusted Tailscale, Wi-Fi, or USB route was observed by the authenticated board."
        case "owner_required":
            return "Blocked: connect as the verified owner to receive route and host-key metadata."
        case "legacy_metadata_unavailable":
            return "Blocked: this board status predates trusted route and host-key metadata. No SSH identity was inferred."
        case "blocked":
            return "Blocked: the board could not provide its SSH account and host-key pin safely."
        default:
            return "Blocked: no current authenticated SSH route is available."
        }
    }
}
