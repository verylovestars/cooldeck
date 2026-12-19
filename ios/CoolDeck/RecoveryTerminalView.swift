import SwiftUI
import GhosttyTerminal

@MainActor
final class RecoveryTerminalRenderer: ObservableObject {
    let state: TerminalViewState
    let session: InMemoryTerminalSession
    private weak var model: TerminalManagement?
    private let context: OwnerSessionContext?
    @Published var pasteRequest: TerminalClipboardConfirmationRequest?

    init(model: TerminalManagement) {
        self.model = model
        context = model.context
        TerminalDebugLog.disable()
        let terminalState = TerminalViewState(terminalConfiguration: TerminalConfiguration {
            $0.withFontSize(14)
            $0.withCustom("scrollback-limit", "1048576")
            $0.withCustom("clipboard-read", "deny")
            $0.withCustom("clipboard-write", "deny")
        })
        state = terminalState
        let input = model.input
        let openingContext = model.context
        session = InMemoryTerminalSession(write: { data in input.append(data) }, resize: { [weak model, weak terminalState] viewport in
            DispatchQueue.main.async {
                guard let model, model.context == openingContext, terminalState?.surface != nil,
                      viewport.columns > 0, viewport.rows > 0 else { return }
                model.rendererReady(columns: Int(viewport.columns), rows: Int(viewport.rows))
            }
        }, suppressesPixelOnlyResizes: true)
        // Set before creating any surface: the package's default backend executes
        // a local shell, which must never be used by this remote terminal.
        state.configuration = TerminalSurfaceOptions(backend: .inMemory(session), fontSize: 14)
        state.onClose = { [weak model] _ in model?.close() }
        state.onClipboardConfirmationRequest = { [weak self] request in
            guard let self, request.kind == .paste, self.model?.active == true, self.pasteRequest == nil else {
                request.respond(allow: false); return
            }
            self.pasteRequest = request
        }
        model.renderOutput = { [weak self] data in self?.deliver(data) ?? false }
    }
    private func deliver(_ data: Data) -> Bool {
        guard let model, model.active, model.context == context, let surface = state.surface else { return false }
        let stream = model.stream
        session.receive(data)
        session.waitForPendingOutput()
        return model.stream == stream && model.context == context && state.surface === surface
    }
    func confirmPaste(_ allow: Bool) {
        let request = pasteRequest
        pasteRequest = nil
        request?.respond(allow: allow && model?.active == true && model?.context == context)
    }
    func stop() {
        confirmPaste(false)
        model?.renderOutput = nil
        state.isSurfaceVisible = false
    }
}

struct TerminalAccessoryBar: View {
    let state: TerminalViewState
    let transport: String

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                Button("Input") { state.requestFocus() }
                    .frame(minHeight: 44)
                    .accessibilityLabel("\(transport) terminal input")
                    .accessibilityHint("Moves keyboard focus to the terminal input.")
                key("Enter", .enter, label: "Enter")
                Button("Ctrl-C") { state.sendKey(.c, modifiers: .ctrl) }
                    .frame(minWidth: 54, minHeight: 44)
                    .accessibilityLabel("Interrupt foreground command")
                    .accessibilityHint("Sends Control C to the \(transport) terminal.")
                    .accessibilityIdentifier("terminal.interrupt")
                key("Esc", .escape, label: "Escape")
                key("Tab", .tab, label: "Tab")
                key("↑", .arrowUp, label: "Up arrow")
                key("↓", .arrowDown, label: "Down arrow")
                key("←", .arrowLeft, label: "Left arrow")
                key("→", .arrowRight, label: "Right arrow")
            }
            .font(.body.monospaced())
            .dynamicTypeSize(...DynamicTypeSize.accessibility2)
            .padding(.horizontal, 8)
        }
        .frame(minHeight: 52)
    }

    private func key(_ title: String, _ key: TerminalKey, label: String) -> some View {
        Button(title) { state.sendKey(key) }
            .frame(minWidth: 44, minHeight: 44)
            .accessibilityLabel(label)
            .accessibilityHint("Sends \(label) to the \(transport) terminal.")
            .accessibilityIdentifier("terminal.key.\(label)")
    }
}

struct RecoveryTerminalSurface: View {
    @ObservedObject var model: TerminalManagement
    @StateObject private var renderer: RecoveryTerminalRenderer

    init(model: TerminalManagement) {
        self.model = model
        _renderer = StateObject(wrappedValue: RecoveryTerminalRenderer(model: model))
    }
    var body: some View {
        VStack(spacing: 0) {
            Text("Bluetooth · Owner verified · Root-equivalent")
                .font(.caption)
                .foregroundStyle(.orange)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal)
                .padding(.vertical, 8)
                .accessibilityLabel("Terminal transport")
                .accessibilityValue("Direct authenticated Bluetooth terminal. Current owner verified. Administrator with passwordless sudo.")
            TerminalSurfaceView(context: renderer.state)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("Bluetooth terminal output")
                .accessibilityValue("Continuous terminal output is not announced automatically.")
                .accessibilityHint("Use Focus input below to type. Closing, backgrounding, or disconnecting ends the session and never replays input.")
                .accessibilityIdentifier("terminal.surface")
            Divider()
            TerminalAccessoryBar(state: renderer.state, transport: "Bluetooth")
        }
        .onAppear { renderer.state.requestFocus() }
        .onDisappear { renderer.stop() }
        .alert("Paste into administrator shell?", isPresented: Binding(
            get: { renderer.pasteRequest != nil }, set: { if !$0 { renderer.confirmPaste(false) } }
        )) {
            Button("Paste", role: .destructive) { renderer.confirmPaste(true) }
            Button("Cancel", role: .cancel) { renderer.confirmPaste(false) }
        } message: {
            Text("This paste contains protected content or multiple lines. Pasted commands may execute with administrator privileges.")
        }
    }
}

struct RecoveryTerminalView: View {
    @ObservedObject var model: TerminalManagement
    let otherOperationBusy: Bool
    let confirm: (OwnerSessionContext) -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        NavigationStack {
            Group {
                if model.active {
                    RecoveryTerminalSurface(model: model)
                } else {
                    Form {
                        Section("Bluetooth terminal") {
                            Text(model.message)
                            if model.pending != nil { ProgressView("Authorizing administrator shell…") }
                            Button("Open Bluetooth terminal") { model.prepareConfirmation() }
                                .disabled(!model.canRequest || otherOperationBusy)
                                .accessibilityHint(model.canRequest
                                    ? "Shows a separate root-equivalent administrator consent."
                                    : "A verified current-owner Bluetooth connection is required. A recovery QR cannot open a terminal.")
                                .accessibilityIdentifier("terminal.open")
                        }
                        Section("Full administrator access") {
                            Text("This shell runs as cooldeck-admin. Passwordless sudo permits unrestricted root commands that can change or erase the board. Use it only for a board you trust.")
                            Text("No SSH endpoint, Wi-Fi, or Tailscale route is required. The verified current-owner Bluetooth connection and terminal service must still work.")
                            Text("Closing this screen, locking or backgrounding the app, inactivity, or Bluetooth disconnect ends the session. Commands already executed are not undone. Input is never replayed.")
                        }
                        Section("Transport") {
                            Text("This is a direct authenticated Bluetooth terminal. It is not SSH, does not claim a verified SSH host key, and never opens automatically.")
                        }
                    }
                }
            }
            .navigationTitle("Bluetooth terminal")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { model.close(); dismiss() }.accessibilityIdentifier("terminal.close")
                }
            }
            .alert("Open root-equivalent Bluetooth terminal?", isPresented: Binding(
                get: { model.confirmation != nil }, set: { if !$0 { model.cancelConfirmation() } }
            )) {
                if let context = model.confirmation {
                    Button("Open administrator shell", role: .destructive) {
                        if scenePhase == .active { confirm(context) }
                    }.disabled(otherOperationBusy || model.busy)
                }
                Button("Cancel", role: .cancel) { model.cancelConfirmation() }
            } message: {
                Text("Authorize this board and this verified current-owner connection only. A recovery QR cannot open the terminal. Passwordless sudo gives unrestricted root-equivalent access. Nothing is automatically rerun after a disconnect.")
            }
            .onDisappear { model.close() }
            .onChange(of: scenePhase) { if $0 != .active { model.leaveForeground() } }
        }
    }
}
