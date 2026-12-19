import SwiftUI

/// Presentation and operation state only; production transport remains BoardConnection.
@MainActor
final class WiFiManagement: ObservableObject {
    struct Confirmation: Equatable {
        let session: UUID
        let action: WiFiAction
    }
    @Published private(set) var session = UUID()
    @Published private(set) var available = false
    @Published private(set) var unavailableReason = "Connect with a verified owner identity to manage Wi-Fi."
    @Published private(set) var devices: [WiFiObservation.Device] = []
    @Published private(set) var networks: [WiFiNetwork] = []
    @Published private(set) var truncated = false
    @Published private(set) var pending: WiFiPending?
    @Published private(set) var requiresFreshStatus = false
    @Published private(set) var message: String?
    @Published private(set) var interface = ""
    @Published private(set) var selected: WiFiNetwork?
    @Published private(set) var selectedSecurity: WiFiSecurity?
    @Published var password = ""
    @Published private(set) var confirmation: Confirmation?
    @Published private(set) var profiles: [WiFiSavedNetwork] = []
    @Published private(set) var profilesObservedAt: Date?
    @Published private(set) var profilesTruncated = false
    @Published private(set) var requiresSavedReload = false
    private var statusAfterUnknownForget = false
    @Published private(set) var observedAt: Date?
    @Published private(set) var liveUpdates = false
    @Published private(set) var progress: String?
    private var observationLabel = "Not checked"
    var busy: Bool { pending != nil }
    var canJoin: Bool { available && !busy && !requiresFreshStatus && selectedSecurity?.accepts(password) == true }
    var canForget: Bool { available && !busy && !requiresFreshStatus && !requiresSavedReload && profilesObservedAt != nil }
    var current: WiFiObservation.Device? { devices.first { $0.interface == interface } }
    var connectionLabel: String { current?.connectionLabel ?? observationLabel }

    func receive(_ event: WiFiEvent) {
        liveUpdates = true
        if let pending, event.requestID == pending.requestID {
            progress = "Board is processing \(pending.action.key)…"
        }
        observe(event.observation, owner: true, capability: true, preservingEntry: true,
                reconciling: event.requestID == nil && pending == nil)
    }

    func observe(_ observation: WiFiObservation, owner: Bool, capability: Bool, preservingEntry: Bool = false,
                 reconciling: Bool = true) {
        if !preservingEntry { clearSecrets() }
        observedAt = Date(); observationLabel = observation.label
        devices = (observation.devices ?? []).filter { WiFiValue.interface($0.interface) }
        available = owner && capability && devices.contains { $0.managed == true }
        unavailableReason = !owner ? "A verified owner connection is required; recovery QR sessions cannot manage Wi-Fi." :
            !capability ? "NetworkManager is unavailable on this board." : "No managed Wi-Fi interface is available."
        if !devices.contains(where: { $0.interface == interface && $0.managed == true }) {
            chooseInterface(devices.first(where: { $0.managed == true })?.interface ?? "")
        }
        if !available { clearSecrets() }
        if owner && reconciling && observation.devices != nil && requiresSavedReload { statusAfterUnknownForget = true }
        if owner && reconciling && observation.devices != nil && requiresFreshStatus {
            requiresFreshStatus = false
            message = requiresSavedReload ? "Fresh owner status received. Reload saved networks before another Forget; the earlier outcome remains unknown." :
                "Fresh owner status received. The earlier join outcome was unknown; inspect the current network before another explicit join."
        }
    }
    func chooseInterface(_ value: String) {
        guard !busy else { return }
        interface = value; networks = []; selected = nil; selectedSecurity = nil; truncated = false
        clearSecrets()
    }
    func choose(_ network: WiFiNetwork) {
        guard available, !busy, networks.contains(network), network.security != nil else { return }
        selected = network
        selectedSecurity = network.security
        if !requiresFreshStatus { message = nil }
        clearSecrets()
    }
    func chooseSecurity(_ security: WiFiSecurity) {
        guard available, !busy, selected?.securityChoices.contains(security) == true,
              selectedSecurity != security else { return }
        clearSecrets()
        selectedSecurity = security
    }
    func prepareConfirmation() {
        guard canJoin, let network = selected, let security = selectedSecurity else { return }
        confirmation = Confirmation(session: session, action: .join(WiFiTarget(interface: interface, ssidHex: network.ssidHex, security: security)))
    }
    func prepareForget(_ profile: WiFiSavedNetwork) {
        guard canForget, profiles.contains(profile) else { return }
        clearSecrets()
        confirmation = Confirmation(session: session, action: .forget(profile))
    }
    func clearSecrets() { password = ""; confirmation = nil }
    func begin(requestID: Int, action: WiFiAction, confirmed: Confirmation? = nil) throws -> WiFiPending {
        guard available, !busy, (1...Int(UInt32.max)).contains(requestID) else { throw AuthenticatedStatus.Invalid.response }
        if action.isMutation {
            guard let confirmed, confirmation == confirmed, confirmed.session == session, confirmed.action == action
            else { throw AuthenticatedStatus.Invalid.response }
        } else if confirmed != nil { throw AuthenticatedStatus.Invalid.response }
        switch action {
        case .join(let target):
            guard canJoin, target.interface == interface, target.ssidHex == selected?.ssidHex,
                  target.security == selectedSecurity, selected?.securityChoices.contains(target.security) == true
            else { throw AuthenticatedStatus.Invalid.response }
            message = "Joining Wi-Fi… Waiting for observed connection state."
        case .forget(let profile):
            guard canForget, profiles.contains(profile) else { throw AuthenticatedStatus.Invalid.response }
            message = "Forgetting saved network… Waiting for observed removal and disconnection."
        case .scan(let value):
            guard value == interface, WiFiValue.interface(value) else { throw AuthenticatedStatus.Invalid.response }
            selected = nil; selectedSecurity = nil; networks = []; truncated = false
            clearSecrets()
            message = "Scanning nearby networks…"
        case .saved:
            profiles = []; profilesObservedAt = nil; profilesTruncated = false
            clearSecrets()
            message = "Loading saved networks…"
        }
        let operation = WiFiPending(session: session, requestID: requestID, action: action)
        progress = nil
        pending = operation
        return operation
    }
    func receive(_ reply: WiFiReply, for operation: WiFiPending) throws {
        guard pending == operation, session == operation.session else { throw AuthenticatedStatus.Invalid.response }
        pending = nil; progress = nil
        clearSecrets()
        switch reply {
        case .scan(let values, let omitted):
            networks = values; truncated = omitted
            message = values.isEmpty ? "No networks found in this scan." : "Select a supported network."
        case .saved(let values, let omitted):
            profiles = values; profilesTruncated = omitted; profilesObservedAt = Date()
            if requiresSavedReload && statusAfterUnknownForget && !requiresFreshStatus {
                requiresSavedReload = false; statusAfterUnknownForget = false
            }
            message = values.isEmpty ? "No saved Wi-Fi profiles were returned." : "Select a saved profile to explicitly forget."
        case .forget(let outcome, let error, let observation):
            devices = observation.devices ?? []; observedAt = Date(); observationLabel = observation.label
            if outcome == "unknown" {
                requiresFreshStatus = true; requiresSavedReload = true; statusAfterUnknownForget = false
                message = "Forget outcome is unknown. The profile may have been removed. Refresh owner status and reload saved networks before another Forget."
            } else if outcome == "forgotten" {
                if case .forget(let profile) = operation.action { profiles.removeAll { $0.id == profile.id } }
                message = "Saved profile removed and its connection is inactive. Other saved networks may reconnect automatically."
            } else { message = WiFiValue.message(error ?? "backend_rejected") }
        case .rejected(let code):
            if operation.action.isMutation && ["outcome_unknown", "activation_timeout", "operation_timeout", "timeout", "observation_unavailable", "wifi_response_too_large"].contains(code) {
                requiresFreshStatus = true
                if case .forget = operation.action { requiresSavedReload = true; statusAfterUnknownForget = false }
                message = "Wi-Fi change outcome is unknown. Refresh owner status before trying again; reload saved networks before another Forget."
            } else { message = WiFiValue.message(code) }
        case .join(let outcome, let error, let observation):
            devices = observation.devices ?? []
            observedAt = Date(); observationLabel = observation.label
            requiresFreshStatus = outcome == "unknown"
            if outcome == "connected" { message = "Joined Wi-Fi. The board reports an assigned address; Internet access is not verified." }
            else if outcome == "unknown" { message = "Join outcome is unknown. The saved network may activate later. Refresh owner status before trying again." }
            else { message = WiFiValue.message(error ?? "backend_rejected") + " Saved networks may reconnect automatically; see the latest observation below." }
        }
    }
    func disconnect() {
        if pending?.action.isMutation == true {
            requiresFreshStatus = true
            if case .forget = pending?.action { requiresSavedReload = true; statusAfterUnknownForget = false }
            message = "Wi-Fi change outcome is unknown. Reconnect with Bluetooth and refresh owner status; reload saved networks before another Forget."
        }
        if requiresSavedReload { requiresFreshStatus = true }
        pending = nil; available = false; session = UUID(); devices = []; networks = []; selected = nil
        selectedSecurity = nil
        liveUpdates = false; progress = nil; observedAt = nil; observationLabel = "Not checked"
        profiles = []; profilesObservedAt = nil; statusAfterUnknownForget = false
        unavailableReason = "Reconnect with a verified owner identity to manage Wi-Fi."
        clearSecrets()
    }
    func notSent() {
        pending = nil; clearSecrets()
        message = "Wi-Fi request was not sent. Refresh owner status and try again."
    }
}

#if os(iOS)
@MainActor
struct WiFiManagementView: View {
    @ObservedObject var model: WiFiManagement
    let otherOperationBusy: Bool
    let scan: () -> Void
    let saved: () -> Void
    let confirm: (WiFiManagement.Confirmation) -> Void
    let refresh: () -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var showsPassword = false
    private var confirmationPresented: Binding<Bool> {
        Binding(get: { model.confirmation != nil }, set: {
            if !$0 {
                showsPassword = false
                model.clearSecrets()
            }
        })
    }
    var body: some View {
        NavigationStack {
            ScrollViewReader { proxy in
            Form {
                if let message = model.message {
                    Section("Wi-Fi operation result") {
                        if model.busy { ProgressView(model.progress ?? "Waiting for the board…") }
                        Text(message).accessibilityIdentifier("wifi.result")
                    }.id("wifi.result")
                }
                Section("Board Wi-Fi") {
                    if !model.available { Text(model.unavailableReason).foregroundStyle(.secondary) }
                    if model.devices.filter({ $0.managed == true }).count > 1 {
                        Picker("Interface", selection: Binding(get: { model.interface }, set: model.chooseInterface)) {
                            ForEach(model.devices.filter { $0.managed == true }, id: \.interface) { Text($0.interface).tag($0.interface) }
                        }.disabled(model.busy || otherOperationBusy)
                    } else if !model.interface.isEmpty { LabeledContent("Interface", value: model.interface) }
                    if let current = model.current {
                        LabeledContent("Last observed network", value: current.networkName)
                        Text(model.connectionLabel)
                        Text("Internet access is not verified.").font(.footnote).foregroundStyle(.secondary)
                        ForEach(current.addresses ?? [], id: \.address) { Text($0.address).font(.body.monospaced()) }
                    }
                    if model.current == nil { Text(model.connectionLabel) }
                    if let observedAt = model.observedAt {
                        HStack { Text("Observed"); Text(observedAt, style: .relative) }
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                    Text(model.liveUpdates ? "Live board observations. Updates do not retry or complete an operation." :
                         "Waiting for live board observations. Manual refresh remains available.")
                        .font(.footnote).foregroundStyle(.secondary).accessibilityIdentifier("wifi.live")
                    Button("Refresh owner status", action: refresh).disabled(model.busy || otherOperationBusy)
                }
                Section("Nearby networks") {
                    Button(model.pending?.action.key == "scan" ? "Scanning…" : "Scan nearby networks", action: scan)
                        .disabled(!model.available || model.busy || otherOperationBusy)
                        .accessibilityIdentifier("wifi.scan")
                    ForEach(model.networks) { network in
                        Button { model.choose(network) } label: {
                            HStack {
                                VStack(alignment: .leading) {
                                    Text(network.name)
                                    Text("\(network.security == nil ? "Unsupported or hidden" : network.securityChoices.map(\.label).joined(separator: " / ")) · Signal \(network.strength)%")
                                        .font(.subheadline).foregroundStyle(.secondary)
                                }
                                Spacer()
                                if model.selected == network { Image(systemName: "checkmark").accessibilityLabel("Selected") }
                            }
                        }.disabled(network.security == nil || model.busy || otherOperationBusy)
                    }
                    if model.truncated { Text("Some networks were omitted to keep this scan bounded. Scan again if needed.").font(.footnote) }
                }
                if let network = model.selected, let security = model.selectedSecurity {
                    Section("Join \(network.name)") {
                        if network.securityChoices.count > 1 {
                            Picker("Security", selection: Binding(get: { security }, set: model.chooseSecurity)) {
                                ForEach(network.securityChoices, id: \.rawValue) { Text($0.label).tag($0) }
                            }
                            .disabled(model.busy || otherOperationBusy)
                            .accessibilityIdentifier("wifi.security")
                            Text("Automatic lets NetworkManager negotiate using the board's supported security modes; it may use WPA2 instead of WPA3. WPA3-only requires SAE support. Changing modes clears the password and requires a new confirmation; failed joins are never retried automatically.")
                                .font(.footnote).foregroundStyle(.secondary)
                        } else { Text(security.label) }
                        if security != .open {
                            Group {
                                if showsPassword {
                                    TextField("Wi-Fi password", text: $model.password)
                                } else {
                                    SecureField("Wi-Fi password", text: $model.password)
                                }
                            }
                            .textContentType(.password)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .disabled(model.busy || otherOperationBusy)
                            .accessibilityIdentifier("wifi.password")
                            Button(showsPassword ? "Hide password" : "Show password") {
                                showsPassword.toggle()
                            }
                            .disabled(model.busy || otherOperationBusy)
                            .accessibilityHint("Changes only whether the password is visible on this screen.")
                            Text(security == .psk ? "8–63 printable ASCII characters, or 64 hexadecimal characters." : "1–63 UTF-8 bytes.")
                                .font(.footnote).foregroundStyle(.secondary)
                        } else { Text("This network is open and does not encrypt Wi-Fi traffic.") }
                        Text("Changing networks may disconnect SSH and Tailscale. Bluetooth remains the recovery path. NetworkManager saves this network and password for automatic reconnection, including after an interrupted attempt.")
                            .font(.footnote).foregroundStyle(.secondary)
                        Button("Join network") { model.prepareConfirmation() }
                            .disabled(!model.canJoin || otherOperationBusy).accessibilityIdentifier("wifi.join")
                        if !model.busy {
                            Button("Cancel entry", role: .cancel) {
                                showsPassword = false
                                model.clearSecrets()
                            }
                        }
                    }
                }
                Section("Saved networks") {
                    Button(model.pending?.action == .saved ? "Loading…" : "Load saved networks", action: saved)
                        .disabled(!model.available || model.busy || otherOperationBusy)
                        .accessibilityIdentifier("wifi.saved")
                    if model.requiresSavedReload {
                        Text("Earlier Forget outcome unknown. Refresh owner status, then reload this list before another Forget.")
                            .font(.footnote)
                    }
                    if let observedAt = model.profilesObservedAt {
                        HStack { Text("Profiles observed"); Text(observedAt, style: .relative) }.font(.footnote)
                    }
                    ForEach(model.profiles) { profile in
                        VStack(alignment: .leading, spacing: 6) {
                            Text(profile.name)
                            Text(profile.id).font(.caption.monospaced()).textSelection(.enabled)
                            Text("\(profile.interface ?? "Any interface") · \(profile.active ? "Active when loaded" : "Saved")")
                                .font(.footnote).foregroundStyle(.secondary)
                            Button("Forget \(profile.name)", role: .destructive) { model.prepareForget(profile) }
                                .disabled(!model.canForget || otherOperationBusy)
                                .accessibilityIdentifier("wifi.forget.\(profile.id)")
                        }
                    }
                    if model.profilesTruncated { Text("Some profiles were omitted. Reload to obtain a fresh bounded list.").font(.footnote) }
                }
                if model.busy {
                    Section { Text("Closing this sheet does not cancel an operation already submitted to the board or roll back network changes.").font(.footnote) }
                }
            }
            .onChange(of: model.message) { _ in
                if model.message != nil { withAnimation { proxy.scrollTo("wifi.result", anchor: .top) } }
            }
            }
            .navigationTitle("Wi-Fi")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") {
                        showsPassword = false
                        model.clearSecrets()
                        dismiss()
                    }
                }
            }
            .alert("Confirm Wi-Fi change", isPresented: confirmationPresented) {
                if let frozen = model.confirmation {
                    if frozen.action.key == "forget" {
                        Button("Confirm Forget", role: .destructive) {
                            confirm(frozen)
                            showsPassword = false
                            model.clearSecrets()
                        }
                        .accessibilityIdentifier("wifi.confirm")
                        .disabled(otherOperationBusy || model.busy)
                    } else {
                        Button("Confirm Join") {
                            confirm(frozen)
                            showsPassword = false
                            model.clearSecrets()
                        }
                        .accessibilityIdentifier("wifi.confirm")
                        .disabled(otherOperationBusy || model.busy)
                    }
                }
                Button("Cancel", role: .cancel) {
                    showsPassword = false
                    model.clearSecrets()
                }
            } message: {
                if let frozen = model.confirmation {
                    switch frozen.action {
                    case .join(let target):
                        Text("Join \(WiFiValue.display(target.ssidHex)) on \(target.interface) using \(target.security.label)? SSH and Tailscale may disconnect. The board saves this network for automatic reconnection.")
                    case .forget(let profile):
                        Text("Forget \(profile.name), profile \(profile.id)? This deletes its saved password and disconnects that profile if active. SSH and Tailscale may disconnect. Other saved profiles may reconnect; Bluetooth remains available.")
                    case .scan, .saved: EmptyView()
                    }
                }
            }
            .onDisappear {
                showsPassword = false
                model.clearSecrets()
            }
            .onChange(of: model.selected?.id) { _ in showsPassword = false }
            .onChange(of: scenePhase) { phase in
                if phase != .active {
                    showsPassword = false
                    model.clearSecrets()
                }
            }
        }
    }
}
#endif
