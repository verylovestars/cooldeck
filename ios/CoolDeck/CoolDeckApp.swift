import AVFoundation
import SwiftUI
import PhotosUI
import VisionKit

@main
struct CoolDeckApp: App {
    @StateObject private var registry = DeviceRegistry()

    var body: some Scene {
        WindowGroup {
            DevicesView(registry: registry)
        }
    }
}

struct DevicesView: View {
    @ObservedObject var registry: DeviceRegistry
    @State private var adding = false
    @State private var editing = false
    @State private var pendingForget: KnownDevice?
    @State private var path: [KnownDevice] = []
    @State private var autoConnectID: String?
    @State private var error: String?

    var body: some View {
        NavigationStack(path: $path) {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 16) {
                    Text("Your boards, wherever you are.")
                        .font(.body)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)

                    if let loadError = registry.loadError {
                        informationCard(title: "Secure storage unavailable", detail: loadError)
                        Button("Try again") { registry.reload() }
                            .buttonStyle(.bordered)
                            .frame(minHeight: 44)
                    } else if registry.devices.isEmpty {
                        informationCard(
                            title: "Start with your board’s QR code",
                            detail: "Keep your board powered and nearby. Your QR code is private enrollment material."
                        )
                        Button("Scan QR code") { adding = true }
                            .buttonStyle(.borderedProminent)
                            .frame(minHeight: 44)
                            .disabled(!registry.loaded)
                            .accessibilityIdentifier("device.empty.add")
                    } else {
                        ForEach(registry.devices) { device in
                            HStack(spacing: 12) {
                                NavigationLink(value: device) {
                                    deviceCard(device)
                                }
                                .buttonStyle(.plain)
                                .accessibilityIdentifier("device.\(device.id)")

                                if editing {
                                    Button(role: .destructive) {
                                        pendingForget = device
                                    } label: {
                                        Image(systemName: "minus.circle.fill")
                                            .font(.title2)
                                            .frame(minWidth: 44, minHeight: 44)
                                    }
                                    .accessibilityLabel("Forget \(device.name)")
                                }
                            }
                        }
                    }
                }
                .padding(.horizontal, 20)
                .padding(.bottom, 16)
            }
            .background(Color(uiColor: .systemGroupedBackground))
            .navigationTitle("Devices")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    if !registry.devices.isEmpty {
                        Button(editing ? "Done" : "Edit") { editing.toggle() }
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        adding = true
                    } label: {
                        Image(systemName: "plus")
                    }
                    .disabled(!registry.loaded)
                    .accessibilityLabel("Add device")
                    .accessibilityIdentifier("device.add")
                }
            }
            .navigationDestination(for: KnownDevice.self) { device in
                DeviceDetailView(registry: registry, device: device, startsProvisioning: autoConnectID == device.id)
            }
            .sheet(isPresented: $adding) {
                AddDeviceView(registry: registry) { device in
                    autoConnectID = device.id
                    path.append(device)
                }
            }
            .onChange(of: path) { if $0.isEmpty { autoConnectID = nil } }
            .alert(
                "Forget \(pendingForget?.name ?? "device")?",
                isPresented: Binding(
                    get: { pendingForget != nil },
                    set: { if !$0 { pendingForget = nil } }
                )
            ) {
                Button("Forget device", role: .destructive) {
                    guard let device = pendingForget else { return }
                    do {
                        try registry.forget(device)
                        pendingForget = nil
                        if registry.devices.isEmpty { editing = false }
                    } catch {
                        self.error = error.localizedDescription
                        pendingForget = nil
                    }
                }
                Button("Cancel", role: .cancel) { pendingForget = nil }
            } message: {
                Text("This deletes the saved QR credential, owner keys, and SSH profiles from this iPhone. It does not reset the board or revoke board ownership.")
            }
            .alert("Could not forget device", isPresented: Binding(
                get: { error != nil },
                set: { if !$0 { error = nil } }
            )) {
                Button("OK", role: .cancel) { error = nil }
            } message: {
                Text(error ?? "")
            }
        }
    }

    private func deviceCard(_ device: KnownDevice) -> some View {
        let display = registry.displayState(for: device)
        return VStack(alignment: .leading, spacing: 6) {
            Text(device.name)
                .font(.body)
                .foregroundStyle(.primary)
            Text(display?.reachabilityLabel() ?? "Unavailable · Saved record could not be read")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Text(display?.capabilitySummary() ?? "Capabilities not checked")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            HStack {
                Text("Open device").font(.subheadline).fontWeight(.semibold)
                Spacer()
                Image(systemName: "chevron.forward").font(.caption).foregroundStyle(.tertiary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
        .contentShape(RoundedRectangle(cornerRadius: 12))
        .accessibilityElement(children: .combine)
        .accessibilityHint("Opens device details")
    }

    private func informationCard(title: String, detail: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.headline)
            Text(detail).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
    }
}

struct DeviceDetailView: View {
    @ObservedObject var registry: DeviceRegistry
    let device: KnownDevice
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var connection: BoardConnection
    @State private var confirmingForget = false
    @State private var error: String?
    @State private var showingLogs = false
    @State private var showingWiFi = false
    @State private var showingTailscale = false
    @State private var showingRecoveryOptions = false
    @State private var confirmingOwnership = false
    @State private var confirmingRecoveryQR = false
    @State private var showingSSHTerminal = false
    @State private var showingBluetoothTerminal = false
    @State private var autoStartProvisioning: Bool
    @State private var showingConnectionSettings = false
    init(registry: DeviceRegistry, device: KnownDevice, startsProvisioning: Bool = false) {
        self.registry = registry
        self.device = device
        _connection = StateObject(wrappedValue: BoardConnection())
        _autoStartProvisioning = State(initialValue: startsProvisioning)
    }

    var body: some View {
        List {
            Section {
                Text(detailStatus)
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .accessibilityLabel("Device status")
                    .accessibilityValue(detailStatus)
            }

            Section("Connectivity") {
                ForEach(connectivityLines, id: \.self) { Text($0).foregroundStyle(.secondary) }
            }
            Section("Terminal") {
                Text(bluetoothTerminalStatus).foregroundStyle(.secondary)
                actionRow("Open Bluetooth terminal", systemImage: "antenna.radiowaves.left.and.right") {
                    showingBluetoothTerminal = true
                }
                .accessibilityIdentifier("bluetooth.terminal")
                ForEach(sshRouteLines, id: \.self) { Text($0).foregroundStyle(.secondary) }
                actionRow("Open verified SSH terminal", systemImage: "terminal") {
                    showingSSHTerminal = true
                }
                .disabled(SSHProfile(authenticated: connection.status?.ssh) == nil)
                .accessibilityIdentifier("ssh.terminal")
            }
            Section("Recovery capabilities") {
                ForEach(recoveryLines, id: \.self) { Text($0).foregroundStyle(.secondary) }
                actionRow("Recovery options", systemImage: "wrench.and.screwdriver") {
                    showingRecoveryOptions = true
                }
                .disabled(connection.operationBusy)
                .accessibilityIdentifier("recovery.options")
            }
            Section("Device identity") {
                ForEach(identityLines, id: \.self) { Text($0).foregroundStyle(.secondary) }
                actionRow("Device controls", systemImage: "gearshape") {
                    showingConnectionSettings = true
                }
                .accessibilityIdentifier("connection.settings")
            }
            Section("Local record") {
                Button("Forget device", role: .destructive) { confirmingForget = true }
                    .disabled(!registry.loaded)
                Text("Removes the saved QR credential, owner keys, and SSH profiles from this iPhone. It does not reset the board.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(device.name)
        .navigationBarTitleDisplayMode(.large)
        .navigationDestination(isPresented: $showingConnectionSettings) {
            connectionSettings
        }
        .sheet(isPresented: $showingBluetoothTerminal) {
            RecoveryTerminalView(
                model: connection.terminal,
                otherOperationBusy: connection.refreshing || connection.changingOwner ||
                    connection.wifi.busy || connection.tailscale.busy || connection.usb.busy,
                confirm: connection.confirmTerminal
            )
        }
        .sheet(isPresented: $showingSSHTerminal) {
            SSHTerminalProfilePicker(
                observation: connection.status?.ssh,
                openRecovery: {
                    showingSSHTerminal = false
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
                        showingRecoveryOptions = true
                    }
                }
            )
        }
        .sheet(isPresented: $showingLogs) {
            ConnectionLogsView(connection: connection)
        }
        .sheet(isPresented: $showingWiFi) {
            ConnectionWiFiView(connection: connection)
        }
        .sheet(isPresented: $showingTailscale) {
            TailscaleManagementView(
                model: connection.tailscale,
                otherOperationBusy: connection.refreshing || connection.changingOwner || connection.wifi.busy,
                confirm: connection.confirmTailscale,
                refresh: connection.refresh,
                browserURL: connection.tailscaleBrowserURL
            )
        }
        .sheet(isPresented: $showingRecoveryOptions) {
            RecoveryOptionsView(connection: connection, registry: registry, device: device)
        }
        .alert("Use recovery QR?", isPresented: $confirmingRecoveryQR) {
            Button("Use recovery QR") { connection.connect(device: device, registry: registry, recoveryQR: true) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This explicitly uses the saved QR instead of owner authentication. It does not replace ownership until you confirm Recover ownership. Anyone holding the QR, including a former owner, can reclaim this board.")
        }
        .alert(
            connection.status?.ownership.state == "unclaimed" ? "Enroll owner?" : "Recover ownership?",
            isPresented: $confirmingOwnership
        ) {
            Button(connection.status?.ownership.state == "unclaimed" ? "Enroll owner" : "Recover ownership", role: .destructive) {
                connection.changeOwnership()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Recovery replaces the current owner and invalidates their owner key. A pending key, if present, is retried rather than discarded. Anyone holding the recovery QR can reclaim this board, including a former owner. This iPhone is not shown as owner until a new certificate-authenticated connection verifies the change.")
        }
        .alert("Forget \(device.name)?", isPresented: $confirmingForget) {
            Button("Forget device", role: .destructive) {
                do {
                    try registry.forget(device)
                    connection.disconnect()
                    showingConnectionSettings = false
                    dismiss()
                } catch {
                    self.error = error.localizedDescription
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This deletes the saved QR credential, owner keys, and SSH profiles from this iPhone. Keep the original recovery QR before continuing. Board ownership and network settings are unchanged.")
        }
        .alert("Could not forget device", isPresented: errorPresented) {
            Button("OK", role: .cancel) { error = nil }
        } message: {
            Text(error ?? "")
        }
        .onDisappear {
            if !showingConnectionSettings && !showingBluetoothTerminal &&
                !showingSSHTerminal && !showingRecoveryOptions &&
                !showingWiFi && !showingTailscale {
                connection.disconnect()
            }
        }
        .onChange(of: scenePhase) { phase in
            if phase != .active { connection.disconnect() }
        }
        .onAppear {
            guard autoStartProvisioning else { return }
            autoStartProvisioning = false
            showingConnectionSettings = true
            connection.connect(device: device, registry: registry)
        }
    }

    private var connectionSettings: some View {
        List {
            Section("Board connection") {
                Label(connection.state.label,
                      systemImage: connection.connected ? "lock.shield" : "antenna.radiowaves.left.and.right")
                    .accessibilityIdentifier("provisioning.state")
                Text("Owner connections use the saved certificate without the QR. QR sessions permit status and explicit ownership recovery only.")
                    .foregroundStyle(.secondary)
                if connection.active {
                    if !connection.connected {
                        ProgressView(connection.state.label)
                        Text("Keep this iPhone near the powered board. Controls remain unavailable until authenticated status is received.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                    Button(connection.connected ? "Disconnect" : "Cancel connection") {
                        connection.disconnect()
                    }
                    if connection.connected {
                        Button(connection.refreshing ? "Refreshing…" : "Refresh status") {
                            connection.refresh()
                        }
                        .disabled(connection.operationBusy)
                    }
                } else {
                    Button("Connect with Bluetooth") {
                        connection.connect(device: device, registry: registry)
                    }
                    .disabled(!registry.loaded)
                }
                if case .failed = connection.state {
                    Text("No device controls were opened. Check board power and proximity, then retry or inspect Connection logs.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                if connection.ownerFailure {
                    Button("Use recovery QR") { confirmingRecoveryQR = true }
                        .disabled(!registry.loaded)
                    Text("Owner authentication failed. Recovery is never attempted automatically.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                if registry.hasPending(device) {
                    Button("Verify pending owner key") {
                        connection.connect(device: device, registry: registry)
                    }
                    .disabled(!registry.loaded || connection.operationBusy)
                    Text("A pending key survives interruption and remains saved until a fresh owner-authenticated connection verifies it.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                if connection.state == .connected {
                    Button(connection.status?.ownership.state == "unclaimed" ? "Enroll owner" : "Recover ownership") {
                        confirmingOwnership = true
                    }
                    .disabled(connection.operationBusy)
                }
                if connection.changingOwner {
                    ProgressView("Binding this iPhone…")
                    Text("Controls stay unavailable until a fresh owner-authenticated connection verifies the saved pending key.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                Button("Connection logs") { showingLogs = true }
            }

            Section("Connectivity") {
                status("Wi-Fi", wifiDisplay)
                if connection.wifi.busy {
                    Text(connection.wifi.progress ?? connection.wifi.message ?? "Waiting for the board…")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                status("Tailscale", tailscaleDisplay)
                Button("Manage Wi-Fi") { showingWiFi = true }
                    .disabled(!connection.wifi.available || connection.operationBusy)
                Button("Manage Tailscale") { showingTailscale = true }
                    .disabled(connection.operationBusy)
                    .accessibilityIdentifier("tailscale.manage")
                if !connection.wifi.available {
                    Text(connection.wifi.unavailableReason).font(.footnote).foregroundStyle(.secondary)
                }
                if connection.wifi.requiresFreshStatus {
                    Text("Previous Wi-Fi change outcome unknown. Refresh owner status before another change; reload saved networks before another Forget.")
                        .foregroundStyle(.secondary)
                }
                Text(connection.status == nil && cachedDisplay?.observation == nil
                     ? "No authenticated network state has been received."
                     : "Authenticated observation; cached values may be stale. Internet access is not verified.")
                    .font(.footnote).foregroundStyle(.secondary)
            }

            Section("Terminal and recovery") {
                status("Bluetooth", bluetoothTerminalStatus)
                Button("Open Bluetooth terminal") { showingBluetoothTerminal = true }
                    .disabled(!connection.terminal.canRequest || connection.operationBusy)
                    .accessibilityHint(connection.terminal.canRequest
                        ? "Requires explicit confirmation for root-equivalent administrator access."
                        : "Connect with the saved current-owner certificate first. A recovery QR cannot open a terminal.")
                    .accessibilityIdentifier("bluetooth.terminal")
                ForEach(sshRouteLines, id: \.self) { Text($0).foregroundStyle(.secondary) }
                Button("Open verified SSH terminal") { showingSSHTerminal = true }
                    .disabled(SSHProfile(authenticated: connection.status?.ssh) == nil)
                Button("Recovery options") { showingRecoveryOptions = true }
                    .disabled(connection.operationBusy)
                    .accessibilityIdentifier("recovery.options")
                Text("The automatic route, account, and host-key pin come only from authenticated board status. SSH failure shows recovery choices but never opens Bluetooth automatically.")
                    .foregroundStyle(.secondary)
            }

            Section("Reported capabilities") {
                status("BLE recovery", capabilityLabel("ble_peripheral"))
                status("USB Ethernet", capabilityLabel("usb_recovery"))
                status("Wi-Fi management", capabilityLabel("network_manager"))
                status("Tailscale service", capabilityLabel("tailscale"))
                status("SSH service", capabilityLabel("openssh"))
                Text("Capability availability is not authorization. A USB connector alone does not establish recovery support.")
                    .font(.footnote).foregroundStyle(.secondary)
            }

            Section("Device identity") {
                LabeledContent("Board ID", value: device.id)
                    .font(.body.monospaced())
                    .textSelection(.enabled)
                status("Owner", connection.status.map {
                    "\($0.ownership.state.capitalized) · Epoch \($0.ownership.epoch)"
                } ?? ownerLabel)
                Text("Added \(device.addedAt.formatted(date: .abbreviated, time: .shortened))")
                Text("The recovery credential is stored in this iPhone’s Keychain. Keep the original QR private and safe.")
                    .font(.footnote).foregroundStyle(.secondary)
            }

            Section("Local record") {
                Button("Forget device", role: .destructive) { confirmingForget = true }
                    .disabled(!registry.loaded)
                Text("Removes this local record, saved QR credential, owner keys, and SSH profiles. Board ownership and network settings are unchanged.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Device controls")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func actionRow(_ title: String, systemImage: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Label(title, systemImage: systemImage)
                Spacer()
                Image(systemName: "chevron.forward")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityHint("Opens \(title.lowercased()).")
    }

    private func status(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
            Text(value).foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }

    private func capabilityLabel(_ name: String) -> String {
        if let live = connection.status?.capabilities.capabilities[name] {
            return CachedCapability(status: live.status, reason: live.reason).label
        }
        return cachedDisplay?.observation?.capabilities[name]?.label ?? "Not checked"
    }

    private var detailStatus: String {
        if connection.connected { return "\(connection.state.label) · Updated just now" }
        if connection.active { return connection.state.label }
        return cachedDisplay?.reachabilityLabel() ?? connection.state.label
    }

    private var shortBoardID: String {
        "…\(device.id.suffix(4).uppercased())"
    }

    private var ownerLabel: String {
        if let status = connection.status {
            return status.authorization == "owner" ? "This iPhone" : status.ownership.state.capitalized
        }
        if cachedDisplay?.onboarding == .ownerVerified { return "This iPhone · Last verified" }
        return cachedDisplay?.onboarding.label ?? "Not checked"
    }

    private var errorPresented: Binding<Bool> {
        Binding(get: { error != nil }, set: { if !$0 { error = nil } })
    }

    private var sshRouteLines: [String] {
        guard let ssh = connection.status?.ssh else {
            return ["Blocked · Open Device controls and connect to receive an authenticated route and host-key pin."]
        }
        switch ssh.state {
        case "ready":
            guard let route = ssh.selectedRoute, let account = ssh.account,
                  let fingerprint = ssh.host_key_fingerprint else {
                return ["Blocked · Authenticated SSH metadata is invalid."]
            }
            return [
                "Automatic route · \(route.kind.capitalized) \(route.host):\(ssh.port ?? 22)",
                "Account · \(account)",
                "Host key · Authenticated pin required",
                "Pin · \(fingerprint)"
            ]
        case "no_route":
            return [
                "Blocked · No trusted Tailscale, Wi-Fi, or USB route was observed.",
                "Host key · Authenticated pin available; no network route selected."
            ]
        case "owner_required":
            return ["Blocked · Verified owner connection required for route and host-key metadata."]
        case "legacy_metadata_unavailable":
            return [
                "Automatic SSH blocked · This board status predates trusted route and host-key metadata.",
                "No route, account, host-key pin, or SSH trust was inferred."
            ]
        default:
            return ["Blocked · Authenticated SSH account or host-key metadata is unavailable."]
        }
    }

    private var bluetoothTerminalStatus: String {
        if connection.terminal.active { return "Active · Owner verified · Root-equivalent" }
        if connection.terminal.pending != nil { return "Opening on verified owner connection…" }
        if connection.terminal.canRequest { return "Ready · Verified current owner" }
        return "Owner connection required · Recovery QR is not accepted"
    }
    private var cachedDisplay: DeviceDisplayState? {
        registry.displayState(for: device)
    }

    private var connectivityLines: [String] {
        let endpoint = cachedDisplay?.tailnet.map {
            ($0.node.map { "\($0) · " } ?? "") +
                ($0.addresses.isEmpty ? "No address reported" : $0.addresses.joined(separator: ", "))
        }
        return ["Wi-Fi · \(wifiDisplay)", "Tailscale · \(tailscaleDisplay)"] +
            (endpoint.map { ["Tailnet endpoint · \($0)"] } ?? [])
    }

    private var wifiDisplay: String {
        if let live = connection.status {
            return live.wifi.devices?.first(where: { $0.state == 100 })?.networkName ?? live.wifi.label
        }
        if let observation = cachedDisplay?.observation {
            return observation.wifiName ?? observation.wifiState
        }
        return "Not checked"
    }

    private var tailscaleDisplay: String {
        if let live = connection.status { return live.tailscale.label }
        if let observation = cachedDisplay?.observation { return tailscaleLabel(observation.tailscaleState) }
        return "Not checked"
    }

    private var recoveryLines: [String] {
        var lines = [
            "BLE recovery · \(capabilityLabel("ble_peripheral"))",
            "USB Ethernet · \(capabilityLabel("usb_recovery"))"
        ]
        if let controllers = cachedDisplay?.observation?.controllers, !controllers.isEmpty {
            lines.append(contentsOf: controllers.map {
                "USB controller · \($0.portLabel.map { "\($0) · " } ?? "")\($0.id)"
            })
        }
        return lines
    }

    private var identityLines: [String] {
        let bluetooth = cachedDisplay?.bleIdentifier?.uuidString ?? "Not verified"
        return [
            "Board ID · \(shortBoardID)",
            "Bluetooth identity · \(bluetooth)",
            "Owner · \(ownerLabel)"
        ]
    }

    private func tailscaleLabel(_ state: String) -> String {
        switch state {
        case "connected": return "Connected"
        case "running": return "Running"
        case "stopped", "service_stopped": return "Stopped"
        case "package_absent": return "Not installed"
        case "permission_denied": return "Permission denied"
        case "signed_out", "needs_login": return "Sign-in required"
        case "needs_machine_auth": return "Device approval required"
        case "starting": return "Starting"
        case "offline": return "Offline"
        case "in_use_other_user": return "In use by another user"
        default: return "Unavailable"
        }
    }
}

struct RecoveryOptionsView: View {
    @ObservedObject var connection: BoardConnection
    let registry: DeviceRegistry
    let device: KnownDevice
    @Environment(\.dismiss) private var dismiss
    @State private var showingWiFi = false
    @State private var showingUSB = false
    @State private var sshProfiles: [SSHProfile] = []

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Recovery stays separate. SSH failure never opens USB or changes Wi-Fi automatically.")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)

                    optionCard(
                        "Bluetooth terminal",
                        detail: "Open it directly from Terminal after a verified owner Bluetooth connection. It is not a QR recovery action."
                    )
                    optionCard(
                        "USB Ethernet",
                        detail: connection.usb.statusLabel
                    )
                    optionCard(
                        "Wi-Fi settings",
                        detail: connection.wifi.available ?
                            "Restore network connectivity over authorized Bluetooth" :
                            connection.wifi.unavailableReason
                    )
                }
                .padding(.horizontal, 20)
                .padding(.bottom, 16)
            }
            .background(Color(uiColor: .systemGroupedBackground))
            .navigationTitle("Recovery")
            .navigationBarTitleDisplayMode(.large)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
            .safeAreaInset(edge: .bottom) {
                VStack(spacing: 10) {
                    Button("Set up USB Ethernet") {
                        sshProfiles = (try? registry.sshProfiles(for: device)) ?? []
                        showingUSB = true
                    }
                        .font(.headline)
                        .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.roundedRectangle(radius: 12))
                        .disabled(connection.operationBusy)
                        .accessibilityHint("Shows the board-reported controller, availability reason, separate-power guidance, link observation, and verified SSH route.")
                    Button("Open Wi-Fi settings") { showingWiFi = true }
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .disabled(!connection.wifi.available || connection.operationBusy)
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 8)
                .background(.bar)
            }
        }
        .sheet(isPresented: $showingUSB) {
            USBRecoveryView(
                model: connection.usb,
                profiles: sshProfiles,
                otherOperationBusy: connection.refreshing || connection.changingOwner ||
                    connection.wifi.busy || connection.tailscale.busy || connection.terminal.busy,
                enable: connection.enableUSB,
                check: connection.checkUSB,
                disable: connection.disableUSB
            )
        }
        .sheet(isPresented: $showingWiFi) {
            ConnectionWiFiView(connection: connection)
        }
    }

    private func optionCard(_ title: String, detail: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
            Text(detail).font(.subheadline).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
        .accessibilityElement(children: .combine)
    }

    private func capability(_ name: String) -> String {
        guard let value = connection.status?.capabilities.capabilities[name] else { return "Not checked" }
        return CachedCapability(status: value.status, reason: value.reason).label
    }
}

struct ConnectionWiFiView: View {
    @ObservedObject var connection: BoardConnection
    var body: some View {
        WiFiManagementView(model: connection.wifi,
                           otherOperationBusy: connection.refreshing || connection.changingOwner || connection.tailscale.busy,
                           scan: connection.scanWiFi, saved: connection.loadSavedWiFi,
                           confirm: connection.confirmWiFi, refresh: connection.refresh)
    }
}

struct ConnectionLogsView: View {
    @ObservedObject var connection: BoardConnection
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Text("Last 200 events while this device page is open, including reconnects. In-app history is memory-only; sanitized events also appear in system diagnostics. Credentials, board identifiers and network payloads are never included.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                Section("Events") {
                    if connection.logs.isEmpty {
                        Text("No connection events yet. Connect to the board to start recording.")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(connection.logs) { entry in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(entry.timestamp.formatted(date: .omitted, time: .standard))
                                .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                            Text(entry.message).font(.subheadline.monospaced())
                                .textSelection(.enabled)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
            }
            .navigationTitle("Connection logs")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }
                }
                ToolbarItemGroup(placement: .primaryAction) {
                    ShareLink(item: connection.logText) {
                        Label("Share logs", systemImage: "square.and.arrow.up")
                    }.disabled(connection.logs.isEmpty)
                    Button("Clear", role: .destructive) { connection.clearLogs() }
                        .disabled(connection.logs.isEmpty)
                }
            }
        }
    }
}

struct AddDeviceView: View {
    @ObservedObject var registry: DeviceRegistry
    let onSaved: (KnownDevice) -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var name = ""
    @State private var pastedRecord = ""
    @State private var parsed: EnrollmentQR?
    @State private var scanning = false
    @State private var requestingCamera = false
    @State private var error: String?
    @State private var cameraDenied = false
    @State private var photoItem: PhotosPickerItem?
    @State private var importingImage = false
    @State private var importID = UUID()

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text("Scan the recovery QR supplied with your board. Keep it private: anyone holding it may be able to recover ownership.")
                }
                if let record = parsed {
                    Section("QR read · Not authenticated") {
                        Text(record.boardID).font(.body.monospaced()).textSelection(.enabled)
                        TextField("Device name", text: $name)
                            .textInputAutocapitalization(.words)
                            .accessibilityIdentifier("deviceName")
                        Text("Saving stores the QR credential in Keychain, opens this device, and starts an encrypted Bluetooth identity check. Ownership is not changed until you explicitly confirm enrollment or recovery.")
                            .foregroundStyle(.secondary)
                        Button("Save device") {
                            do {
                                let device = try registry.add(name: name, qr: record)
                                clearCredential()
                                dismiss()
                                onSaved(device)
                            } catch { self.error = error.localizedDescription }
                        }
                        .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        .frame(minHeight: 44)
                        Button("Use another QR") { clearCredential() }
                    }
                } else {
                    Section("Recovery QR") {
                        Button { Task { await startCamera() } } label: {
                            Label("Scan QR code", systemImage: "qrcode.viewfinder")
                                .frame(minHeight: 44)
                        }.disabled(requestingCamera)
                        PhotosPicker(selection: $photoItem, matching: .images) {
                            Label(importingImage ? "Reading QR image…" : "Choose QR image", systemImage: "photo")
                                .frame(minHeight: 44)
                        }
                        .disabled(importingImage || requestingCamera)
                        .accessibilityIdentifier("device.qrImage")
                        .onChange(of: photoItem) { item in
                            guard let item else { return }
                            Task { await importQRImage(item) }
                        }
                        SecureField("Paste QR record", text: $pastedRecord)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                            .privacySensitive()
                            .accessibilityHint("Paste the JSON text encoded in your device recovery QR. The credential stays hidden.")
                            .onChange(of: pastedRecord) { value in
                                if value.utf8.count > 512 { pastedRecord = ""; error = EnrollmentQR.Invalid.record.localizedDescription }
                            }
                        Button("Read pasted QR") { accept(pastedRecord) }
                            .disabled(pastedRecord.isEmpty)
                            .frame(minHeight: 44)
                    }
                    if cameraDenied {
                        Section("Camera access needed") {
                            Text("Allow camera access in Settings, choose a QR image, or paste the QR record instead.")
                            Link("Open Settings", destination: URL(string: UIApplication.openSettingsURLString)!)
                        }
                    }
                }
            }
            .navigationTitle("Add device")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { clearCredential(); dismiss() } } }
            .sheet(isPresented: $scanning) {
                NavigationStack {
                    QRScanner(onRecord: { text in scanning = false; accept(text) }, onFailure: {
                        scanning = false
                        error = "Camera scanning is unavailable. Try again, choose a QR image, or paste the QR record."
                    })
                    .ignoresSafeArea(edges: .bottom)
                    .navigationTitle("Scan recovery QR")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { scanning = false } } }
                }
            }
            .alert("Could not add device", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
                Button("OK", role: .cancel) { error = nil }
            } message: { Text(error ?? "") }
            .onChange(of: scenePhase) { phase in
                if phase == .background { scanning = false; clearCredential() }
            }
        }
    }

    private func accept(_ text: String) {
        do { parsed = try EnrollmentQR.parse(text); pastedRecord = "" }
        catch { pastedRecord = ""; self.error = error.localizedDescription }
    }
    private func clearCredential() {
        importID = UUID()
        importingImage = false
        photoItem = nil
        parsed = nil
        pastedRecord = ""
    }

    @MainActor private func importQRImage(_ item: PhotosPickerItem) async {
        let operation = UUID()
        importID = operation
        importingImage = true
        defer {
            if importID == operation {
                importingImage = false
                photoItem = nil
            }
        }
        do {
            guard let image = try await item.loadTransferable(type: Image.self),
                  importID == operation, scenePhase == .active else { return }
            let renderer = ImageRenderer(content: image)
            guard let data = renderer.uiImage?.pngData() else { throw EnrollmentQRImage.Failure.unsupported }
            let payload = try await Task.detached(priority: .userInitiated) {
                try EnrollmentQRImage.payload(from: data)
            }.value
            guard importID == operation, scenePhase == .active else { return }
            accept(payload)
        } catch {
            guard importID == operation else { return }
            self.error = (error as? LocalizedError)?.errorDescription ??
                "The QR image could not be read. Choose another image or scan the code."
        }
    }
    @MainActor private func startCamera() async {
        requestingCamera = true
        defer { requestingCamera = false }
        let granted = await AVCaptureDevice.requestAccess(for: .video)
        guard granted else { cameraDenied = true; return }
        cameraDenied = false
        guard DataScannerViewController.isSupported, DataScannerViewController.isAvailable else {
            error = "Live QR scanning is unavailable on this device. Paste the QR record instead."
            return
        }
        scanning = true
    }
}
