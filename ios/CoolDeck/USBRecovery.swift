import Foundation
import SwiftUI

enum USBRecoveryAction: String, Equatable {
    case enable = "usb.enable"
    case status = "usb.status"
    case disable = "usb.disable"
}

struct USBRecoveryObservation: Equatable {
    let controller: String
    let interface: String?
    let phase: String
    let linkUp: Bool
    let boardAddress: String?
    let hostAddress: String?
    let reason: String?

    static func parse(_ value: Any?) throws -> Self {
        let fields = try WiFiValue.object(value, keys: [
            "controller", "interface", "phase", "link_up", "board_address", "host_address", "reason"
        ])
        guard let controller = fields["controller"] as? String, validIdentity(controller, maximum: 128),
              fields["interface"] is NSNull || (fields["interface"] as? String).map({ validIdentity($0, maximum: 15) }) == true,
              let phase = fields["phase"] as? String,
              ["unavailable", "ready", "waiting", "linked", "failed"].contains(phase),
              fields["board_address"] is NSNull || fields["board_address"] as? String == "192.168.77.1",
              fields["host_address"] is NSNull || fields["host_address"] as? String == "192.168.77.2" else {
            throw AuthenticatedStatus.Invalid.response
        }
        let link = try WiFiValue.boolean(fields["link_up"])
        let reason = fields["reason"] as? String
        let reasons = ["usb_unavailable", "controller_not_found", "controller_busy", "configfs_unavailable",
                       "ncm_unavailable", "network_helper_unavailable", "external_power_required", "setup_failed",
                       "cleanup_failed", "no_link_or_power", "not_enabled"]
        guard fields["reason"] is NSNull || reason.map(reasons.contains) == true else {
            throw AuthenticatedStatus.Invalid.response
        }
        let result = Self(controller: controller, interface: fields["interface"] as? String, phase: phase,
                          linkUp: link, boardAddress: fields["board_address"] as? String,
                          hostAddress: fields["host_address"] as? String, reason: reason)
        if phase == "linked" {
            guard link, result.boardAddress == "192.168.77.1", result.hostAddress == "192.168.77.2",
                  reason == nil else { throw AuthenticatedStatus.Invalid.response }
        }
        return result
    }

    private static func validIdentity(_ value: String, maximum: Int) -> Bool {
        !value.isEmpty && value.utf8.count <= maximum && value.utf8.allSatisfy {
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || [95, 46, 58, 45].contains($0)
        }
    }
}

@MainActor
final class USBRecoveryManagement: ObservableObject {
    struct Controller: Identifiable, Equatable {
        let id: String
        let label: String
    }
    struct Pending: Equatable {
        let context: OwnerSessionContext
        let requestID: Int
        let action: USBRecoveryAction
        let controller: String
    }
    @Published private(set) var context: OwnerSessionContext?
    @Published private(set) var capabilityStatus = "unknown"
    @Published private(set) var capabilityReason: String?
    @Published private(set) var controllers: [Controller] = []
    @Published var selectedController: String?
    @Published private(set) var confirmation: String?
    @Published private(set) var pending: Pending?
    @Published private(set) var observation: USBRecoveryObservation?
    @Published private(set) var message = "Connect with a verified owner identity to inspect USB recovery."
    private var requiresStatus = false

    var busy: Bool { pending != nil }
    var available: Bool { capabilityStatus == "available" && !controllers.isEmpty }
    var canEnable: Bool { context != nil && available && selectedController != nil && !busy && !requiresStatus }
    var canCheck: Bool { context != nil && selectedController != nil && !busy }
    var canDisable: Bool {
        canCheck && ["waiting", "linked", "failed"].contains(observation?.phase)
    }
    var linked: Bool { observation?.phase == "linked" }
    var statusLabel: String {
        if busy { return pending?.action == .status ? "Checking link…" : pending?.action == .disable ? "Disabling…" : "Configuring…" }
        if let observation {
            switch observation.phase {
            case "linked": return "USB ready · Link and host observed"
            case "waiting": return "Waiting for Ethernet link"
            case "ready": return "Ready to configure"
            case "failed": return "USB setup failed"
            default: return unavailableLabel(observation.reason)
            }
        }
        return available ? "Available · Not configured" : unavailableLabel(capabilityReason)
    }

    func observe(context: OwnerSessionContext?, capability: AuthenticatedStatus.Capability?,
                 controllers: [AuthenticatedStatus.Capabilities.Controller]) {
        if self.context != context {
            pending = nil
            confirmation = nil
            observation = nil
            requiresStatus = false
        }
        self.context = context
        capabilityStatus = capability?.status ?? "unknown"
        capabilityReason = capability?.reason
        self.controllers = controllers.map { Controller(id: $0.id, label: $0.port_label ?? $0.id) }
        if selectedController == nil || !self.controllers.contains(where: { $0.id == selectedController }) {
            selectedController = self.controllers.count == 1 ? self.controllers[0].id : nil
        }
        if context == nil {
            message = "Connect with a verified owner identity to inspect USB recovery."
        } else if !available {
            message = Self.reasonMessage(capabilityReason)
        } else {
            message = "Use only the device-capable controller reported by this board."
        }
    }
    func select(_ controller: String) {
        guard !busy, controllers.contains(where: { $0.id == controller }) else { return }
        selectedController = controller
        confirmation = nil
        observation = nil
    }
    func prepareEnable() { confirmation = canEnable ? selectedController : nil }
    func cancelConfirmation() { confirmation = nil }
    func begin(_ action: USBRecoveryAction, requestID: Int, controller: String,
               externalPowerConfirmed: Bool = false) throws -> Pending {
        guard let context, !busy, selectedController == controller,
              controllers.contains(where: { $0.id == controller }),
              (1...Int(UInt32.max)).contains(requestID) else { throw AuthenticatedStatus.Invalid.response }
        if action == .enable {
            guard canEnable, confirmation == controller, externalPowerConfirmed else {
                throw AuthenticatedStatus.Invalid.response
            }
        } else if action == .status {
            guard canCheck else { throw AuthenticatedStatus.Invalid.response }
        } else {
            guard canDisable else { throw AuthenticatedStatus.Invalid.response }
        }
        let request = Pending(context: context, requestID: requestID, action: action, controller: controller)
        confirmation = nil
        pending = request
        message = action == .enable ? "Configuring board-reported USB Ethernet…" :
            action == .status ? "Checking observed Ethernet link and address…" : "Disabling CoolDeck USB recovery…"
        return request
    }
    func receive(_ bytes: Data, for request: Pending) throws {
        guard pending == request, context == request.context, bytes.count + 1 <= 4096 else {
            throw AuthenticatedStatus.Invalid.response
        }
        try StrictJSON.validate(bytes, integersOnly: true)
        guard let object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] else {
            throw AuthenticatedStatus.Invalid.response
        }
        let ok = try WiFiValue.boolean(object["ok"])
        _ = try WiFiValue.object(object, keys: [
            "version", "id", "ok", "board_id", "authorization", "operation", ok ? "usb" : "error"
        ])
        guard try WiFiValue.integer(object["version"], range: 1...1) == 1,
              try WiFiValue.integer(object["id"], range: 1...Int(UInt32.max)) == request.requestID,
              object["board_id"] as? String == request.context.boardID,
              object["authorization"] as? String == "owner",
              object["operation"] as? String == request.action.rawValue else {
            throw AuthenticatedStatus.Invalid.response
        }
        if ok {
            let observed = try USBRecoveryObservation.parse(object["usb"])
            guard observed.controller == request.controller else { throw AuthenticatedStatus.Invalid.response }
            observation = observed
            requiresStatus = false
            switch observed.phase {
            case "linked": message = "Ethernet link and deterministic host address observed. Choose a saved verified SSH identity explicitly."
            case "waiting": message = "No host link was observed. Check the reported port, compatible adapter, and sufficient separate board power."
            case "ready": message = request.action == .disable ? "CoolDeck USB recovery disabled." : "Controller is ready but not configured."
            case "unavailable": message = Self.reasonMessage(observed.reason)
            default: message = "USB recovery failed without changing Wi-Fi, Tailscale, or BLE state."
            }
        } else {
            guard let error = object["error"] as? String,
                  ["usb_unavailable", "controller_not_found", "controller_busy", "configfs_unavailable",
                   "ncm_unavailable", "network_helper_unavailable", "external_power_required", "operation_busy",
                   "permission_denied", "setup_failed", "cleanup_failed", "outcome_unknown", "backend_rejected"].contains(error) else {
                throw AuthenticatedStatus.Invalid.response
            }
            requiresStatus = error == "outcome_unknown"
            message = error == "outcome_unknown"
                ? "USB recovery outcome unknown. Check status before another change."
                : Self.reasonMessage(error)
        }
        pending = nil
    }
    func disconnect() {
        if pending != nil {
            requiresStatus = true
            message = "USB recovery outcome unknown. Reconnect and check status; nothing is retried automatically."
        }
        context = nil
        confirmation = nil
        pending = nil
    }

    private func unavailableLabel(_ reason: String?) -> String {
        "Unavailable · " + Self.reasonMessage(reason)
    }
    static func reasonMessage(_ reason: String?) -> String {
        switch reason {
        case "no_device_controller", "controller_not_found": return "No device-capable USB controller was reported. Host-only connectors are never recovery targets."
        case "not_supported", "configfs_unavailable": return "USB gadget support is unavailable on this board."
        case "controller_busy": return "The reported USB device controller is already in use."
        case "network_helper_unavailable", "ncm_unavailable": return "Required USB Ethernet support is unavailable."
        case "external_power_required": return "Confirm sufficient separate board power before setup."
        case "no_link_or_power": return "No Ethernet host was observed; check cable, adapter, reported port, and separate power."
        case "permission_denied": return "The board denied USB recovery control."
        case "cleanup_failed": return "USB cleanup could not be verified. Check status before another change."
        default: return "USB recovery is unavailable. Other connections remain unchanged."
        }
    }
}

extension SSHProfile {
    func usbRecoveryRoute() throws -> SSHProfile {
        let route = SSHProfile(id: id, host: "192.168.77.1", port: port, username: username,
                               authentication: authentication, hostKeyFingerprint: hostKeyFingerprint)
        try route.validate()
        return route
    }
}

struct USBRecoveryView: View {
    @ObservedObject var model: USBRecoveryManagement
    let profiles: [SSHProfile]
    let otherOperationBusy: Bool
    let enable: (String) -> Void
    let check: (String) -> Void
    let disable: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var selectedProfile: UUID?
    @State private var terminalProfile: SSHProfile?

    var body: some View {
        NavigationStack {
            Form {
                Section("Recovery status") {
                    LabeledContent("Status", value: model.statusLabel)
                        .accessibilityIdentifier("usb.status")
                    Text(model.message).foregroundStyle(.secondary)
                    if let board = model.observation?.boardAddress {
                        LabeledContent("Board USB address", value: board)
                    }
                    if let host = model.observation?.hostAddress {
                        LabeledContent("Observed host address", value: host)
                    }
                    Text("No terminal opens automatically. USB SSH still requires an explicit saved identity and its pinned host key.")
                        .foregroundStyle(.secondary)
                    if model.busy { ProgressView(model.statusLabel) }
                }
                Section("Board-reported device controller") {
                    if model.controllers.count > 1 {
                        Picker("Recovery controller", selection: Binding(
                            get: { model.selectedController ?? "" }, set: model.select)) {
                            Text("Select controller").tag("")
                            ForEach(model.controllers) { Text($0.label).tag($0.id) }
                        }
                    } else if let controller = model.controllers.first {
                        LabeledContent("Eligible port", value: controller.label)
                        Text(controller.id).font(.caption.monospaced()).textSelection(.enabled)
                    } else {
                        Text(USBRecoveryManagement.reasonMessage(model.capabilityReason))
                    }
                    Text("Use only this board-reported device-capable port. Connector count and board model never establish support.")
                        .foregroundStyle(.secondary)
                }
                Section("Connect and power") {
                    Text("Use a compatible iPhone adapter and sufficient separate board power. Cable attachment alone does not mean Ethernet is ready.")
                    Button("Set up USB Ethernet") { model.prepareEnable() }
                        .disabled(!model.canEnable || otherOperationBusy)
                        .accessibilityIdentifier("usb.enable")
                    Button("Check link") {
                        if let controller = model.selectedController { check(controller) }
                    }
                    .disabled(!model.canCheck || otherOperationBusy)
                    .accessibilityIdentifier("usb.check")
                    if model.canDisable {
                        Button("Disable USB recovery", role: .destructive) {
                            if let controller = model.selectedController { disable(controller) }
                        }
                        .disabled(otherOperationBusy)
                    }
                }
                Section("Verified SSH over USB") {
                    Text("USB changes only the route. The selected saved account, authentication, and pinned host-key fingerprint remain required. No route is trusted automatically.")
                        .foregroundStyle(.secondary)
                    if model.linked && !profiles.isEmpty {
                        Picker("Verified SSH identity", selection: $selectedProfile) {
                            Text("Select saved identity").tag(UUID?.none)
                            ForEach(profiles) { profile in
                                Text("\(profile.username) · \(profile.hostKeyFingerprint)").tag(Optional(profile.id))
                            }
                        }
                        Button("Open verified SSH over USB") {
                            guard let id = selectedProfile, let profile = profiles.first(where: { $0.id == id }) else { return }
                            terminalProfile = try? profile.usbRecoveryRoute()
                        }
                        .disabled(selectedProfile == nil)
                        .accessibilityIdentifier("usb.ssh")
                    } else {
                        Text(model.linked ? "Configure a verified SSH endpoint first." : "Available only after link and host address are observed.")
                    }
                    Text("SSH failure never opens BLE recovery automatically.")
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("USB Ethernet")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
            .alert("Set up USB Ethernet?", isPresented: Binding(
                get: { model.confirmation != nil }, set: { if !$0 { model.cancelConfirmation() } })) {
                if let controller = model.confirmation {
                    Button("Set up reported port") { enable(controller) }
                        .disabled(otherOperationBusy || model.busy)
                }
                Button("Cancel", role: .cancel) { model.cancelConfirmation() }
            } message: {
                Text("Confirm this board has sufficient separate power and uses the reported device-capable port. CoolDeck will configure deterministic recovery Ethernet. USB does not bypass owner authentication or the saved SSH host-key pin.")
            }
            .sheet(item: $terminalProfile) { profile in SSHTerminalView(profile: profile) }
        }
    }
}
