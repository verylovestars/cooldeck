import Foundation
import SwiftUI


@MainActor
final class TailscaleManagement: ObservableObject {
    struct Pending: Equatable {
        let context: OwnerSessionContext
        let requestID: Int
    }
    struct InstallPending: Equatable {
        let context: OwnerSessionContext
        let requestID: Int
    }
    @Published private(set) var context: OwnerSessionContext?
    @Published private(set) var confirmation: OwnerSessionContext?
    @Published private(set) var pending: Pending?
    @Published private(set) var installConfirmation: OwnerSessionContext?
    @Published private(set) var installPending: InstallPending?
    @Published private(set) var message = "Connect with a verified owner identity to manage Tailscale."
    @Published private(set) var hasLink = false
    private var link: String?
    private var state = "unknown"
    private var requiresObservation = false
    private var outcomeUnknown = false
    var busy: Bool { pending != nil || installPending != nil }
    var canRequest: Bool { context != nil && state == "signed_out" && !busy && !requiresObservation }
    var canInstall: Bool { context != nil && state == "package_absent" && !busy && !requiresObservation }
    var connected: Bool { context != nil && state == "connected" && !requiresObservation }
    var needsRefresh: Bool { context != nil && requiresObservation }
    var statusLabel: String {
        if installPending != nil { return "Installing from official source…" }
        if busy { return "Requesting browser approval…" }
        if connected { return "Connected · Confirmed by the board" }
        if needsRefresh { return "Result not verified · Refresh required" }
        switch state {
        case "package_absent": return "Not installed"
        case "signed_out": return "Installed · Sign-in required"
        case "offline": return "Installed · Offline"
        case "stopped", "service_stopped": return "Installed · Service stopped"
        case "unsupported_os": return "Installation unsupported"
        case "needs_machine_auth": return "Device approval required"
        case "starting": return "Starting"
        case "in_use_other_user": return "In use by another user"
        default: return "Not checked"
        }
    }

    static func validURL(_ text: String) -> Bool {
        let prefix = "https://login.tailscale.com/a/"
        guard text.hasPrefix(prefix) else { return false }
        let token = text.utf8.dropFirst(prefix.utf8.count)
        return (1...256).contains(token.count) && token.allSatisfy {
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45
        }
    }
    func observe(context: OwnerSessionContext?, state: String) {
        if self.context != context {
            clearLink()
            confirmation = nil
            installConfirmation = nil
        }
        self.context = context
        self.state = state
        guard context != nil else { return }
        requiresObservation = false
        outcomeUnknown = false
        if state == "connected" {
            clearLink()
            message = "Connected · Verified by fresh owner status."
        } else if state == "signed_out" {
            message = "Installed and signed out. Request a browser-approval link; no auth key entry."
        } else if state == "package_absent" {
            clearLink()
            message = "Tailscale is not installed. Installation uses only the official package source."
        } else {
            clearLink()
            message = "Tailscale state: \(state.replacingOccurrences(of: "_", with: " ")). Existing configuration is not replaced."
        }
    }
    func prepareConfirmation() { confirmation = canRequest ? context : nil }
    func cancelConfirmation() { confirmation = nil }
    func prepareInstallConfirmation() { installConfirmation = canInstall ? context : nil }
    func cancelInstallConfirmation() { installConfirmation = nil }
    func begin(requestID: Int, confirmed: OwnerSessionContext) throws -> Pending {
        guard canRequest, context == confirmed, confirmation == confirmed,
              (1...Int(UInt32.max)).contains(requestID) else { throw AuthenticatedStatus.Invalid.response }
        let request = Pending(context: confirmed, requestID: requestID)
        clearLink(); confirmation = nil; pending = request
        message = "Requesting browser approval…"
        return request
    }
    func beginInstall(requestID: Int, confirmed: OwnerSessionContext) throws -> InstallPending {
        guard canInstall, context == confirmed, installConfirmation == confirmed,
              (1...Int(UInt32.max)).contains(requestID) else {
            throw AuthenticatedStatus.Invalid.response
        }
        let request = InstallPending(context: confirmed, requestID: requestID)
        installConfirmation = nil
        installPending = request
        message = "Installing Tailscale from the official package source…"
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
        _ = try WiFiValue.object(object, keys: ["version", "id", "ok", "board_id", "authorization", "operation", ok ? "login" : "error"])
        guard try WiFiValue.integer(object["version"], range: 1...1) == 1,
              try WiFiValue.integer(object["id"], range: 1...Int(UInt32.max)) == request.requestID,
              object["board_id"] as? String == request.context.boardID,
              object["authorization"] as? String == "owner", object["operation"] as? String == "tailscale.login"
        else { throw AuthenticatedStatus.Invalid.response }
        if ok {
            let result = try WiFiValue.object(object["login"], keys: ["outcome", "state", "url"])
            guard let observed = result["state"] as? String,
                  ["signed_out", "connected", "offline", "stopped", "needs_machine_auth", "starting", "in_use_other_user"].contains(observed)
            else { throw AuthenticatedStatus.Invalid.response }
            if result["outcome"] as? String == "authorization_required" {
                guard observed == "signed_out", let url = result["url"] as? String, Self.validURL(url)
                else { throw AuthenticatedStatus.Invalid.response }
                link = url; hasLink = true
                message = "Approval link ready. Open login.tailscale.com, approve this board, then reconnect and refresh owner status. A link is not a connected result."
            } else {
                guard result["outcome"] as? String == "unchanged", observed != "signed_out", result["url"] is NSNull
                else { throw AuthenticatedStatus.Invalid.response }
                clearLink()
                message = observed == "connected" ? "Connected · Verified by the board; configuration unchanged." : "Configuration unchanged. Observed state: \(observed.replacingOccurrences(of: "_", with: " "))."
            }
            state = observed
            requiresObservation = true
        } else {
            guard let error = object["error"] as? String,
                  ["service_unavailable", "permission_denied", "login_timeout", "operation_busy", "backend_rejected", "unsupported_login_url", "unsupported_control_server", "outcome_unknown"].contains(error)
            else { throw AuthenticatedStatus.Invalid.response }
            clearLink()
            requiresObservation = true
            outcomeUnknown = error == "outcome_unknown"
            message = error == "outcome_unknown" ? "Login outcome unknown. Reconnect and refresh owner status before another request. Approval may still complete." : "Login request not completed: \(error.replacingOccurrences(of: "_", with: " ")). Refresh owner status before another request."
        }
        pending = nil
    }
    func receiveInstall(_ bytes: Data, for request: InstallPending) throws {
        guard installPending == request, context == request.context, bytes.count + 1 <= 4096 else {
            throw AuthenticatedStatus.Invalid.response
        }
        try StrictJSON.validate(bytes, integersOnly: true)
        guard let object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] else {
            throw AuthenticatedStatus.Invalid.response
        }
        let ok = try WiFiValue.boolean(object["ok"])
        _ = try WiFiValue.object(object, keys: [
            "version", "id", "ok", "board_id", "authorization", "operation", ok ? "install" : "error"
        ])
        guard try WiFiValue.integer(object["version"], range: 1...1) == 1,
              try WiFiValue.integer(object["id"], range: 1...Int(UInt32.max)) == request.requestID,
              object["board_id"] as? String == request.context.boardID,
              object["authorization"] as? String == "owner",
              object["operation"] as? String == "tailscale.install" else {
            throw AuthenticatedStatus.Invalid.response
        }
        if ok {
            let result = try WiFiValue.object(object["install"], keys: ["outcome", "error", "observed"])
            let observed = try WiFiValue.object(result["observed"], keys: ["state", "package", "localapi"])
            let states = ["package_absent", "service_stopped", "signed_out", "connected", "offline",
                          "stopped", "needs_machine_auth", "starting", "in_use_other_user",
                          "unavailable", "permission_denied", "invalid_status"]
            guard let outcome = result["outcome"] as? String,
                  ["installed", "unchanged", "failed", "unknown"].contains(outcome),
                  let observedState = observed["state"] as? String, states.contains(observedState),
                  let package = observed["package"] as? String,
                  ["installed", "absent", "unknown"].contains(package) else {
                throw AuthenticatedStatus.Invalid.response
            }
            let localAPI = try WiFiValue.boolean(observed["localapi"])
            let error = result["error"] as? String
            if outcome == "installed" {
                guard result["error"] is NSNull, package == "installed", localAPI else {
                    throw AuthenticatedStatus.Invalid.response
                }
            } else if outcome == "unchanged" {
                guard result["error"] is NSNull, package == "installed" else {
                    throw AuthenticatedStatus.Invalid.response
                }
            } else {
                guard error.map({
                    ["repository_download_failed", "installation_timeout",
                     "installation_failed", "service_unavailable"].contains($0)
                }) == true else { throw AuthenticatedStatus.Invalid.response }
            }
            state = observedState
            clearLink()
            requiresObservation = outcome == "unknown"
            outcomeUnknown = outcome == "unknown"
            switch outcome {
            case "installed":
                message = "Installed · The board observed the Tailscale service. Browser approval is still required; no auth key was used."
            case "unchanged":
                message = localAPI
                    ? "Already installed · The board observed the Tailscale service; existing configuration was unchanged."
                    : "Already installed · The board observed that the Tailscale service is stopped; nothing was reinstalled."
            case "unknown":
                message = "Installation outcome unknown. Refresh owner status before another request."
            default:
                message = "Installation failed: \(Self.installError(error!)). Observed state: \(observedState.replacingOccurrences(of: "_", with: " "))."
            }
        } else {
            guard let error = object["error"] as? String,
                  ["unsupported_os", "unsupported_package_manager", "repository_configuration_conflict",
                   "repository_download_failed", "installation_timeout", "installation_failed",
                   "service_unavailable", "permission_denied", "operation_busy",
                   "backend_rejected", "outcome_unknown"].contains(error) else {
                throw AuthenticatedStatus.Invalid.response
            }
            clearLink()
            requiresObservation = true
            outcomeUnknown = error == "outcome_unknown"
            message = error == "outcome_unknown"
                ? "Installation outcome unknown. Reconnect and refresh owner status before another request."
                : "Installation not completed: \(Self.installError(error)). Refresh owner status before another request."
        }
        installPending = nil
    }
    private static func installError(_ code: String) -> String {
        switch code {
        case "unsupported_os": return "this board operating system is unsupported"
        case "unsupported_package_manager": return "the required apt package manager is unavailable"
        case "repository_configuration_conflict": return "existing package-source files conflict"
        case "repository_download_failed": return "the board could not reach the official package source"
        case "installation_timeout": return "the bounded installation timed out"
        case "installation_failed": return "the package manager reported failure"
        case "permission_denied": return "the privileged helper denied the request"
        case "operation_busy": return "another installation is already running"
        default: return "the board could not complete the operation"
        }
    }
    func browserURL(context: OwnerSessionContext) -> URL? {
        guard self.context == context, !busy, let link, Self.validURL(link) else { return nil }
        return URL(string: link)
    }
    func clearLink() { link = nil; hasLink = false }
    func disconnect() {
        if installPending != nil {
            outcomeUnknown = true
            requiresObservation = true
            message = "Installation outcome unknown. Reconnect and refresh owner status before another request."
        } else if pending != nil || outcomeUnknown {
            outcomeUnknown = true
            requiresObservation = true
            message = "Login outcome unknown. Reconnect and refresh owner status before another request. Approval may still complete."
        } else if hasLink {
            message = "Link cleared from this app. Browser approval may still complete; reconnect and refresh owner status."
        } else {
            message = "Connect with a verified owner identity to manage Tailscale."
        }
        clearLink()
        pending = nil
        installPending = nil
        confirmation = nil
        installConfirmation = nil
        context = nil
    }
}

struct TailscaleManagementView: View {
    @ObservedObject var model: TailscaleManagement
    let otherOperationBusy: Bool
    let confirm: (OwnerSessionContext) -> Void
    let refresh: () -> Void
    let browserURL: () -> URL?
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @Environment(\.scenePhase) private var scenePhase
    var body: some View {
        NavigationStack {
            Form {
                Section("Tailscale on this board") {
                    LabeledContent("Status", value: model.statusLabel)
                        .accessibilityIdentifier("tailscale.status")
                    if model.busy {
                        ProgressView(model.installPending == nil
                                     ? "Requesting approval from the board…"
                                     : "Installing from the official package source…")
                    }
                    Text(model.message).accessibilityIdentifier("tailscale.state")
                    if model.canInstall {
                        Button("Install Tailscale") { model.prepareInstallConfirmation() }
                            .disabled(otherOperationBusy)
                            .accessibilityIdentifier("tailscale.install")
                    }
                    Text("Installation uses the official Tailscale package source and requires package-network access. It never enters an auth key or replaces an existing node.")
                        .foregroundStyle(.secondary)
                }
                Section("Browser approval") {
                    Button(model.pending != nil ? "Requesting approval…" : "Request approval link") {
                        model.prepareConfirmation()
                    }
                    .disabled(!model.canRequest || otherOperationBusy)
                    .accessibilityIdentifier("tailscale.request")
                    if model.hasLink {
                        Button("Open login.tailscale.com") {
                            guard scenePhase == .active, let url = browserURL() else { return }
                            openURL(url)
                        }
                        .disabled(otherOperationBusy || model.busy)
                        .accessibilityIdentifier("tailscale.open")
                    }
                    Button(model.needsRefresh ? "Refresh to verify result" : "Refresh owner status", action: refresh)
                        .disabled(model.context == nil || model.busy || otherOperationBusy)
                        .accessibilityIdentifier("tailscale.refresh")
                }
                Section {
                    Text("No auth keys are entered or stored by CoolDeck. Existing connected or configured nodes are left unchanged.")
                    Text("The link may remain valid for several days and may be reused. Backgrounding or closing this screen clears the app’s link, but does not revoke it or cancel browser approval. Browser return is not proof of connection.")
                }.foregroundStyle(.secondary)
            }
            .navigationTitle("Set up Tailscale")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
            .alert("Start Tailscale browser login?", isPresented: Binding(
                get: { model.confirmation != nil },
                set: { if !$0 { model.cancelConfirmation() } })) {
                if let frozen = model.confirmation {
                    Button("Request approval link") {
                        if scenePhase == .active { confirm(frozen) }
                    }
                    .disabled(otherOperationBusy || model.busy)
                }
                Button("Cancel", role: .cancel) { model.cancelConfirmation() }
            } message: {
                Text("Ask this verified board to start browser login on login.tailscale.com. Tailscale can complete approval after Bluetooth disconnects. No existing node is logged out or replaced.")
            }
            .alert("Install Tailscale?", isPresented: Binding(
                get: { model.installConfirmation != nil },
                set: { if !$0 { model.cancelInstallConfirmation() } })) {
                if let frozen = model.installConfirmation {
                    Button("Install from official source") {
                        if scenePhase == .active { confirm(frozen) }
                    }
                    .disabled(otherOperationBusy || model.busy)
                }
                Button("Cancel", role: .cancel) { model.cancelInstallConfirmation() }
            } message: {
                Text("The board will add Tailscale’s official signed package source, update package metadata, install Tailscale, and observe the service. This can change system packages and requires network access. It does not sign in or use an auth key.")
            }
            .onDisappear {
                model.clearLink()
                model.cancelConfirmation()
                model.cancelInstallConfirmation()
            }
            .onChange(of: scenePhase) { if $0 != .active { model.disconnect() } }
        }
    }
}
