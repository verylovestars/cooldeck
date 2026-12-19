import SwiftUI
struct SSHConnectionFailureDetail: View {
    let failure: SSHConnectionFailure
    let profile: SSHProfile
    let openRecovery: (() -> Void)?

    var body: some View {
        Section(failure == .hostKeyMismatch ? "Host key mismatch" : "SSH route failed") {
            Label(title, systemImage: failure == .hostKeyMismatch ? "exclamationmark.shield" : "network.slash")
                .font(.headline)
                .accessibilityIdentifier("ssh.failure")
            Text(detail)
            LabeledContent("Route", value: "\(profile.host):\(profile.port)")
            LabeledContent("Account", value: profile.username)
            if failure == .hostKeyMismatch {
                Text(profile.hostKeyFingerprint)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .accessibilityLabel("Authenticated SSH host-key fingerprint")
                    .accessibilityValue(profile.hostKeyFingerprint)
                Text("There is no Trust Anyway action. Refresh the owner-authenticated board status or explicitly re-enroll the board; network data can never replace the pin.")
                    .foregroundStyle(.secondary)
            } else {
                Text("No automatic Bluetooth or USB fallback occurs. Retry only after fresh authenticated route status, or choose recovery explicitly.")
                    .foregroundStyle(.secondary)
            }
            if let openRecovery {
                Button("Choose explicit recovery") { openRecovery() }
                    .accessibilityHint("Leaves this failed SSH route and presents separately authorized recovery transports.")
                    .accessibilityIdentifier("ssh.recovery")
            }
        }
    }

    private var title: String {
        failure == .hostKeyMismatch ? "Connection blocked before authentication" : "Verified SSH route unavailable"
    }
    private var detail: String {
        switch failure {
        case .hostKeyMismatch:
            return "The server key did not match the board-authenticated pin. No credential, PTY request, or terminal byte was sent."
        case .authenticationFailure:
            return "The host key was verified, but the authenticated board account could not authenticate on this route."
        case .openTimedOut:
            return "The authenticated automatic route did not open within 30 seconds."
        case .closed:
            return "The verified SSH connection closed."
        case .routeFailure:
            return "The authenticated automatic route could not establish an SSH session."
        }
    }
}
