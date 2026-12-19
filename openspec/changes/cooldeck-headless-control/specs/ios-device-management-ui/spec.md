## ADDED Requirements

### Requirement: Pencil design gate
Before SwiftUI implementation, the project SHALL create and approve Pencil designs for Known Devices, onboarding, device detail, terminal, offline recovery, and failure states. The implementation SHALL preserve approved information architecture unless the design is revised first.

#### Scenario: UI work begins
- **WHEN** implementation reaches an iOS interface task
- **THEN** a Pencil design exists for the affected flow and its loading, error, and recovery states

### Requirement: HIG-compliant device management
The iOS app SHALL use native navigation, platform controls, system typography/colors, and safe-area behavior. Core flows SHALL support Dynamic Type, VoiceOver labels and actions, sufficient contrast, and non-color-only state communication.

#### Scenario: Accessibility text size
- **WHEN** the user selects an accessibility Dynamic Type size
- **THEN** known-device, onboarding, and terminal controls remain reachable without clipped essential actions

#### Scenario: VoiceOver provisioning
- **WHEN** VoiceOver is enabled during Wi-Fi provisioning
- **THEN** device state, network choices, credential entry, and result actions expose accessible labels and values

### Requirement: Capability-aware known devices
The Known Devices view SHALL show each board's identity, last-known reachability, and advertised capabilities. It SHALL disable unavailable operations with an accessible explanation rather than presenting a Radxa-specific or connector-count guess.

#### Scenario: Board lacks USB recovery
- **WHEN** a known board reports USB recovery unavailable
- **THEN** the app disables the USB recovery action and exposes the reported reason to assistive technologies

### Requirement: Explicit recovery transport choice
The terminal surface SHALL present verified SSH and BLE recovery as distinct transport choices. It SHALL request explicit owner action before opening a BLE recovery terminal after SSH failure.

#### Scenario: SSH unreachable
- **WHEN** a selected board has no verified SSH route
- **THEN** the app presents the failure and an explicit BLE recovery action when the board advertises that capability
