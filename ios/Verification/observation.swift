import AppKit
import SwiftUI

// B2: exercise a real SwiftUI consumer of BoardConnection, without connecting BLE
// or loading a registry/key. A model-only publisher assertion would miss rendering.
@main
struct ObservationRegression {
    @MainActor struct Screen: View {
        @ObservedObject var connection: BoardConnection
        var body: some View {
            Text(connection.wifi.connectionLabel).foregroundStyle(.black)
                .padding().frame(width: 420, height: 100).background(.white)
        }
    }
    @MainActor static func main() throws {
        let connection = BoardConnection()
        func observation(_ state: Int) throws -> WiFiObservation {
            try WiFiObservation.parse(["devices": [["interface": "wlan0", "state": state,
                "state_reason": [state, 0], "managed": true, "ssid_hex": NSNull(),
                "connection_uuid": NSNull(), "addresses": []]]])
        }
        connection.wifi.observe(try observation(30), owner: true, capability: true)
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        app.finishLaunching()
        let window = NSWindow(contentRect: NSRect(x: 100, y: 100, width: 420, height: 100),
                              styleMask: [.titled], backing: .buffered, defer: false)
        window.title = "CoolDeck isolated observation regression"
        let hosting = NSHostingView(rootView: AnyView(Screen(connection: connection).id(0)))
        window.contentView = hosting
        window.orderFrontRegardless()
        defer { window.orderOut(nil) }
        func settle() { RunLoop.main.run(until: Date().addingTimeInterval(0.5)) }
        func image() -> Data {
            hosting.layoutSubtreeIfNeeded()
            let bitmap = hosting.bitmapImageRepForCachingDisplay(in: hosting.bounds)!
            hosting.cacheDisplay(in: hosting.bounds, to: bitmap)
            return bitmap.representation(using: .png, properties: [:])!
        }
        settle()
        let before = image()
        connection.wifi.observe(try observation(70), owner: true, capability: true, preservingEntry: true)
        settle()
        let after = image()
        hosting.rootView = AnyView(Screen(connection: connection).id(1))
        settle()
        let reopened = image()
        precondition(before != reopened, "The two observation states must render differently")
        if CommandLine.arguments.count > 1 {
            for (name, bytes) in [("before", before), ("after", after), ("reopened", reopened)] {
                try bytes.write(to: URL(fileURLWithPath: CommandLine.arguments[1] + "-" + name + ".png"))
            }
        }
        guard after == reopened else {
            print("FAIL B2: visible status stayed stale without reopening its parent screen")
            exit(1)
        }
        print("PASS B2: visible parent screen updates from nested Wi-Fi observation without reopening")
    }
}
