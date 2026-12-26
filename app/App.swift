import SwiftUI

/// A menu bar app: a panel for every day, and a window for the settings.
@main struct SSTPConnectApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = Model.shared

    var body: some Scene {
        MenuBarExtra {
            Panel().environmentObject(model)
        } label: {
            Image(systemName: model.symbol).accessibilityLabel("SSTP Connect, \(model.title)")
        }
        .menuBarExtraStyle(.window)
        .commands { // for the settings window
            CommandGroup(after: .appInfo) {
                Button("Check for Updates…") { Task { await model.checkUpdate() } }.disabled(!model.updates)
            }
            CommandGroup(replacing: .newItem) {
                Button("Load Intune Profile…") { model.importProfile() }.keyboardShortcut("o")
                Button("Import Certificate…") { model.importCertificate() }
            }
            CommandMenu("Connection") {
                Button(model.action) { model.toggle() }.keyboardShortcut("k")
            }
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    /// Somebody opened the app although it runs already. Maybe there is no space for the icon in the menu bar.
    func applicationShouldHandleReopen(_: NSApplication, hasVisibleWindows _: Bool) -> Bool {
        SettingsWindow.shared.show()
        return false
    }

    // Closing the settings keeps the connection.
    func applicationShouldTerminateAfterLastWindowClosed(_: NSApplication) -> Bool { false }

    func applicationShouldTerminate(_: NSApplication) -> NSApplication.TerminateReply {
        var answered = false
        let done = {
            if !answered { answered = true; NSApp.reply(toApplicationShouldTerminate: true) }
        }
        Task { @MainActor in
            await Model.shared.saveIfChanged()
            Model.shared.quit(done: done)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 12, execute: done) // do not hang forever
        return .terminateLater
    }
}

/// The app is in the Dock only while this window is open. Without it, it is a pure menu bar app, which tools
/// that quit apps after their last window leave alone.
@MainActor final class SettingsWindow: NSObject, NSWindowDelegate {
    static let shared = SettingsWindow()

    private lazy var window: NSWindow = {
        let content = NSHostingController(rootView: ContentView().environmentObject(Model.shared))
        if #available(macOS 14, *) { content.sceneBridgingOptions = .toolbars } // the tabs are in the title bar
        let w = NSWindow(contentViewController: content)
        w.title = "SSTP Connect"
        w.titleVisibility = .hidden
        w.toolbarStyle = .unified
        w.isReleasedWhenClosed = false
        w.delegate = self
        w.setContentSize(NSSize(width: 520, height: 680))
        w.center()
        w.setFrameAutosaveName("settings")
        return w
    }()

    func show() {
        NSApp.setActivationPolicy(.regular)
        window.makeKeyAndOrderFront(nil)
        window.makeFirstResponder(nil) // no focus ring around the first button
        NSApp.activate(ignoringOtherApps: true)
    }

    func windowWillClose(_: Notification) {
        NSApp.setActivationPolicy(.accessory)
        Task { await Model.shared.saveIfChanged() }
    }
}

/// Opens with a click on the icon in the menu bar, and closes with a click anywhere else.
struct Panel: View {
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            if let latest = model.latest { UpdateBar(latest: latest) }
            Header()
            Divider()
            HStack {
                Button { dismiss(); SettingsWindow.shared.show() } label: { Label("Settings", systemImage: "gearshape") }
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }.help("Disconnects first")
            }
            .buttonStyle(.borderless)
            .padding(.horizontal, 20).padding(.vertical, 12)
        }
        .frame(width: 360)
    }
}
