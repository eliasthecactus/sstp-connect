import SwiftUI

@main struct SSTPConnectApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = Model.shared

    var body: some Scene {
        Window("SSTP Connect", id: "main") {
            ContentView().environmentObject(model)
        }
        .windowResizability(.contentMinSize)
        .defaultSize(width: 520, height: 680)
        .commands {
            CommandGroup(after: .appInfo) {
                Button("Check for Updates…") { Task { await model.checkUpdate() } }.disabled(!model.updates)
            }
            CommandGroup(replacing: .newItem) {
                Button("Load Intune Profile…") { model.importProfile() }.keyboardShortcut("o")
                Button("Import Certificate…") { model.importCertificate() }
            }
            CommandMenu("Connection") {
                Button(model.busy ? "Disconnect" : "Connect") { model.toggle() }.keyboardShortcut("k")
            }
        }
        MenuBarExtra {
            MenuContent().environmentObject(model)
        } label: {
            Image(systemName: model.symbol).accessibilityLabel("SSTP Connect, \(model.title)")
        }
    }
}

struct MenuContent: View {
    @EnvironmentObject private var model: Model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text(model.title)
        if let ip = model.status.ip, model.status.state == "connected" { Text(ip) }
        Button(model.busy ? "Disconnect" : "Connect") {
            if !model.busy { show() } // for questions and errors
            model.toggle()
        }
        Divider()
        Button("Open SSTP Connect") { show() }
        Button("Quit SSTP Connect") { NSApp.terminate(nil) }.keyboardShortcut("q")
    }

    private func show() {
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_: Notification) {
        guard LoginItem.openedTheApp else { return }
        DispatchQueue.main.async { NSApp.windows.filter(\.canBecomeMain).forEach { $0.close() } } // the menu bar is enough
    }

    // Closing the window keeps the connection. The icon in the menu bar stays.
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
