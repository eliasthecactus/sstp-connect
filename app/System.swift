import AppKit
import Network
import ServiceManagement
import UserNotifications

/// Tells when the Mac woke up or changed its network, so that a dead connection is noticed at once.
final class NetworkWatch {
    private let monitor = NWPathMonitor()
    private var last: String?
    private var wake: NSObjectProtocol?

    /// Calls `changed` on the main thread. `online` is false while there is no network.
    func start(changed: @escaping (_ online: Bool) -> Void) {
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            // Only real networks. The interface of the VPN itself is no news.
            let real = path.availableInterfaces.filter { [.wifi, .wiredEthernet, .cellular].contains($0.type) }.map(\.name)
            let now = path.status == .satisfied ? (real + path.gateways.map { "\($0)" }).joined(separator: " ") : ""
            guard now != self.last else { return }
            self.last = now
            changed(!now.isEmpty)
        }
        monitor.start(queue: .main)
        wake = NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            changed(self?.last?.isEmpty == false)
        }
    }
}

/// Messages of macOS for things that happen while the window is closed.
enum Notifier {
    /// Asks for permission, only the first time. `failed` gets the reason if macOS refuses.
    static func prepare(failed: @escaping (String) -> Void) {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, error in
            if let error { DispatchQueue.main.async { failed(error.localizedDescription) } }
        }
    }

    static func send(_ title: String, _ text: String) {
        let c = UNMutableNotificationContent()
        c.title = title
        c.body = text
        c.sound = .default
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "connection", content: c, trigger: nil))
    }

    static func clear() {
        UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: ["connection"])
    }
}

/// Opens the app when the user logs in.
enum LoginItem {
    static var isOn: Bool { SMAppService.mainApp.status == .enabled }

    static func set(_ on: Bool) throws {
        guard on else { return try SMAppService.mainApp.unregister() }
        try SMAppService.mainApp.register()
        if SMAppService.mainApp.status == .requiresApproval {
            SMAppService.openSystemSettingsLoginItems()
            throw AppError("Allow SSTP Connect in the System Settings under Login Items.")
        }
    }

    /// True if macOS opened the app at login, not the user.
    static var openedTheApp: Bool {
        let e = NSAppleEventManager.shared().currentAppleEvent
        return e?.eventID == AEEventID(kAEOpenApplication)
            && e?.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue == OSType(keyAELaunchedAsLogInItem)
    }
}
