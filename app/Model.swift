import AppKit
import SwiftUI
import UniformTypeIdentifiers

@MainActor final class Model: ObservableObject {
    static let shared = Model()

    @Published var config = Config()
    @Published var status = Status()
    @Published var identities: [Identity] = []
    @Published var password = ""
    @Published var problem: String?
    @Published var note: String?
    @Published var log: [String] = []
    @Published var loaded = false
    @Published var working = false // between a click and the first answer

    @Published var version = ""
    @Published var updates = false
    @Published var latest: String?
    @Published var updatePage: URL?
    @Published var updating = false

    @Published var helper = false // installed, so that connecting needs no administrator password
    @Published var openAtLogin = LoginItem.isOn

    @Published var pendingP12: Data? // waits for its password
    private var p12Name = ""

    private let agent = Agent()
    private var active: Identity? // signs for the current connection
    private var saved = Config()
    private let network = NetworkWatch()
    private var online = false
    private var connectSoon = false // as soon as there is a network
    private var wasConnected = false

    var busy: Bool { status.state != "disconnected" }
    var identity: Identity? { identities.first { $0.id == config.identity } }
    private var account: String { "\(config.username)@\(config.server)" }

    private init() {
        signal(SIGPIPE, SIG_IGN) // a stopped agent must not end the app
        agent.onStatus = { [weak self] s in MainActor.assumeIsolated { self?.show(s) } }
        agent.onLog = { [weak self] l in MainActor.assumeIsolated { self?.add(l) } }
        agent.onSign = { [weak self] r in MainActor.assumeIsolated { self?.sign(r) } }
        agent.onEnd = { [weak self] in MainActor.assumeIsolated {
            guard let self, self.busy else { return }
            self.show(Status(error: "The VPN part of the app has stopped."))
        } }
        network.start { [weak self] online in MainActor.assumeIsolated { self?.networkChanged(online) } }
        Task { await load() }
    }

    // MARK: Agent

    private struct Loaded: Decodable { let config: Config; let version: String; let updates: Bool; let helper: Bool }
    private struct Imported: Decodable { let config: Config; let notes: [String]? }
    private struct Repacked: Decodable { let id: String; let p12: Data; let password: String; let ca: Data? }
    private struct Update: Decodable { let latest: String?; let page: String? }

    private func load() async {
        reloadIdentities()
        await attempt {
            let r: Loaded = try await self.agent.ask(Request(cmd: "load"))
            self.config = r.config
            self.saved = r.config
            self.version = r.version
            self.updates = r.updates
            self.helper = r.helper
            if r.config.usesPassword, r.config.savePassword { await self.loadPassword() }
            self.loaded = true
            self.connectSoon = r.config.autoConnect
            self.connectIfWanted()
        }
        if !loaded || config.server.isEmpty { SettingsWindow.shared.show() } // nothing to connect to yet
        while updates {
            await checkUpdate(quiet: true)
            try? await Task.sleep(nanoseconds: 24 * 3600 * 1_000_000_000)
        }
    }

    private func networkChanged(_ online: Bool) {
        self.online = online
        guard online else { return }
        if busy { try? agent.send(Request(cmd: "check")) }
        connectIfWanted()
    }

    private func connectIfWanted() {
        guard connectSoon, online, loaded, !busy else { return }
        connectSoon = false
        Task { await connect() }
    }

    private func loadPassword() async { // not on the main thread, macOS may ask the user first
        let account = account
        password = await Task.detached { Keychain.password(for: account) }.value ?? ""
    }

    private func attempt(_ work: () async throws -> Void) async {
        problem = nil
        do { try await work() } catch { problem = error.localizedDescription }
    }

    private func show(_ s: Status) {
        status = s
        switch s.state {
        case "connected":
            problem = nil
            helper = true
            wasConnected = true
            Notifier.prepare { [weak self] why in
                MainActor.assumeIsolated { self?.add("macOS does not allow notifications: \(why)") }
            }
            Notifier.clear()
        case "disconnected":
            active = nil
            problem = s.error // nothing if the user wanted it, also if there was a problem before
            if let e = s.error, NSApp.keyWindow == nil { // neither the panel nor the settings are in front
                Notifier.send(wasConnected ? "The VPN is disconnected" : "The VPN could not connect", e)
            }
            wasConnected = false
        default:
            if let e = s.error { problem = e }
        }
    }

    private func add(_ line: String) {
        log.append("\(Date().formatted(date: .omitted, time: .standard))  \(line)")
        if log.count > 500 { log.removeFirst(log.count - 500) }
    }

    private func sign(_ r: SignRequest) {
        guard let active else { return }
        DispatchQueue.global(qos: .userInitiated).async { // the Keychain may ask the user first
            var answer = Request(id: r.id, cmd: "signed")
            do { answer.sig = try Keychain.sign(r.digest, scheme: r.scheme, with: active) } catch { answer.error = error.localizedDescription }
            DispatchQueue.main.async { try? self.agent.send(answer) }
        }
    }

    // MARK: Connection

    func toggle() {
        Task { busy ? disconnect() : await connect() }
    }

    func connect() async {
        guard !busy, !working else { return }
        connectSoon = false
        working = true
        defer { working = false }
        note = nil
        await attempt {
            var c = self.config
            var signer: Identity?
            if c.usesPassword {
                c.password = self.password
            } else {
                self.reloadIdentities()
                guard let i = self.identity else { throw AppError("Choose a certificate first.") }
                // Ask for the key now. If macOS has a question, it comes before the login starts.
                try await Task.detached { try Keychain.testSignature(with: i) }.value
                c.certs = Keychain.chain(of: i)
                signer = i
            }
            self.active = signer
            self.config = try await self.agent.ask(Request(cmd: "connect", config: c))
            self.saved = self.config
            if c.usesPassword {
                let account = self.account, password = c.savePassword ? c.password : nil
                try await Task.detached { try Keychain.setPassword(password, for: account) }.value
            }
        }
    }

    func disconnect() {
        try? agent.send(Request(cmd: "disconnect"))
    }

    func quit(done: @escaping () -> Void) {
        agent.stop(done: done)
    }

    /// Keeps changes when the window closes or the app ends, also unfinished ones.
    func saveIfChanged() async {
        guard loaded, config != saved else { return }
        if let c: Config = try? await agent.ask(Request(cmd: "save", config: config)) {
            config = c
            saved = c
        }
    }

    // MARK: Files

    private func choose(_ message: String, _ extensions: [String]) -> URL? {
        let panel = NSOpenPanel()
        panel.message = message
        panel.allowedContentTypes = extensions.compactMap { UTType(filenameExtension: $0) }
        return panel.runModal() == .OK ? panel.url : nil
    }

    func importProfile() {
        guard let url = choose("Choose the ProfileXML of the user tunnel, or the EAP XML.", ["xml", "txt"]) else { return }
        Task { await importProfile(url) }
    }

    func importProfile(_ url: URL) async {
        note = nil
        await attempt {
            let r: Imported = try await self.agent.ask(Request(cmd: "import", config: self.config, data: try Data(contentsOf: url)))
            self.config = r.config
            self.note = (["Loaded \(url.lastPathComponent)."] + (r.notes ?? [])).joined(separator: " ")
        }
    }

    func importCertificate() {
        guard let url = choose("Choose your certificate with its private key.", ["p12", "pfx"]) else { return }
        importCertificate(url)
    }

    func importCertificate(_ url: URL) {
        problem = nil
        do {
            pendingP12 = try Data(contentsOf: url)
            p12Name = url.lastPathComponent
        } catch { problem = error.localizedDescription }
    }

    func finishImport(password: String) async {
        guard let data = pendingP12 else { return }
        pendingP12 = nil
        await attempt {
            let r: Repacked = try await self.agent.ask(Request(cmd: "repack", data: data, password: password))
            self.reloadIdentities()
            if !self.identities.contains(where: { $0.id == r.id }) {
                _ = try Keychain.importIdentity(p12: r.p12, password: r.password)
                self.reloadIdentities()
            }
            self.config.identity = r.id
            if let ca = r.ca, !ca.isEmpty, self.config.ca?.isEmpty != false {
                self.config.ca = ca
                self.config.caName = "From \(self.p12Name)"
            }
            self.note = "The certificate is in the Keychain now. You can delete the file \(self.p12Name)."
        }
    }

    func importCA() {
        guard let url = choose("Choose the certificate of the internal root CA.", ["cer", "crt", "pem", "der"]) else { return }
        Task { await attempt {
            let data = try Data(contentsOf: url)
            let name: String = try await self.agent.ask(Request(cmd: "checkCA", data: data))
            self.config.ca = data
            self.config.caName = name.isEmpty ? url.lastPathComponent : name
        } }
    }

    func reloadIdentities() {
        identities = Keychain.identities()
    }

    // MARK: System

    func setOpenAtLogin(_ on: Bool) {
        problem = nil
        do { try LoginItem.set(on) } catch { problem = error.localizedDescription }
        openAtLogin = LoginItem.isOn
    }

    func removeHelper() {
        Task { await attempt {
            let _: Bool = try await self.agent.ask(Request(cmd: "removeHelper"))
            self.helper = false
        } }
    }

    // MARK: Updates

    func checkUpdate(quiet: Bool = false) async {
        do {
            let r: Update = try await agent.ask(Request(cmd: "checkUpdate", now: !quiet))
            latest = r.latest
            updatePage = r.page.flatMap(URL.init(string:))
            if !quiet, r.latest == nil { note = "SSTP Connect \(version) is the newest version." }
        } catch {
            if quiet { add("Update check: \(error.localizedDescription)") } else { problem = error.localizedDescription }
        }
    }

    func update() {
        Task {
            updating = true
            defer { updating = false }
            await attempt {
                await self.saveIfChanged()
                let _: Bool = try await self.agent.ask(Request(cmd: "update"))
                // The agent opens the new version as soon as this one has ended. Not directly from here:
                // quitting waits for tasks like this one.
                RunLoop.main.perform { NSApp.terminate(nil) }
            }
        }
    }
}
