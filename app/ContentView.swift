import SwiftUI

extension Model {
    var title: String {
        ["connected": "Connected", "connecting": "Connecting", "retrying": "Reconnecting"][status.state] ?? "Disconnected"
    }

    var symbol: String {
        switch status.state {
        case "connected": return "lock.shield.fill"
        case "connecting", "retrying": return "arrow.triangle.2.circlepath"
        default: return problem == nil ? "lock.shield" : "exclamationmark.shield"
        }
    }

    var color: Color {
        switch status.state {
        case "connected": return .green
        case "connecting", "retrying": return .orange
        default: return .secondary
        }
    }

    var action: String {
        ["connected": "Disconnect", "connecting": "Cancel", "retrying": "Cancel"][status.state] ?? "Connect"
    }

    var subtitle: String {
        if status.state == "connected" {
            return ([status.ip].compactMap { $0 } + (status.dns.map { $0.isEmpty ? [] : ["DNS " + $0.joined(separator: ", ")] } ?? [])).joined(separator: "\n")
        }
        if let d = status.detail, !d.isEmpty { return d }
        return config.server.isEmpty ? "Not set up yet" : config.server
    }
}

/// A text field with a grey hint while it is empty. The one of macOS looks like a real value here.
private struct Field: View {
    let label: String
    @Binding var text: String
    let hint: String
    var axis = Axis.horizontal

    var body: some View {
        TextField(label, text: $text, prompt: Text(""), axis: axis)
            .overlay(alignment: .trailing) {
                if text.isEmpty { Text(hint).foregroundStyle(.tertiary).allowsHitTesting(false).accessibilityHidden(true) }
            }
            .accessibilityHint(hint)
    }
}

/// The content of the settings window.
struct ContentView: View {
    @EnvironmentObject private var model: Model
    @State private var tab = "Login"

    var body: some View {
        if #available(macOS 14, *) {
            content.toolbar { ToolbarItem(placement: .principal) { tabs } }
        } else {
            VStack(spacing: 0) { tabs.padding(.vertical, 10); content }
        }
    }

    // Not a TabView: some versions of macOS draw an old-fashioned box around it.
    private var tabs: some View {
        Picker("Settings", selection: $tab) {
            ForEach(["Login", "Network", "General", "Log"], id: \.self) { Text($0) }
        }
        .pickerStyle(.segmented).labelsHidden().fixedSize()
    }

    private var content: some View {
        VStack(spacing: 0) {
            if let latest = model.latest { UpdateBar(latest: latest) }
            Header()
            Divider()
            Group {
                switch tab {
                case "Network": NetworkTab()
                case "General": GeneralTab()
                case "Log": LogTab()
                default: LoginTab()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(minWidth: 460, minHeight: 480)
        .sheet(isPresented: Binding(get: { model.pendingP12 != nil }, set: { if !$0 { model.pendingP12 = nil } })) { PasswordSheet() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in model.reloadIdentities() }
    }
}

struct UpdateBar: View {
    @EnvironmentObject private var model: Model
    let latest: String

    var body: some View {
        HStack {
            Image(systemName: "arrow.down.circle.fill").foregroundStyle(.tint)
            VStack(alignment: .leading, spacing: 1) {
                Text("Version \(latest) is available")
                if let page = model.updatePage { Link("What is new", destination: page).font(.callout) }
            }
            Spacer()
            Button(model.updating ? "Updating…" : "Update") { model.update() }
                .disabled(model.updating || model.busy)
                .help(model.busy ? "Disconnect first" : "Install the update and open the app again")
        }
        .padding(.horizontal, 20).padding(.vertical, 10)
        .background(.quaternary.opacity(0.5))
    }
}

struct Header: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 14) {
                Image(systemName: model.symbol).font(.system(size: 30)).foregroundStyle(model.color).frame(width: 38).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(model.title).font(.title2.weight(.semibold))
                    Text(model.subtitle).foregroundStyle(.secondary).textSelection(.enabled)
                }
                Spacer()
                Button(model.action) { model.toggle() }
                    .controlSize(.large)
                    .buttonStyle(.borderedProminent)
                    .disabled(!model.loaded || model.working || model.updating)
            }
            if let problem = model.problem {
                Label(problem, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red).textSelection(.enabled)
            }
            ForEach(model.status.warnings ?? [], id: \.self) {
                Label($0, systemImage: "exclamationmark.triangle").foregroundStyle(.orange).textSelection(.enabled)
            }
            if let note = model.note {
                Label(note, systemImage: "info.circle").foregroundStyle(.secondary)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(20)
    }
}

private struct LoginTab: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        Form {
            Section {
                Field(label: "VPN server", text: $model.config.server, hint: "vpn.example.com")
                Picker("Login", selection: $model.config.method) {
                    Text("Certificate inside PEAP").tag("peap-tls")
                    Text("Certificate (EAP-TLS)").tag("tls")
                    Text("User name and password").tag("peap-mschapv2")
                }
                if model.config.usesPassword {
                    TextField("User name", text: $model.config.username)
                    SecureField("Password", text: $model.password).onSubmit { model.toggle() }
                    Toggle("Save the password in the Keychain", isOn: $model.config.savePassword)
                } else {
                    CertificatePicker()
                    Field(label: "User name", text: $model.config.username, hint: "from the certificate")
                }
            } footer: {
                Button("Load Intune Profile…") { model.importProfile() }
            }
            Section("Check of the login server (NPS)") {
                ListField("Server names", $model.config.serverNames, "nps.example.com", separators: "\n") // a comma can be part of a regular expression
                ListField("Root CA thumbprints", $model.config.rootThumbprints, "optional")
                LabeledContent("Internal root CA") {
                    if !model.config.caName.isEmpty {
                        Text(model.config.caName)
                        Button("Remove") { model.config.ca = nil; model.config.caName = "" }
                    }
                    Button("Choose…") { model.importCA() }
                }
                .help("Only needed if this Mac does not trust the CA yet")
                if model.config.method != "tls" {
                    Toggle("Require crypto binding", isOn: $model.config.requireBinding)
                        .help("Protects PEAP logins against interception. NPS always supports it")
                }
            }
        }
        .formStyle(.grouped)
        .disabled(model.busy)
    }
}

private struct CertificatePicker: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        Picker("Certificate", selection: $model.config.identity) {
            if model.identity == nil {
                Text(model.config.identity.isEmpty ? "None" : "Not in the Keychain").tag(model.config.identity)
            }
            ForEach(model.identities) { i in
                Text(i.issuer.isEmpty || i.issuer == i.name ? i.name : "\(i.name) (\(i.issuer))").tag(i.id)
            }
        }
        LabeledContent {
            Button("Import .p12…") { model.importCertificate() }
        } label: {
            if let i = model.identity {
                Text("\(i.expired ? "Expired" : "Valid until") \(i.expires.formatted(date: .numeric, time: .omitted))")
                    .foregroundStyle(i.expired ? .red : .secondary)
            } else {
                Text("The private key stays in the Keychain").foregroundStyle(.secondary)
            }
        }
    }
}

private struct NetworkTab: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        Form {
            Section("Routes") {
                Toggle("Send all traffic through the VPN", isOn: $model.config.fullTunnel)
                if !model.config.fullTunnel {
                    ListField("Through the VPN", $model.config.routes, "10.0.0.0/8")
                    Toggle("Also the network of the assigned address, like Windows", isOn: $model.config.classRoute)
                }
                ListField("Not through the VPN", $model.config.exclude, "none")
            }
            Section("DNS") {
                ListField("Internal domains", $model.config.dnsSuffixes, "corp.example.com")
                ListField("DNS servers", $model.config.dnsServers, "from the VPN server")
                ListField("Domains for short names", $model.config.searchDomains, "corp.example.com")
                    .help("With corp.example.com, the name intranet also finds intranet.corp.example.com")
            }
            Section {
                ForEach(model.config.dnsRules ?? []) { DNSRuleRow(rule: $0) }
                Button("Add Domain") { model.config.dnsRules = (model.config.dnsRules ?? []) + [DNSRule()] }
            } header: {
                Text("Domains with other DNS servers")
            } footer: {
                Text("Like the rules in the NRPT of Windows. If several domains fit a name, the longest one counts.")
                    .font(.callout).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
            }
            Section("Proxy") {
                Field(label: "Proxy while connected", text: $model.config.proxy, hint: "none")
                    .help("For example proxy.example.com:8080, or the address of a PAC file")
            }
        }
        .formStyle(.grouped)
        .disabled(model.busy)
    }
}

private struct GeneralTab: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        Form {
            Section("Start") {
                Toggle("Open at login", isOn: Binding(get: { model.openAtLogin }, set: { model.setOpenAtLogin($0) }))
                Toggle("Connect when the app opens", isOn: $model.config.autoConnect)
                    .onChange(of: model.config.autoConnect) { _ in Task { await model.saveIfChanged() } }
            }
            Section {
                LabeledContent(model.helper ? "Installed" : "Not installed yet") {
                    Button("Remove…") { model.removeHelper() }.disabled(!model.helper || model.busy)
                }
            } header: {
                Text("Helper with administrator rights")
            } footer: {
                Text(model.helper ? "Connecting needs no administrator password. After an update of the app, macOS asks for it once."
                    : "macOS asks for the administrator password at the next connection. After that, connecting needs no password.")
                    .font(.callout).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .formStyle(.grouped)
    }
}

private struct DNSRuleRow: View {
    @EnvironmentObject private var model: Model
    let rule: DNSRule

    var body: some View {
        HStack {
            TextField("Domain", text: change(\.domain), prompt: Text("lab.example.com"))
            Image(systemName: "arrow.right").foregroundStyle(.secondary).accessibilityHidden(true)
            TextField("DNS servers", text: Binding(
                get: { (rule.servers ?? []).joined(separator: ",") },
                set: { change(\.servers).wrappedValue = $0.isEmpty ? [] : $0.components(separatedBy: ",") }
            ), prompt: Text("10.0.0.53"))
            Button { model.config.dnsRules?.removeAll { $0.id == rule.id } } label: {
                Image(systemName: "minus.circle").accessibilityLabel("Remove \(rule.domain)")
            }
            .buttonStyle(.borderless)
        }
        .labelsHidden()
        .textFieldStyle(.roundedBorder)
    }

    /// Finds the rule again by its id, because the list can change while a field is open.
    private func change<T>(_ key: WritableKeyPath<DNSRule, T>) -> Binding<T> {
        Binding(get: { rule[keyPath: key] }, set: { new in
            guard let i = model.config.dnsRules?.firstIndex(where: { $0.id == rule.id }) else { return }
            model.config.dnsRules?[i][keyPath: key] = new
        })
    }
}

/// A text field for a list, one entry per line.
private struct ListField: View {
    let label: String
    let hint: String
    let separators: String
    @Binding var list: [String]?

    init(_ label: String, _ list: Binding<[String]?>, _ hint: String, separators: String = "\n,;") {
        self.label = label
        self.separators = separators
        self.hint = hint
        _list = list
    }

    var body: some View {
        Field(label: label, text: Binding(
            get: { (list ?? []).joined(separator: "\n") },
            set: { list = $0.isEmpty ? [] : $0.components(separatedBy: CharacterSet(charactersIn: separators)) }
        ), hint: hint, axis: .vertical)
            .lineLimit(1...8)
            .help("Separate several entries with a comma")
    }
}

private struct LogTab: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        VStack(alignment: .leading) {
            ScrollView {
                Text(model.log.isEmpty ? "Nothing has happened yet." : model.log.joined(separator: "\n"))
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(model.log.isEmpty ? .secondary : .primary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack {
                Text(model.version == "dev" ? "Development build" : "Version \(model.version)").foregroundStyle(.secondary)
                Spacer()
                Button("Copy Log") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(model.log.joined(separator: "\n"), forType: .string)
                }
                .disabled(model.log.isEmpty)
            }
        }
        .padding(20)
    }
}

private struct PasswordSheet: View {
    @EnvironmentObject private var model: Model
    @State private var password = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Password of the certificate file").font(.headline)
            Text("It is only needed once. The private key moves to your Keychain and cannot be exported from there.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            SecureField("Password", text: $password).onSubmit(finish)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { model.pendingP12 = nil }.keyboardShortcut(.cancelAction)
                Button("Import", action: finish).keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 380)
    }

    private func finish() {
        Task { await model.finishImport(password: password) }
    }
}
