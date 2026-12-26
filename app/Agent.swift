import Foundation

/// Names of one domain that have their own DNS servers.
struct DNSRule: Codable, Equatable, Identifiable {
    var id = UUID() // only for the window
    var domain = ""
    var servers: [String]? = []

    private enum CodingKeys: CodingKey { case domain, servers }
}

/// Settings of the connection, with the same names as in the agent.
struct Config: Codable, Equatable {
    var server = ""
    var method = "peap-tls"
    var username = ""
    var serverNames: [String]? = []
    var rootThumbprints: [String]? = []
    var routes: [String]? = []
    var exclude: [String]? = []
    var fullTunnel = false
    var classRoute = true
    var dnsServers: [String]? = []
    var dnsSuffixes: [String]? = []
    var dnsRules: [DNSRule]? = []
    var searchDomains: [String]? = []
    var proxy = ""
    var requireBinding = true
    var autoConnect = false
    var identity = ""
    var savePassword = false
    var ca: Data?
    var caName = ""
    // Only sent, never saved.
    var certs: [Data]?
    var password: String?

    var usesPassword: Bool { method == "peap-mschapv2" }
}

struct Status: Decodable, Equatable {
    var state = "disconnected"
    var detail: String?
    var ip: String?
    var dns: [String]?
    var error: String?
    var warnings: [String]?
}

struct SignRequest: Decodable {
    let id: Int
    let scheme: String
    let digest: Data
}

struct Request: Encodable {
    var id = 0
    var cmd: String
    var config: Config?
    var data: Data?
    var password: String?
    var now: Bool?
    var sig: Data?
    var error: String?
}

/// The Go program that does the work. It runs as the same user and talks JSON lines over its
/// standard input and output. It ends when this app ends.
final class Agent {
    var onStatus: (Status) -> Void = { _ in }
    var onLog: (String) -> Void = { _ in }
    var onSign: (SignRequest) -> Void = { _ in }
    var onEnd: () -> Void = {}

    private struct Event: Decodable {
        let id: Int?
        let error: String?
        let status: Status?
        let log: String?
        let sign: SignRequest?
    }

    private struct Answer<T: Decodable>: Decodable { let result: T }

    private var process: Process?
    private var input: FileHandle?
    private var open: [Int: (Result<Data, Error>) -> Void] = [:]
    private var lastID = 0
    private var buffer = Data()

    private func start() throws {
        if process?.isRunning == true { return }
        let p = Process(), toAgent = Pipe(), fromAgent = Pipe()
        p.executableURL = Bundle.main.executableURL!.deletingLastPathComponent().appendingPathComponent("sstpconnect")
        p.arguments = ["agent"]
        p.standardInput = toAgent
        p.standardOutput = fromAgent
        buffer = Data()
        fromAgent.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil }
            DispatchQueue.main.async { data.isEmpty ? self?.ended(p) : self?.received(data) }
        }
        do { try p.run() } catch { throw AppError("Part of the app is missing. Install SSTP Connect again.") }
        process = p
        input = toAgent.fileHandleForWriting
    }

    private func ended(_ p: Process) {
        guard p === process else { return }
        process = nil
        input = nil
        let waiting = open.values
        open = [:]
        waiting.forEach { $0(.failure(AppError("The VPN part of the app has stopped. Try again."))) }
        onEnd()
    }

    private func received(_ data: Data) {
        buffer.append(data)
        while let end = buffer.firstIndex(of: 10) {
            let line = Data(buffer[buffer.startIndex..<end])
            buffer.removeSubrange(buffer.startIndex...end)
            guard let e = try? JSONDecoder().decode(Event.self, from: line) else { continue }
            if let s = e.status { onStatus(s) }
            if let l = e.log { onLog(l) }
            if let s = e.sign { onSign(s) }
            if let id = e.id, let done = open.removeValue(forKey: id) {
                done(e.error.map { .failure(AppError($0)) } ?? .success(line))
            }
        }
    }

    /// Sends something that gets no answer.
    func send(_ request: Request) throws {
        try start()
        try input?.write(contentsOf: JSONEncoder().encode(request) + Data([10]))
    }

    @MainActor func ask<T: Decodable>(_ request: Request, as type: T.Type = T.self) async throws -> T {
        let line: Data = try await withCheckedThrowingContinuation { c in
            lastID += 1
            var r = request
            r.id = lastID
            open[r.id] = { c.resume(with: $0) }
            do { try send(r) } catch { open.removeValue(forKey: r.id)?(.failure(error)) }
        }
        return try JSONDecoder().decode(Answer<T>.self, from: line).result
    }

    /// Lets the agent disconnect and end. `done` is called when it has ended.
    func stop(done: @escaping () -> Void) {
        guard let p = process, p.isRunning else { return done() }
        p.terminationHandler = { _ in DispatchQueue.main.async(execute: done) }
        try? input?.close()
    }
}
