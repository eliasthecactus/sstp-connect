// Tests the Keychain code in a temporary keychain. Run it with: make test-keychain
import CryptoKit
import Foundation
import Security

var failures = 0
func check(_ ok: Bool, _ what: String) {
    print(ok ? "ok    " : "FAILED", what)
    if !ok { failures += 1 }
}

func run(_ tool: String, _ args: String...) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: tool)
    p.arguments = args
    p.standardError = FileHandle.nullDevice
    try! p.run()
    p.waitUntilExit()
    precondition(p.terminationStatus == 0, "\(tool) \(args)")
}

let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sstp-keychain-\(getpid())")
try! FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
func path(_ name: String) -> String { dir.appendingPathComponent(name).path }

var keychain: SecKeychain?
precondition(SecKeychainCreate(path("test.keychain"), 4, "test", false, nil, &keychain) == errSecSuccess)
Keychain.store = keychain

func p12(_ name: String, key: [String], use: String) -> Data {
    let ssl = "/usr/bin/openssl"
    try! "[e]\nextendedKeyUsage=\(use)\nsubjectAltName=email:\(name)@corp.test\n[req]\ndistinguished_name=d\n[d]\n".write(toFile: path("c.cnf"), atomically: true, encoding: .utf8)
    let p = Process()
    p.executableURL = URL(fileURLWithPath: ssl)
    p.arguments = key + ["-out", path("k.pem")]
    p.standardError = FileHandle.nullDevice
    try! p.run()
    p.waitUntilExit()
    run(ssl, "req", "-x509", "-new", "-key", path("k.pem"), "-subj", "/CN=\(name)", "-days", "30", "-config", path("c.cnf"), "-extensions", "e", "-out", path("c.pem"))
    run(ssl, "pkcs12", "-export", "-inkey", path("k.pem"), "-in", path("c.pem"), "-out", path("i.p12"), "-passout", "pass:x")
    return try! Data(contentsOf: dir.appendingPathComponent("i.p12"))
}

func publicKey(_ i: Identity) -> SecKey {
    var c: SecCertificate?
    SecIdentityCopyCertificate(i.ref, &c)
    return SecCertificateCopyKey(c!)!
}

do {
    let rsa = p12("rsa-user", key: ["genrsa", "2048"], use: "clientAuth")
    let ec = p12("ec-user", key: ["ecparam", "-name", "prime256v1", "-genkey", "-noout"], use: "clientAuth")
    let server = p12("some-server", key: ["genrsa", "2048"], use: "serverAuth")

    do {
        _ = try Keychain.importIdentity(p12: rsa, password: "wrong")
        check(false, "a wrong password is refused")
    } catch { check(true, "a wrong password is refused: \(error.localizedDescription)") }

    let r = try Keychain.importIdentity(p12: rsa, password: "x")
    let e = try Keychain.importIdentity(p12: ec, password: "x")
    check(r.name == "rsa-user" && r.issuer == "rsa-user", "name \(r.name), issuer \(r.issuer)")
    check(abs(r.expires.timeIntervalSinceNow - 30 * 86400) < 86400, "expires \(r.expires)")
    do {
        _ = try Keychain.importIdentity(p12: server, password: "x")
        check(false, "a server certificate is refused")
    } catch { check(true, "a server certificate is refused: \(error.localizedDescription)") }
    let all = Keychain.identities()
    check(all.map(\.name) == ["ec-user", "rsa-user"], "list: \(all.map(\.name))")
    check(all.last?.id == r.id && r.id.count == 64, "same fingerprint in the list")
    check(Keychain.chain(of: r).count == 1, "certificate chain")

    let message = Data("hello".utf8)
    let schemes: [(String, Identity, Data, SecKeyAlgorithm)] = [
        ("pss-sha256", r, Data(SHA256.hash(data: message)), .rsaSignatureDigestPSSSHA256),
        ("pss-sha384", r, Data(SHA384.hash(data: message)), .rsaSignatureDigestPSSSHA384),
        ("pss-sha512", r, Data(SHA512.hash(data: message)), .rsaSignatureDigestPSSSHA512),
        ("pkcs1-sha256", r, Data(SHA256.hash(data: message)), .rsaSignatureDigestPKCS1v15SHA256),
        ("pkcs1-sha384", r, Data(SHA384.hash(data: message)), .rsaSignatureDigestPKCS1v15SHA384),
        ("ecdsa-sha256", e, Data(SHA256.hash(data: message)), .ecdsaSignatureDigestX962SHA256),
    ]
    for (name, identity, digest, algorithm) in schemes {
        do {
            let s = try Keychain.sign(digest, scheme: name, with: identity)
            check(SecKeyVerifySignature(publicKey(identity), algorithm, digest as CFData, s as CFData, nil), "signature \(name)")
        } catch { check(false, "signature \(name): \(error.localizedDescription)") }
    }

    for i in [r, e] {
        var key: SecKey?
        SecIdentityCopyPrivateKey(i.ref, &key)
        var out: CFData?
        var params = SecItemImportExportKeyParameters()
        params.passphrase = Unmanaged.passRetained("x" as CFString)
        let status = SecItemExport(key!, .formatWrappedPKCS8, [], &params, &out)
        check(status != errSecSuccess && out == nil && SecKeyCopyExternalRepresentation(key!, nil) == nil, "the key of \(i.name) cannot be exported (\(status))")
    }

    // Two certificates from the same CA, each file with the certificate of the CA.
    let ssl = "/usr/bin/openssl"
    run(ssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", path("ca.key"), "-out", path("ca.pem"), "-subj", "/CN=Issuing CA", "-days", "30")
    for name in ["first", "second"] {
        run(ssl, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", path("u.key"), "-out", path("u.csr"), "-subj", "/CN=\(name)")
        run(ssl, "x509", "-req", "-in", path("u.csr"), "-CA", path("ca.pem"), "-CAkey", path("ca.key"), "-set_serial", name == "first" ? "11" : "12", "-days", "30", "-out", path("u.pem"))
        run(ssl, "pkcs12", "-export", "-inkey", path("u.key"), "-in", path("u.pem"), "-certfile", path("ca.pem"), "-out", path("u.p12"), "-passout", "pass:x")
        do {
            let i = try Keychain.importIdentity(p12: Data(contentsOf: URL(fileURLWithPath: path("u.p12"))), password: "x")
            check(i.name == name && i.issuer == "Issuing CA", "\(name) certificate of the same CA")
        } catch { check(false, "\(name) certificate of the same CA: \(error.localizedDescription)") }
    }

    check(Keychain.password(for: "u") == nil, "no password yet")
    try Keychain.setPassword("Pässword 1", for: "u")
    try Keychain.setPassword("Pässword 2", for: "u")
    check(Keychain.password(for: "u") == "Pässword 2", "password saved and changed")
    try Keychain.setPassword(nil, for: "u")
    check(Keychain.password(for: "u") == nil, "password removed")
} catch { check(false, error.localizedDescription) }

SecKeychainDelete(keychain)
try? FileManager.default.removeItem(at: dir)
exit(failures == 0 ? 0 : 1)
