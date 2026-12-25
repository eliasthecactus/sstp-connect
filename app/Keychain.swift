import CryptoKit
import Foundation
import Security

struct AppError: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
    init(_ what: String, _ status: OSStatus) {
        let why = SecCopyErrorMessageString(status, nil) as String? ?? "error \(status)"
        errorDescription = status == errSecUserCanceled || status == errSecAuthFailed
            ? "\(what): access to the Keychain was refused" : "\(what): \(why)"
    }
}

/// A certificate with its private key in the Keychain.
struct Identity: Identifiable, Hashable {
    let id: String // SHA-256 of the certificate
    let name: String
    let issuer: String
    let expires: Date
    let ref: SecIdentity

    var expired: Bool { expires < Date() }
}

/// The certificate and the VPN password are kept in the login keychain of the user. The private
/// key never leaves it: the VPN part, which runs as root, asks this app for each signature.
enum Keychain {
    static let service = "SSTP Connect"
    static var store: SecKeychain? // nil: the login keychain. The tests use a temporary one.

    // MARK: Certificates

    static func identities() -> [Identity] {
        var query: [CFString: Any] = [kSecClass: kSecClassIdentity, kSecMatchLimit: kSecMatchLimitAll, kSecReturnRef: true]
        if let store { query[kSecMatchSearchList] = [store] }
        var found: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &found) == errSecSuccess, let refs = found as? [SecIdentity] else { return [] }
        var seen = Set<String>()
        return refs.compactMap(describe).filter { seen.insert($0.id).inserted }
            .sorted { ($0.expired ? 1 : 0, $0.name) < ($1.expired ? 1 : 0, $1.name) }
    }

    private static func describe(_ ref: SecIdentity) -> Identity? {
        var cert: SecCertificate?
        guard SecIdentityCopyCertificate(ref, &cert) == errSecSuccess, let cert else { return nil }
        let oids = [kSecOIDX509V1ValidityNotAfter, kSecOIDX509V1IssuerName, kSecOIDExtendedKeyUsage] as CFArray
        let values = SecCertificateCopyValues(cert, oids, nil) as? [CFString: [CFString: Any]] ?? [:]
        // Only certificates for client logins. One without a list of purposes fits everything.
        if let uses = values[kSecOIDExtendedKeyUsage]?[kSecPropertyKeyValue] as? [Data],
           !uses.contains(Data([0x2B, 6, 1, 5, 5, 7, 3, 2])), !uses.contains(Data([0x55, 0x1D, 0x25, 0])) { return nil }
        let expires = (values[kSecOIDX509V1ValidityNotAfter]?[kSecPropertyKeyValue] as? NSNumber)?.doubleValue ?? 0
        let issuer = (values[kSecOIDX509V1IssuerName]?[kSecPropertyKeyValue] as? [[CFString: Any]] ?? [])
            .first { $0[kSecPropertyKeyLabel] as? String == kSecOIDCommonName as String }?[kSecPropertyKeyValue] as? String
        return Identity(id: fingerprint(cert), name: SecCertificateCopySubjectSummary(cert) as String? ?? "Certificate",
                        issuer: issuer ?? "", expires: Date(timeIntervalSinceReferenceDate: expires), ref: ref)
    }

    static func fingerprint(_ cert: SecCertificate) -> String {
        SHA256.hash(data: SecCertificateCopyData(cert) as Data).map { String(format: "%02x", $0) }.joined()
    }

    /// Stores the certificate so that its private key can be used but not exported again.
    static func importIdentity(p12: Data, password: String) throws -> Identity {
        var target = store
        if target == nil {
            let status = SecKeychainCopyDefault(&target)
            guard status == errSecSuccess else { throw AppError("Cannot open the Keychain", status) }
        }
        var format = SecExternalFormat.formatPKCS12
        var type = SecExternalItemType.itemTypeAggregate
        // Without kSecAttrIsExtractable in this list, the key cannot be exported.
        let attributes = [kSecAttrIsPermanent, kSecAttrIsSensitive] as CFArray
        let secret = password as CFString
        var params = SecItemImportExportKeyParameters(version: UInt32(SEC_KEY_IMPORT_EXPORT_PARAMS_VERSION), flags: [],
                                                      passphrase: Unmanaged.passUnretained(secret), alertTitle: nil, alertPrompt: nil,
                                                      accessRef: nil, keyUsage: nil, keyAttributes: Unmanaged.passUnretained(attributes))
        var items: CFArray?
        let status = withExtendedLifetime((attributes, secret)) {
            SecItemImport(p12 as CFData, nil, &format, &type, [], &params, target, &items)
        }
        if status == errSecDuplicateItem { throw AppError("This certificate is already in the Keychain. Choose it from the list") }
        guard status == errSecSuccess else { throw AppError("Cannot store the certificate in the Keychain", status) }
        for item in items as? [CFTypeRef] ?? [] where CFGetTypeID(item) == SecIdentityGetTypeID() {
            if let identity = describe(item as! SecIdentity) { return identity }
        }
        throw AppError("The file contains no certificate for logins with its private key")
    }

    /// The certificate and those between it and the root CA, as far as this Mac knows them.
    static func chain(of identity: Identity) -> [Data] {
        var cert: SecCertificate?
        guard SecIdentityCopyCertificate(identity.ref, &cert) == errSecSuccess, let cert else { return [] }
        var trust: SecTrust?
        SecTrustCreateWithCertificates(cert, SecPolicyCreateBasicX509(), &trust)
        var all = [cert]
        if let trust {
            SecTrustSetNetworkFetchAllowed(trust, false)
            _ = SecTrustEvaluateWithError(trust, nil)
            all = SecTrustCopyCertificateChain(trust) as? [SecCertificate] ?? all
        }
        return all.enumerated().filter { index, c in
            index == 0 || SecCertificateCopyNormalizedIssuerSequence(c) as Data? != SecCertificateCopyNormalizedSubjectSequence(c) as Data?
        }.map { SecCertificateCopyData($0.element) as Data }
    }

    /// Signs a digest for the TLS login. The names of the schemes are those of the agent.
    static func sign(_ digest: Data, scheme: String, with identity: Identity) throws -> Data {
        let algorithms: [String: SecKeyAlgorithm] = [
            "pss-sha256": .rsaSignatureDigestPSSSHA256, "pss-sha384": .rsaSignatureDigestPSSSHA384, "pss-sha512": .rsaSignatureDigestPSSSHA512,
            "pkcs1-sha256": .rsaSignatureDigestPKCS1v15SHA256, "pkcs1-sha384": .rsaSignatureDigestPKCS1v15SHA384, "pkcs1-sha512": .rsaSignatureDigestPKCS1v15SHA512,
            "ecdsa-sha256": .ecdsaSignatureDigestX962SHA256, "ecdsa-sha384": .ecdsaSignatureDigestX962SHA384, "ecdsa-sha512": .ecdsaSignatureDigestX962SHA512,
        ]
        guard let algorithm = algorithms[scheme] else { throw AppError("Unknown signature type \(scheme)") }
        var key: SecKey?
        let status = SecIdentityCopyPrivateKey(identity.ref, &key)
        guard status == errSecSuccess, let key else { throw AppError("Cannot use the private key", status) }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, algorithm, digest as CFData, &error) else {
            let e = error?.takeRetainedValue()
            throw AppError("Cannot use the private key", e.map { OSStatus(truncatingIfNeeded: CFErrorGetCode($0)) } ?? errSecInternalError)
        }
        return signature as Data
    }

    /// Uses the key once, so that macOS can ask for permission before a login starts.
    static func testSignature(with identity: Identity) throws {
        var cert: SecCertificate?
        SecIdentityCopyCertificate(identity.ref, &cert)
        let attributes = cert.flatMap(SecCertificateCopyKey).flatMap(SecKeyCopyAttributes) as? [CFString: Any]
        let rsa = attributes?[kSecAttrKeyType] as? String == kSecAttrKeyTypeRSA as String
        _ = try sign(Data(count: 32), scheme: rsa ? "pkcs1-sha256" : "ecdsa-sha256", with: identity)
    }

    // MARK: Password

    private static func passwordQuery(_ account: String) -> [CFString: Any] {
        var q: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account]
        if let store { q[kSecMatchSearchList] = [store] }
        return q
    }

    static func password(for account: String) -> String? {
        var found: CFTypeRef?
        let query = passwordQuery(account).merging([kSecReturnData: true]) { $1 }
        guard SecItemCopyMatching(query as CFDictionary, &found) == errSecSuccess, let data = found as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    /// Saves the password, or removes it if it is nil.
    static func setPassword(_ password: String?, for account: String) throws {
        let query = passwordQuery(account)
        guard let password else {
            SecItemDelete(query as CFDictionary)
            return
        }
        let data = [kSecValueData: Data(password.utf8)] as [CFString: Any]
        var status = SecItemUpdate(query as CFDictionary, data as CFDictionary)
        if status == errSecItemNotFound {
            var new = query.merging(data) { $1 }
            new[kSecMatchSearchList] = nil
            if let store { new[kSecUseKeychain] = store }
            status = SecItemAdd(new as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw AppError("Cannot save the password in the Keychain", status) }
    }
}
