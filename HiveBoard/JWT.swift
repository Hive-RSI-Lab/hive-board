import Foundation
#if canImport(Security)
import Security
#endif

/// The two kinds of signed answer a sign-in reads: the edge's cf-access-metadata (which Access app guards a Hive) and
/// the token itself. Both are RS256 JWTs signed by the team's keys at <team>/cdn-cgi/access/certs.
enum JWT {
    struct Bad: Error, LocalizedError {
        let why: String
        var errorDescription: String? { why }
    }

    static func b64url(_ s: Substring) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }

    static func b64urlEncode(_ d: Data) -> String {   // Go's URLEncoding, padded: cloudflared's form
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
    }

    /// Part i (0 head, 1 claims) as a JSON object, or nil.
    static func part(_ jwt: String, _ i: Int) -> [String: Any]? {
        let bits = jwt.split(separator: ".", omittingEmptySubsequences: false)
        guard bits.count == 3, let d = b64url(bits[i]) else { return nil }
        return (try? JSONSerialization.jsonObject(with: d)) as? [String: Any]
    }

    /// The claims of a token signed (RS256) by one of `keys` (a JWKS "keys" array); throws if it isn't.
    static func verify(_ jwt: String, keys: [[String: Any]]) throws -> [String: Any] {
        let bits = jwt.split(separator: ".", omittingEmptySubsequences: false)
        guard bits.count == 3, let head = part(jwt, 0), let claims = part(jwt, 1), let sig = b64url(bits[2]) else {
            throw Bad(why: "not a signed answer")
        }
        guard head["alg"] as? String == "RS256" else { throw Bad(why: "signed in a way the app does not accept") }
        guard let kid = head["kid"] as? String,
              let jwk = keys.first(where: { $0["kid"] as? String == kid && $0["kty"] as? String == "RSA" }),
              let n = (jwk["n"] as? String).flatMap({ b64url(Substring($0)) }),
              let e = (jwk["e"] as? String).flatMap({ b64url(Substring($0)) }) else {
            throw Bad(why: "signed by a key the gate does not have")
        }
        let signed = Data((bits[0] + "." + bits[1]).utf8)
        guard rs256(signed: signed, signature: sig, modulus: n, exponent: e) else { throw Bad(why: "its signature does not match") }
        return claims
    }

    /// PKCS#1 RSAPublicKey, the form SecKeyCreateWithData takes: SEQUENCE { INTEGER n, INTEGER e }.
    static func rsaPublicKeyDER(modulus: Data, exponent: Data) -> Data {
        func len(_ n: Int) -> [UInt8] {
            if n < 0x80 { return [UInt8(n)] }
            var b: [UInt8] = []
            var v = n
            while v > 0 { b.insert(UInt8(v & 0xff), at: 0); v >>= 8 }
            return [0x80 | UInt8(b.count)] + b
        }
        func int(_ d: Data) -> [UInt8] {
            var b = [UInt8](d)
            while b.count > 1 && b[0] == 0 { b.removeFirst() }
            if let f = b.first, f & 0x80 != 0 { b.insert(0, at: 0) }
            return [0x02] + len(b.count) + b
        }
        let body = int(modulus) + int(exponent)
        return Data([0x30] + len(body.count) + body)
    }

    static func rs256(signed: Data, signature: Data, modulus: Data, exponent: Data) -> Bool {
        #if canImport(Security)
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
        ]
        guard let key = SecKeyCreateWithData(rsaPublicKeyDER(modulus: modulus, exponent: exponent) as CFData, attrs as CFDictionary, nil) else {
            return false
        }
        return SecKeyVerifySignature(key, .rsaSignatureMessagePKCS1v15SHA256, signed as CFData, signature as CFData, nil)
        #else
        return false
        #endif
    }
}
