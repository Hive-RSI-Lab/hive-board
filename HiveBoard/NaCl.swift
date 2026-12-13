import CryptoKit
import Foundation

/// NaCl's box (X25519, XSalsa20, Poly1305): the one way Cloudflare's transfer store seals a sign-in token for the app.
/// CryptoKit has X25519 but not XSalsa20, so the stream and the tag are here, about 120 lines with no third-party code.
/// Only what a sign-in needs: a key pair, and opening one sealed answer. HiveBoardTests checks it against tweetnacl.
enum NaCl {
    struct KeyPair {
        let secret: Curve25519.KeyAgreement.PrivateKey
        var publicKey: Data { secret.publicKey.rawRepresentation }
    }

    static func keyPair() -> KeyPair { KeyPair(secret: Curve25519.KeyAgreement.PrivateKey()) }

    /// crypto_box_open: the message, or nil if it wasn't sealed by `sender` for `secret` (or was changed on the way).
    /// `sealed` is the 16-byte tag followed by the ciphertext (NaCl's "easy" layout, as the store sends it after the nonce).
    static func boxOpen(sealed: Data, nonce: Data, sender: Data, secret: Curve25519.KeyAgreement.PrivateKey) -> Data? {
        guard sealed.count >= 16, nonce.count == 24, sender.count == 32 else { return nil }
        guard let them = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: sender),
              let shared = try? secret.sharedSecretFromKeyAgreement(with: them) else { return nil }
        let s = shared.withUnsafeBytes { [UInt8]($0) }
        let k = hsalsa20(key: s, nonce: [UInt8](repeating: 0, count: 16))
        return secretboxOpen(sealed: [UInt8](sealed), nonce: [UInt8](nonce), key: k).map { Data($0) }
    }

    /// crypto_secretbox_open with a precomputed key.
    static func secretboxOpen(sealed: [UInt8], nonce: [UInt8], key: [UInt8]) -> [UInt8]? {
        guard sealed.count >= 16, nonce.count == 24, key.count == 32 else { return nil }
        let tag = Array(sealed[0..<16]), body = Array(sealed[16...])
        let stream = xsalsa20(key: key, nonce: nonce, count: 32 + body.count)
        let want = poly1305(key: Array(stream[0..<32]), message: body)
        var diff: UInt8 = 0
        for i in 0..<16 { diff |= want[i] ^ tag[i] }
        guard diff == 0 else { return nil }
        var out = [UInt8](repeating: 0, count: body.count)
        for i in 0..<body.count { out[i] = body[i] ^ stream[32 + i] }
        return out
    }

    // MARK: Salsa20

    private static let sigma: [UInt32] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]   // "expand 32-byte k"

    @inline(__always) private static func rotl(_ v: UInt32, _ n: UInt32) -> UInt32 { (v << n) | (v >> (32 - n)) }

    private static func words(_ b: [UInt8], _ at: Int, _ n: Int) -> [UInt32] {
        (0..<n).map { i in
            let o = at + 4 * i
            return UInt32(b[o]) | UInt32(b[o + 1]) << 8 | UInt32(b[o + 2]) << 16 | UInt32(b[o + 3]) << 24
        }
    }

    private static func state(key: [UInt8], n16: [UInt8]) -> [UInt32] {
        let k = words(key, 0, 8), n = words(n16, 0, 4)
        return [sigma[0], k[0], k[1], k[2], k[3], sigma[1], n[0], n[1], n[2], n[3], sigma[2], k[4], k[5], k[6], k[7], sigma[3]]
    }

    /// 20 rounds of the Salsa20 core, in place.
    private static func rounds(_ x: inout [UInt32]) {
        func q(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            x[b] ^= rotl(x[a] &+ x[d], 7)
            x[c] ^= rotl(x[b] &+ x[a], 9)
            x[d] ^= rotl(x[c] &+ x[b], 13)
            x[a] ^= rotl(x[d] &+ x[c], 18)
        }
        for _ in 0..<10 {
            q(0, 4, 8, 12); q(5, 9, 13, 1); q(10, 14, 2, 6); q(15, 3, 7, 11)
            q(0, 1, 2, 3); q(5, 6, 7, 4); q(10, 11, 8, 9); q(15, 12, 13, 14)
        }
    }

    private static func put(_ v: UInt32, _ out: inout [UInt8], _ at: Int) {
        out[at] = UInt8(v & 0xff); out[at + 1] = UInt8((v >> 8) & 0xff)
        out[at + 2] = UInt8((v >> 16) & 0xff); out[at + 3] = UInt8(v >> 24)
    }

    static func hsalsa20(key: [UInt8], nonce: [UInt8]) -> [UInt8] {
        var x = state(key: key, n16: nonce)
        rounds(&x)
        var out = [UInt8](repeating: 0, count: 32)
        for (i, w) in [0, 5, 10, 15, 6, 7, 8, 9].enumerated() { put(x[w], &out, 4 * i) }
        return out
    }

    /// The first `count` bytes of XSalsa20's key stream.
    static func xsalsa20(key: [UInt8], nonce: [UInt8], count: Int) -> [UInt8] {
        let sub = hsalsa20(key: key, nonce: Array(nonce[0..<16]))
        var initial = state(key: sub, n16: Array(nonce[16..<24]) + [UInt8](repeating: 0, count: 8))
        var out = [UInt8](repeating: 0, count: (count + 63) / 64 * 64)
        var block: UInt64 = 0
        while Int(block) * 64 < count {
            initial[8] = UInt32(truncatingIfNeeded: block)
            initial[9] = UInt32(truncatingIfNeeded: block >> 32)
            var x = initial
            rounds(&x)
            for i in 0..<16 { put(x[i] &+ initial[i], &out, Int(block) * 64 + 4 * i) }
            block += 1
        }
        return Array(out[0..<count])
    }

    // MARK: Poly1305 (poly1305-donna, 26-bit limbs)

    static func poly1305(key: [UInt8], message m: [UInt8]) -> [UInt8] {
        func le32(_ b: [UInt8], _ o: Int) -> UInt32 {
            UInt32(b[o]) | UInt32(b[o + 1]) << 8 | UInt32(b[o + 2]) << 16 | UInt32(b[o + 3]) << 24
        }
        let mask: UInt32 = 0x3ff_ffff
        let r0 = le32(key, 0) & 0x3ff_ffff
        let r1 = (le32(key, 3) >> 2) & 0x3ff_ff03
        let r2 = (le32(key, 6) >> 4) & 0x3ff_c0ff
        let r3 = (le32(key, 9) >> 6) & 0x3f0_3fff
        let r4 = (le32(key, 12) >> 8) & 0x00f_ffff
        let s1 = UInt64(r1) * 5, s2 = UInt64(r2) * 5, s3 = UInt64(r3) * 5, s4 = UInt64(r4) * 5
        let R0 = UInt64(r0), R1 = UInt64(r1), R2 = UInt64(r2), R3 = UInt64(r3), R4 = UInt64(r4)
        var h0: UInt32 = 0, h1: UInt32 = 0, h2: UInt32 = 0, h3: UInt32 = 0, h4: UInt32 = 0

        var i = 0
        while i < m.count {
            var blk = [UInt8](repeating: 0, count: 16)
            let n = min(16, m.count - i)
            for j in 0..<n { blk[j] = m[i + j] }
            var hibit: UInt32 = 1 << 24
            if n < 16 { blk[n] = 1; hibit = 0 }
            h0 &+= le32(blk, 0) & mask
            h1 &+= (le32(blk, 3) >> 2) & mask
            h2 &+= (le32(blk, 6) >> 4) & mask
            h3 &+= (le32(blk, 9) >> 6) & mask
            h4 &+= (le32(blk, 12) >> 8) | hibit
            let H0 = UInt64(h0), H1 = UInt64(h1), H2 = UInt64(h2), H3 = UInt64(h3), H4 = UInt64(h4)
            let d0 = H0 * R0 + H1 * s4 + H2 * s3 + H3 * s2 + H4 * s1
            var d1 = H0 * R1 + H1 * R0 + H2 * s4 + H3 * s3 + H4 * s2
            var d2 = H0 * R2 + H1 * R1 + H2 * R0 + H3 * s4 + H4 * s3
            var d3 = H0 * R3 + H1 * R2 + H2 * R1 + H3 * R0 + H4 * s4
            var d4 = H0 * R4 + H1 * R3 + H2 * R2 + H3 * R1 + H4 * R0
            var c = d0 >> 26; h0 = UInt32(d0 & UInt64(mask))
            d1 += c; c = d1 >> 26; h1 = UInt32(d1 & UInt64(mask))
            d2 += c; c = d2 >> 26; h2 = UInt32(d2 & UInt64(mask))
            d3 += c; c = d3 >> 26; h3 = UInt32(d3 & UInt64(mask))
            d4 += c; c = d4 >> 26; h4 = UInt32(d4 & UInt64(mask))
            h0 &+= UInt32(c) &* 5; let c2 = h0 >> 26; h0 &= mask
            h1 &+= c2
            i += 16
        }

        var c = h1 >> 26; h1 &= mask
        h2 &+= c; c = h2 >> 26; h2 &= mask
        h3 &+= c; c = h3 >> 26; h3 &= mask
        h4 &+= c; c = h4 >> 26; h4 &= mask
        h0 &+= c &* 5; c = h0 >> 26; h0 &= mask
        h1 &+= c

        var g0 = h0 &+ 5; c = g0 >> 26; g0 &= mask
        var g1 = h1 &+ c; c = g1 >> 26; g1 &= mask
        var g2 = h2 &+ c; c = g2 >> 26; g2 &= mask
        var g3 = h3 &+ c; c = g3 >> 26; g3 &= mask
        var g4 = h4 &+ c &- (1 << 26)
        var sel = (g4 >> 31) &- 1          // all ones when h >= p (take g), zero otherwise
        g0 &= sel; g1 &= sel; g2 &= sel; g3 &= sel; g4 &= sel
        sel = ~sel
        h0 = (h0 & sel) | g0; h1 = (h1 & sel) | g1; h2 = (h2 & sel) | g2; h3 = (h3 & sel) | g3; h4 = (h4 & sel) | g4

        let w0 = h0 | (h1 << 26)
        let w1 = (h1 >> 6) | (h2 << 20)
        let w2 = (h2 >> 12) | (h3 << 14)
        let w3 = (h3 >> 18) | (h4 << 8)
        var f = UInt64(w0) + UInt64(le32(key, 16)); let o0 = UInt32(truncatingIfNeeded: f)
        f = UInt64(w1) + UInt64(le32(key, 20)) + (f >> 32); let o1 = UInt32(truncatingIfNeeded: f)
        f = UInt64(w2) + UInt64(le32(key, 24)) + (f >> 32); let o2 = UInt32(truncatingIfNeeded: f)
        f = UInt64(w3) + UInt64(le32(key, 28)) + (f >> 32); let o3 = UInt32(truncatingIfNeeded: f)
        var out = [UInt8](repeating: 0, count: 16)
        put(o0, &out, 0); put(o1, &out, 4); put(o2, &out, 8); put(o3, &out, 12)
        return out
    }
}
