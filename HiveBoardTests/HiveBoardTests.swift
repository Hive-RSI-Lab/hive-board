import CryptoKit
import Security
import UIKit
import XCTest
@testable import HiveBoard

func hex(_ s: String) -> Data {
    var d = Data(), i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        d.append(UInt8(s[i..<j], radix: 16)!)
        i = j
    }
    return d
}

/// The sign-in's crypto against tweetnacl's answers: a token sealed by the transfer store has to open, and nothing else may.
final class NaClTests: XCTestCase {
    func secret() throws -> Curve25519.KeyAgreement.PrivateKey {
        try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hex(V.appSecret))
    }

    func testPublicKeyMatchesTweetnacl() throws {
        XCTAssertEqual(NaCl.KeyPair(secret: try secret()).publicKey, hex(V.appPublic))
    }

    func testBoxOpens() throws {
        let out = NaCl.boxOpen(sealed: hex(V.boxSealed), nonce: hex(V.nonce), sender: hex(V.senderPublic), secret: try secret())
        XCTAssertEqual(out, hex(V.boxMsg))
    }

    func testBoxRefusesAChangedByte() throws {
        var s = hex(V.boxSealed)
        s[s.count - 1] ^= 1
        XCTAssertNil(NaCl.boxOpen(sealed: s, nonce: hex(V.nonce), sender: hex(V.senderPublic), secret: try secret()))
        var t = hex(V.boxSealed)
        t[0] ^= 0x80   // the tag
        XCTAssertNil(NaCl.boxOpen(sealed: t, nonce: hex(V.nonce), sender: hex(V.senderPublic), secret: try secret()))
    }

    func testBoxRefusesAnotherSender() throws {
        let other = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        XCTAssertNil(NaCl.boxOpen(sealed: hex(V.boxSealed), nonce: hex(V.nonce), sender: other, secret: try secret()))
        XCTAssertNil(NaCl.boxOpen(sealed: hex(V.boxSealed), nonce: hex(V.nonce), sender: hex(V.senderPublic),
                                  secret: Curve25519.KeyAgreement.PrivateKey()))
    }

    func testBoxRefusesShortInput() throws {
        XCTAssertNil(NaCl.boxOpen(sealed: Data(count: 15), nonce: hex(V.nonce), sender: hex(V.senderPublic), secret: try secret()))
        XCTAssertNil(NaCl.boxOpen(sealed: hex(V.boxSealed), nonce: Data(count: 23), sender: hex(V.senderPublic), secret: try secret()))
    }

    func testSecretboxManyBlocks() {
        let out = NaCl.secretboxOpen(sealed: [UInt8](hex(V.secretboxSealed)), nonce: [UInt8](hex(V.nonce)), key: [UInt8](hex(V.before)))
        XCTAssertEqual(out.map { Data($0) }, hex(V.secretboxMsg))
    }

    func testPoly1305RFC8439() {
        // RFC 8439 section 2.5.2
        let key = [UInt8](hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"))
        let tag = NaCl.poly1305(key: key, message: [UInt8]("Cryptographic Forum Research Group".utf8))
        XCTAssertEqual(Data(tag), hex("a8061dc1305136c6c22b8baf0c0127a9"))
    }
}

/// The edge's and the token's signatures.
final class JWTTests: XCTestCase {
    let keys = [V.jwk]
    let gate = GateInfo(team: "myteam.cloudflareaccess.com", aud: V.aud)

    func testGoodTokenChecks() throws {
        let t = try Gate.check(V.jwtGood, gate, keys: keys)
        XCTAssertEqual(t.token, V.jwtGood)
        XCTAssertEqual(t.exp, 4102444800)
        XCTAssertTrue(t.fresh)
    }

    func testChangedClaimsFail() {
        var bits = V.jwtGood.split(separator: ".").map(String.init)
        bits[1] = JWT.b64urlEncode(Data(#"{"aud":["\#(V.aud)"],"exp":4102444801}"#.utf8)).replacingOccurrences(of: "=", with: "")
        XCTAssertThrowsError(try JWT.verify(bits.joined(separator: "."), keys: keys))
    }

    func testOtherAppFails() {
        XCTAssertThrowsError(try Gate.check(V.jwtOtherAud, gate, keys: keys))
    }

    func testRunOutFails() {
        XCTAssertThrowsError(try Gate.check(V.jwtExpired, gate, keys: keys))
    }

    func testUnknownKeyFails() {
        XCTAssertThrowsError(try JWT.verify(V.jwtOtherKid, keys: keys))
    }

    func testOtherTeamFails() {
        XCTAssertThrowsError(try Gate.check(V.jwtGood, GateInfo(team: "evil.cloudflareaccess.com", aud: V.aud), keys: keys))
    }

    func testAlgNoneFails() {
        let h = JWT.b64urlEncode(Data(#"{"alg":"none","kid":"k1"}"#.utf8))
        let c = JWT.b64urlEncode(Data(#"{"aud":"x"}"#.utf8))
        XCTAssertThrowsError(try JWT.verify("\(h).\(c).", keys: keys))
    }

    func testEdgeAnswerReads() throws {
        let m = try JWT.verify(V.meta, keys: keys)
        XCTAssertEqual(m["hostname"] as? String, "dash.example.com")
        XCTAssertEqual(Gate.teamOf(m["auth_domain"] as? String ?? ""), "myteam.cloudflareaccess.com")
    }

    func testTeamNames() {
        XCTAssertTrue(Gate.teamOk("myteam.cloudflareaccess.com"))
        XCTAssertFalse(Gate.teamOk("myteam.cloudflareaccess.com.evil.io"))
        XCTAssertFalse(Gate.teamOk("cloudflareaccess.com"))
        XCTAssertEqual(Gate.teamOf("https://Myteam.CloudflareAccess.com/x"), "myteam.cloudflareaccess.com")
    }
}

/// The sign-in address, the board address, and what the list reads.
final class ModelTests: XCTestCase {
    func testAskAddress() throws {
        let a = Gate.ask(URL(string: "https://dash.example.com")!, GateInfo(team: "myteam.cloudflareaccess.com", aud: "ab12"))
        let c = try XCTUnwrap(URLComponents(url: a.url, resolvingAgainstBaseURL: false))
        XCTAssertEqual(c.host, "dash.example.com")
        XCTAssertEqual(c.path, "/cdn-cgi/access/cli")
        let q = Dictionary(uniqueKeysWithValues: (c.queryItems ?? []).map { ($0.name, $0.value ?? "") })
        XCTAssertEqual(q["token"], a.pub)
        XCTAssertEqual(q["aud"], "ab12")
        XCTAssertEqual(q["redirect_url"], "https://dash.example.com/?token=\(a.pub.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-._~")))!)&aud=ab12")
        XCTAssertEqual(q["send_org_token"], "true")
        XCTAssertEqual(q["edge_token_transfer"], "true")
        XCTAssertEqual(q["close_interstitial"], "true")
        XCTAssertEqual(JWT.b64url(Substring(a.pub))?.count, 32)
    }

    func testBoardAddress() {
        let h = Hive(name: "H2", host: "dash.example.com")
        XCTAssertEqual(Opened(hive: h, thread: "wb-20261212-a1b2c3", sid: "board", fresh: true).url.absoluteString,
                       "https://dash.example.com/?wb=board&new=1#comms/wb-20261212-a1b2c3")
        XCTAssertEqual(Opened(hive: h, thread: "12121200abcd", sid: "s.1-x", fresh: false).url.absoluteString,
                       "https://dash.example.com/?wb=s.1-x#comms/12121200abcd")
    }

    func testTypedHost() {
        XCTAssertEqual(Hive.host(from: " H4.example.com "), "h4.example.com")
        XCTAssertEqual(Hive.host(from: "https://h4.example.com/#comms"), "h4.example.com")
        XCTAssertNil(Hive.host(from: "http://h4.example.com"))
        XCTAssertNil(Hive.host(from: "localhost"))
        XCTAssertNil(Hive.host(from: ""))
    }

    func testSetUpLink() {
        let hs = Hive.fromLink(URL(string: "hiveboard://add?H2=dash.example.com&H4=https://H4.example.com/%23comms&bad=http://x.example.com&H2b=dash.example.com&=h6.example.com")!)
        XCTAssertEqual(hs.map(\.name), ["H2", "H4", "h6.example.com"])
        XCTAssertEqual(hs.map(\.host), ["dash.example.com", "h4.example.com", "h6.example.com"])
        XCTAssertEqual(Hive.fromLink(URL(string: "hiveboard://other?H2=dash.example.com")!), [])
        XCTAssertEqual(Hive.fromLink(URL(string: "https://add?H2=dash.example.com")!), [])
    }

    func testSheetListDecodes() throws {
        let j = #"{"sheets":[{"thread":"t1","sid":"board","title":"Plan","at":"2026-12-12T20:05:11-05:00","made":"2026-12-12T19:00:00","by":"person","sends":2,"name":"Plan thread"},{"thread":"t2","sid":"s","title":"","at":"2026-12-13T01:25:13"}]}"#
        struct L: Decodable { let sheets: [Sheet] }
        let l = try JSONDecoder().decode(L.self, from: Data(j.utf8))
        XCTAssertEqual(l.sheets.count, 2)
        XCTAssertEqual(l.sheets[0].title, "Plan")
        XCTAssertNotNil(l.sheets[0].date)
        XCTAssertNotNil(l.sheets[1].date)
        XCTAssertNil(l.sheets[1].by)
    }

    func testDates() {
        XCTAssertEqual(Sheet.parse("2026-12-13T01:00:00Z"), Date(timeIntervalSince1970: 1_797_123_600))
        XCTAssertEqual(Sheet.parse("2026-12-13T01:00:00.250Z")?.timeIntervalSince1970, 1_797_123_600.25)
        XCTAssertNil(Sheet.parse("yesterday"))
    }
}

/// What the Pencil sends the page.
final class PencilTests: XCTestCase {
    func testMapping() {
        XCTAssertEqual(PencilAction.from(.switchEraser), .eraser)
        XCTAssertEqual(PencilAction.from(.switchPrevious), .previous)
        XCTAssertEqual(PencilAction.from(.showColorPalette), .palette)
        XCTAssertEqual(PencilAction.from(.showInkAttributes), .palette)
        XCTAssertEqual(PencilAction.from(.showContextualPalette), .palette)
        XCTAssertEqual(PencilAction.from(.ignore), .ignore)
        XCTAssertEqual(PencilAction.from(.runSystemShortcut), .ignore)
    }

    func testScripts() {
        XCTAssertEqual(PencilAction.eraser.script(squeeze: false, at: CGPoint(x: 3, y: 4)), #"window.wbPencil && window.wbPencil.tap("eraser")"#)
        XCTAssertEqual(PencilAction.palette.script(squeeze: true, at: CGPoint(x: 10.26, y: 300)),
                       #"window.wbPencil && window.wbPencil.squeeze("palette", 10.3, 300.0)"#)
        XCTAssertEqual(PencilAction.palette.script(squeeze: true, at: nil), #"window.wbPencil && window.wbPencil.squeeze("palette")"#)
    }

    func testSqueezeHold() {
        var h = SqueezeHold()
        h.start(.eraser, at: 10)
        XCTAssertFalse(h.end(at: 10.2), "a quick squeeze leaves the eraser on")
        h.start(.eraser, at: 20)
        XCTAssertTrue(h.end(at: 21), "a held squeeze puts the pen back on release")
        XCTAssertFalse(h.end(at: 22), "a second end without a start does nothing")
        h.start(.previous, at: 30)
        XCTAssertTrue(h.end(at: 31))
        h.start(.palette, at: 40)
        XCTAssertFalse(h.end(at: 45), "a held palette squeeze leaves the palette open")
    }

    func testKeychainRoundTrip() throws {
        let host = "test.invalid"
        // An unsigned simulator host has no keychain entitlement (-34018); a signed one must pass.
        let probe: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "probe",
                                    kSecAttrAccount as String: "probe", kSecValueData as String: Data([1])]
        let st = SecItemAdd(probe as CFDictionary, nil)
        SecItemDelete(probe as CFDictionary)
        if st == errSecMissingEntitlement { throw XCTSkip("this test host has no keychain") }
        Keychain.remove(host)
        XCTAssertNil(Keychain.load(host))
        Keychain.save(SavedToken(token: "a.b.c", exp: 4102444800), for: host)
        XCTAssertEqual(Keychain.load(host)?.token, "a.b.c")
        Keychain.save(SavedToken(token: "d.e.f", exp: 4102444800), for: host)
        XCTAssertEqual(Keychain.load(host)?.token, "d.e.f")
        Keychain.remove(host)
        XCTAssertNil(Keychain.load(host))
    }
}
