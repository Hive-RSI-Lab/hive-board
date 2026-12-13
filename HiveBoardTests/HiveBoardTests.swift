import CryptoKit
import Security
import SwiftUI
import UIKit
import WebKit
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

/// The hidden ink-latency readout: the numbers, and the bridge from a page on the simulator back to the meter.
final class LatencyTests: XCTestCase {
    func testStats() throws {
        XCTAssertNil(LatencyStats([]))
        let one = try XCTUnwrap(LatencyStats([7]))
        XCTAssertEqual(one.median, 7); XCTAssertEqual(one.p95, 7)
        let s = try XCTUnwrap(LatencyStats((1...100).map(Double.init).shuffled()))
        XCTAssertEqual(s.median, 50.5)
        XCTAssertEqual(s.p95, 95)
        XCTAssertEqual(s.count, 100)
        XCTAssertEqual(LatencyStats([4, 1, 3])?.median, 3)
    }

    func testMeterKeepsOnlyGoodTimes() {
        let m = LatencyMeter()
        m.add(["type": "latency", "down": [3, -1, "x", 2500, Double.nan, 5.5], "frame": "no"])
        XCTAssertEqual(m.down, [3, 5.5])
        XCTAssertEqual(m.frame, [])
        m.add(["frame": Array(repeating: 1.0, count: 900)])
        XCTAssertEqual(m.frame.count, 200, "at most 200 per message")
        for _ in 0..<5 { m.add(["frame": Array(repeating: 2.0, count: 200)]) }
        XCTAssertEqual(m.frame.count, LatencyMeter.keep)
        m.reset()
        XCTAssertNil(m.downStats)
    }

    /// A page on the simulator gets the app's timing script, is sent pen events, and the real board's handler reads
    /// the numbers it posts back into the meter. A page from another host is not listened to.
    @MainActor
    func testBridgeReadsANumberBack() throws {
        let meter = LatencyMeter()
        let hive = Hive(name: "T", host: "board.test")
        var phase = BoardView.Phase.open
        let web = BoardWeb(opened: Opened(hive: hive, thread: "t", sid: "board", fresh: false),
                           phase: Binding(get: { phase }, set: { phase = $0 }), close: {}, needsSignIn: {}, meter: meter)
        let coord = web.makeCoordinator()
        let cfg = WKWebViewConfiguration()
        cfg.userContentController.add(WeakHandler(coord), name: "hiveBoard")
        cfg.userContentController.addUserScript(LatencyProbe.userScript)
        let w = WKWebView(frame: CGRect(x: 0, y: 0, width: 320, height: 320), configuration: cfg)
        // in a window, so the page gets animation frames
        let win = UIWindow(frame: UIScreen.main.bounds)
        win.rootViewController = UIViewController()
        win.rootViewController?.view.addSubview(w)
        win.makeKeyAndVisible()
        defer { w.removeFromSuperview(); win.isHidden = true }

        let page = """
        <!doctype html><body style="margin:0"><canvas id=c width=300 height=300></canvas><script>
        const g = document.getElementById('c').getContext('2d');
        const pe = (t, x, b) => new PointerEvent(t, { pointerType: 'pen', pointerId: 2, clientX: x, clientY: x, buttons: b, bubbles: true });
        let i = 0;
        const step = () => {
          const x = 10 + i * 4;
          const c = document.getElementById('c');
          c.dispatchEvent(pe(i === 0 ? 'pointerdown' : 'pointermove', x, 1));
          g.fillRect(x, x, 3, 3);
          if (++i < 30) requestAnimationFrame(step); else c.dispatchEvent(pe('pointerup', x, 0));
        };
        requestAnimationFrame(step);
        </script></body>
        """
        w.loadHTMLString(page, baseURL: URL(string: "https://board.test/")!)

        let got = expectation(description: "a latency number comes back")
        let until = Date().addingTimeInterval(20)
        func poll() {
            if meter.downStats != nil && meter.frameStats != nil { got.fulfill(); return }
            if Date() > until { return }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.1, execute: poll)
        }
        poll()
        wait(for: [got], timeout: 25)

        let d = try XCTUnwrap(meter.downStats), f = try XCTUnwrap(meter.frameStats)
        print("ink latency on the simulator: pen-down→paint \(d.text) (n=\(d.count)), event→frame \(f.text) (n=\(f.count))")
        XCTAssertEqual(d.count, 1, "one pen-down")
        XCTAssertGreaterThan(f.count, 5)
        XCTAssertTrue(d.median >= 0 && d.median < 2000)
        XCTAssertTrue(f.p95 >= f.median)

        // the same page from another host: the handler drops it
        let other = LatencyMeter()
        let web2 = BoardWeb(opened: Opened(hive: Hive(name: "U", host: "elsewhere.test"), thread: "t", sid: "board", fresh: false),
                            phase: Binding(get: { phase }, set: { phase = $0 }), close: {}, needsSignIn: {}, meter: other)
        let coord2 = web2.makeCoordinator()
        cfg.userContentController.removeScriptMessageHandler(forName: "hiveBoard")
        cfg.userContentController.add(WeakHandler(coord2), name: "hiveBoard")
        let w2 = WKWebView(frame: CGRect(x: 0, y: 0, width: 320, height: 320), configuration: cfg)
        win.rootViewController?.view.addSubview(w2)
        defer { w2.removeFromSuperview() }
        w2.loadHTMLString(page, baseURL: URL(string: "https://board.test/")!)
        let quiet = expectation(description: "two seconds pass")
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { quiet.fulfill() }
        wait(for: [quiet], timeout: 5)
        XCTAssertNil(other.downStats)
        XCTAssertNil(other.frameStats)
    }
}

/// The native live-stroke layer: what it sends, what it accepts from the page, and a stroke through the bridge.
final class NativeInkTests: XCTestCase {
    func testStrokeScriptHasOnlyNumbers() {
        var s = InkStroke()
        s.add(InkPoint(x: 10, y: 20, p: 0.5, t: 5))
        s.add(InkPoint(x: 10, y: 20, p: 0.6, t: 6))                 // the same place again: dropped
        s.add(InkPoint(x: .nan, y: 1, p: 0.5, t: 4))                // not finite: dropped
        s.add(InkPoint(x: 12.25, y: 21, p: 1.7, t: 2))             // pressure held to 1, time never goes back
        XCTAssertEqual(s.points.count, 2)
        XCTAssertEqual(s.json, "[[10.00,20.00,0.500,5.0],[12.25,21.00,1.000,5.0]]")
        XCTAssertTrue(s.script.hasPrefix("window.wbPencil && window.wbPencil.stroke ? window.wbPencil.stroke([[10.00,"))
        let allowed = Set("window.wbPencil&&.stroke?():false[],0123456789 -")
        XCTAssertTrue(s.script.allSatisfy { allowed.contains($0) }, s.script)
    }

    func testStrokeStopsAtTheCap() {
        var s = InkStroke()
        for i in 0..<(NativeInk.maxPoints + 50) { s.add(InkPoint(x: Double(i), y: 0, p: 0.5, t: Double(i))) }
        XCTAssertEqual(s.points.count, NativeInk.maxPoints)
    }

    func testLiftCarriesItsTime() {
        var s = InkStroke()
        s.add(InkPoint(x: 10, y: 20, p: 0.5, t: 0))
        s.add(InkPoint(x: 30, y: 20, p: 0.6, t: 40))
        s.add(InkPoint(x: 30, y: 20, p: 0.7, t: 300))   // held still: the same place, dropped
        s.lift(at: 900)
        XCTAssertEqual(s.points.count, 3)
        XCTAssertEqual(s.points.last, InkPoint(x: 30, y: 20, p: 0.6, t: 900), "the last place again, at the lift")
        s.lift(at: 900)
        s.lift(at: .nan)
        XCTAssertEqual(s.points.count, 3, "a lift no later than the last point adds nothing")

        let o = InkOverlay(frame: CGRect(x: 0, y: 0, width: 100, height: 100))
        o.begin(InkTool(), at: InkPoint(x: 1, y: 2, p: 0.5, t: 0), time: 50)
        o.move([(CGPoint(x: 20, y: 2), 0.5, 50.02)], predicted: [])
        let e = o.end(at: 50.75)
        XCTAssertEqual(e?.points.count, 3)
        XCTAssertEqual(e?.points[1].t ?? 0, 20, accuracy: 0.01)
        XCTAssertEqual(e?.points.last?.t ?? 0, 750, accuracy: 0.01)
    }

    func testToolMessage() {
        let t = InkTool(["type": "tool", "pen": true, "color": "#1a2B3c", "width": 3.5, "alpha": 0.4,
                         "area": [0, 50, 800, 1000], "holes": [[0, 50, 800, 110], ["x"], [5, 5, 1, 1]] as [Any]])
        XCTAssertTrue(t.pen)
        XCTAssertEqual(t.width, 3.5)
        XCTAssertEqual(t.alpha, 0.4, accuracy: 1e-9)
        XCTAssertEqual(t.holes.count, 1, "only good rectangles")
        XCTAssertTrue(t.takes(CGPoint(x: 400, y: 500)))
        XCTAssertFalse(t.takes(CGPoint(x: 400, y: 80)), "on a toolbar")
        XCTAssertFalse(t.takes(CGPoint(x: 400, y: 20)), "off the sheet")
        var r: CGFloat = 0, g: CGFloat = 0, b: CGFloat = 0, a: CGFloat = 0
        t.color.getRed(&r, green: &g, blue: &b, alpha: &a)
        XCTAssertEqual(Int((r * 255).rounded()), 0x1a)
        XCTAssertEqual(Int((b * 255).rounded()), 0x3c)
        XCTAssertNotNil(InkTool.hex("#abc"))
        XCTAssertNil(InkTool.hex("red"))
        XCTAssertNil(InkTool.hex("#12345g"))
        // no area, or pen not a Bool: the layer stays off
        XCTAssertFalse(InkTool(["pen": true]).takes(CGPoint(x: 1, y: 1)))
        XCTAssertFalse(InkTool(["pen": "yes", "area": [0, 0, 10, 10]]).takes(CGPoint(x: 1, y: 1)))
        XCTAssertFalse(InkTool(["pen": true, "area": [0, 0, Double.infinity, 10]]).takes(CGPoint(x: 1, y: 1)))
    }

    /// A page that says the pen is on, a stroke drawn through the overlay, and the page saving one stroke with those points.
    func testStrokeReachesThePage() throws {
        let hive = Hive(name: "T", host: "board.test")
        var phase = BoardView.Phase.open
        let web = BoardWeb(opened: Opened(hive: hive, thread: "t", sid: "board", fresh: false),
                           phase: Binding(get: { phase }, set: { phase = $0 }), close: {}, needsSignIn: {}, nativeInk: true)
        let coord = web.makeCoordinator()
        let cfg = WKWebViewConfiguration()
        cfg.userContentController.add(WeakHandler(coord), name: "hiveBoard")
        cfg.userContentController.addUserScript(NativeInk.userScript)
        let w = WKWebView(frame: CGRect(x: 0, y: 0, width: 320, height: 320), configuration: cfg)
        coord.web = w
        coord.attachInk(w)
        let win = UIWindow(frame: UIScreen.main.bounds)
        win.rootViewController = UIViewController()
        win.rootViewController?.view.addSubview(w)
        win.makeKeyAndVisible()
        defer { w.removeFromSuperview(); win.isHidden = true }

        let page = """
        <!doctype html><body style="margin:0"><script>
        window.saved = [];
        window.wbPencil = Object.freeze({ stroke: pts => { window.saved.push(pts); return pts.length; } });
        if (window.__hbNativeInk) window.webkit.messageHandlers.hiveBoard.postMessage(
          { type: "tool", pen: true, color: "#224466", width: 2.5, alpha: 1, area: [0, 0, 320, 320], holes: [[0, 0, 320, 40]] });
        </script></body>
        """
        w.loadHTMLString(page, baseURL: URL(string: "https://board.test/")!)
        try waitUntil("the page says the pen is on") { coord.inkTool.pen }
        XCTAssertFalse(coord.inkTool.takes(CGPoint(x: 100, y: 20)), "the page's toolbar stays the page's")
        XCTAssertNotNil(coord.inkOverlay?.superview)
        XCTAssertTrue(coord.inkRecognizer?.view === w)

        // what the recogniser does with a Pencil's touches: begin, coalesced moves with a prediction, lift
        let o = try XCTUnwrap(coord.inkOverlay)
        let t0: TimeInterval = 1000
        o.begin(coord.inkTool, at: InkPoint(x: 50, y: 60, p: 0.3, t: 0), time: t0)
        o.move([(CGPoint(x: 52, y: 61), 0.4, t0 + 0.004), (CGPoint(x: 55.5, y: 63.25), 0.5, t0 + 0.008)],
               predicted: [CGPoint(x: 70, y: 70)])
        XCTAssertEqual(o.predicted.count, 1)
        o.move([(CGPoint(x: 60, y: 66), 0.45, t0 + 0.012)], predicted: [])
        let s = try XCTUnwrap(o.end())
        XCTAssertEqual(s.points.count, 4, "predicted points are drawn, never sent")
        coord.sendStroke(s)
        try waitUntil("the page answers") { coord.inkAnswer != nil }
        XCTAssertEqual(coord.inkAnswer as? Int, 4)
        try waitUntil("the app's line goes once the page has it") { o.stroke.points.isEmpty }

        var back: Any?
        w.evaluateJavaScript("JSON.stringify(window.saved)") { r, _ in back = r }
        try waitUntil("the saved strokes read back") { back != nil }
        let data = try XCTUnwrap((back as? String)?.data(using: .utf8))
        let saved = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [[[Double]]])
        XCTAssertEqual(saved.count, 1, "one stroke")
        let want: [[Double]] = [[50, 60, 0.3, 0], [52, 61, 0.4, 4], [55.5, 63.25, 0.5, 8], [60, 66, 0.45, 12]]
        XCTAssertEqual(saved[0].count, want.count)
        for (a, b) in zip(saved[0], want) {
            XCTAssertEqual(a.count, 4)
            for (x, y) in zip(a, b) { XCTAssertEqual(x, y, accuracy: 0.01) }
        }

        // the same page from another host: its tool message is dropped and the layer stays off
        let web2 = BoardWeb(opened: Opened(hive: Hive(name: "U", host: "elsewhere.test"), thread: "t", sid: "board", fresh: false),
                            phase: Binding(get: { phase }, set: { phase = $0 }), close: {}, needsSignIn: {}, nativeInk: true)
        let coord2 = web2.makeCoordinator()
        cfg.userContentController.removeScriptMessageHandler(forName: "hiveBoard")
        cfg.userContentController.add(WeakHandler(coord2), name: "hiveBoard")
        let w2 = WKWebView(frame: CGRect(x: 0, y: 0, width: 320, height: 320), configuration: cfg)
        win.rootViewController?.view.addSubview(w2)
        defer { w2.removeFromSuperview() }
        w2.loadHTMLString(page, baseURL: URL(string: "https://board.test/")!)
        let quiet = expectation(description: "three seconds pass")
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { quiet.fulfill() }
        wait(for: [quiet], timeout: 5)
        XCTAssertFalse(coord2.inkTool.pen)

        // with the switch off, a tool message changes nothing
        let web3 = BoardWeb(opened: Opened(hive: hive, thread: "t", sid: "board", fresh: false),
                            phase: Binding(get: { phase }, set: { phase = $0 }), close: {}, needsSignIn: {})
        let coord3 = web3.makeCoordinator()
        cfg.userContentController.removeScriptMessageHandler(forName: "hiveBoard")
        cfg.userContentController.add(WeakHandler(coord3), name: "hiveBoard")
        let w3 = WKWebView(frame: CGRect(x: 0, y: 0, width: 320, height: 320), configuration: cfg)
        win.rootViewController?.view.addSubview(w3)
        defer { w3.removeFromSuperview() }
        w3.loadHTMLString(page, baseURL: URL(string: "https://board.test/")!)
        let quiet3 = expectation(description: "three seconds pass")
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { quiet3.fulfill() }
        wait(for: [quiet3], timeout: 5)
        XCTAssertFalse(coord3.inkTool.pen)
    }

    private func waitUntil(_ what: String, _ ok: @escaping () -> Bool) throws {
        let e = expectation(description: what)
        let until = Date().addingTimeInterval(20)
        func poll() {
            if ok() { e.fulfill(); return }
            if Date() > until { return }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.05, execute: poll)
        }
        poll()
        wait(for: [e], timeout: 25)
    }
}
