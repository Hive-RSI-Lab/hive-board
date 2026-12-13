import AuthenticationServices
import Foundation
import UIKit

/// Signing in to a Hive behind a Cloudflare Access gate, the way `cloudflared access login` does it (and the desktop
/// Hive app's gate.js). Google refuses sign-in inside an app's web view, so the person signs in on a Safari sheet
/// (ASWebAuthenticationSession), and the token comes back to the app sealed to a key the app made for this one sign-in:
///   1. probe: ask the edge which Access app guards the address; check that answer's signature with the team's keys.
///   2. signIn: open HOST/cdn-cgi/access/cli on the sheet, and wait at Cloudflare's transfer store for the sealed token.
///   3. check the token (signed by the team, for this app, not run out). The caller keeps it in the Keychain.
/// The token is never logged or written anywhere else.
struct GateInfo: Codable, Equatable {
    let team: String
    let aud: String
}

struct GateError: Error, LocalizedError {
    let why: String
    var errorDescription: String? { why }
}

/// Answers redirects instead of following them, and never stores or sends cookies of its own.
final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

enum Net {
    static func session(timeout: TimeInterval) -> URLSession {
        let c = URLSessionConfiguration.ephemeral
        c.httpShouldSetCookies = false
        c.httpCookieAcceptPolicy = .never
        c.urlCache = nil
        c.timeoutIntervalForRequest = timeout
        c.waitsForConnectivity = false
        return URLSession(configuration: c, delegate: NoRedirect(), delegateQueue: nil)
    }

    static let quick = session(timeout: 15)
    static let long = session(timeout: 75)   // the transfer store holds each question up to a minute

    /// RFC 3986 unreserved characters only: '&', '=', '?' and '/' inside a value are escaped (URLComponents leaves them).
    static func query(_ items: [(String, String)]) -> String {
        var ok = CharacterSet.alphanumerics
        ok.insert(charactersIn: "-._~")
        return items.map { k, v in
            "\(k)=\(v.addingPercentEncoding(withAllowedCharacters: ok) ?? "")"
        }.joined(separator: "&")
    }
}

enum Gate {
    static var store = URL(string: "https://login.cloudflareaccess.org/")!

    static func teamOk(_ d: String) -> Bool {
        d.range(of: #"^[a-z0-9-]{1,63}\.cloudflareaccess\.com$"#, options: .regularExpression) != nil
    }

    /// The team's sign-in domain from the edge's answer: a bare host, lowercase, or "" if it isn't one.
    static func teamOf(_ authDomain: String) -> String {
        let s = authDomain.lowercased().hasPrefix("http") ? authDomain : "https://" + authDomain
        return URL(string: s)?.host?.lowercased() ?? ""
    }

    static func teamKeys(_ team: String) async throws -> [[String: Any]] {
        var r = URLRequest(url: URL(string: "https://\(team)/cdn-cgi/access/certs")!)
        r.setValue("application/json", forHTTPHeaderField: "accept")
        let (d, resp) = try await Net.quick.data(for: r)
        guard (resp as? HTTPURLResponse)?.statusCode == 200 else {
            throw GateError(why: "The sign-in gate's keys didn't come (HTTP \((resp as? HTTPURLResponse)?.statusCode ?? 0)).")
        }
        guard let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any], let keys = o["keys"] as? [[String: Any]] else {
            throw GateError(why: "The sign-in gate's keys came in a form the app doesn't know.")
        }
        return keys
    }

    /// Which gate guards origin: a GateInfo when an Access app does, nil when none answers (a Hive without a gate).
    /// Throws, with words for the person, when one answers but its answer doesn't check out.
    static func probe(_ origin: URL) async throws -> GateInfo? {
        guard origin.scheme == "https", let host = origin.host?.lowercased() else { return nil }
        var r = URLRequest(url: URL(string: "https://\(host)/")!)
        r.httpMethod = "HEAD"
        r.setValue("true", forHTTPHeaderField: "cf-access-metadata-request")
        let resp: URLResponse
        do { (_, resp) = try await Net.quick.data(for: r) } catch { throw GateError(why: "\(host) didn't answer. Check the iPad is online.") }
        guard let meta = (resp as? HTTPURLResponse)?.value(forHTTPHeaderField: "cf-access-metadata"), !meta.isEmpty else { return nil }
        let team = teamOf(JWT.part(meta, 1)?["auth_domain"] as? String ?? "")
        guard teamOk(team) else {
            throw GateError(why: "It is behind a sign-in gate at \(team.isEmpty ? "an address it did not give" : team), which isn't Cloudflare Access, so the app sent it nothing.")
        }
        let m: [String: Any]
        do { m = try JWT.verify(meta, keys: try await teamKeys(team)) } catch {
            throw GateError(why: "Its sign-in gate's answer didn't check out (\(error.localizedDescription)), so the app sent it nothing.")
        }
        guard (m["hostname"] as? String)?.lowercased() == host, m["type"] as? String == "match",
              let aud = m["aud"] as? String, aud.range(of: #"^[a-f0-9]{16,128}$"#, options: .regularExpression) != nil else {
            throw GateError(why: "Its sign-in gate answered for another address, so the app sent it nothing.")
        }
        return GateInfo(team: team, aud: aud)
    }

    struct Ask {
        let url: URL
        let pub: String
        let keys: NaCl.KeyPair
    }

    /// The address the person opens to sign in, and the key the token comes back sealed to.
    static func ask(_ origin: URL, _ gate: GateInfo) -> Ask {
        let kp = NaCl.keyPair()
        let pub = JWT.b64urlEncode(kp.publicKey)
        let o = "https://\(origin.host!.lowercased())"
        let back = o + "/?" + Net.query([("token", pub), ("aud", gate.aud)])
        let q = Net.query([("token", pub), ("aud", gate.aud), ("redirect_url", back),
                           ("send_org_token", "true"), ("edge_token_transfer", "true"), ("close_interstitial", "true")])
        return Ask(url: URL(string: o + "/cdn-cgi/access/cli?" + q)!, pub: pub, keys: kp)
    }

    /// Waits at the transfer store for the person's sign-in (begun at a.url) and returns the checked token, or nil when
    /// the task is cancelled. Throws with words for the person when the wait runs out or what comes back doesn't check out.
    static func wait(_ gate: GateInfo, _ a: Ask, minutes: Double = 15) async throws -> SavedToken? {
        let until = Date().addingTimeInterval(minutes * 60)
        var body = "", sender = "", errors = 0
        while !Task.isCancelled && Date() < until {
            var r = URLRequest(url: store.appendingPathComponent("transfer").appendingPathComponent(a.pub))
            r.setValue("*/*", forHTTPHeaderField: "accept")
            let d: Data, resp: URLResponse
            do { (d, resp) = try await Net.long.data(for: r) } catch {
                if Task.isCancelled { return nil }
                try? await Task.sleep(nanoseconds: 3_000_000_000)
                continue
            }
            if Task.isCancelled { return nil }
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            if code == 200 {
                body = String(decoding: d, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                sender = (resp as? HTTPURLResponse)?.value(forHTTPHeaderField: "service-public-key") ?? ""
                break
            }
            if code >= 500 { errors += 1 }
            if errors >= 5 { throw GateError(why: "Cloudflare's sign-in service kept answering with an error (HTTP \(code)). Try again in a while.") }
            try? await Task.sleep(nanoseconds: 2_000_000_000)
        }
        if Task.isCancelled { return nil }
        guard !body.isEmpty else { throw GateError(why: "No sign-in came back in time. Try again, and sign in on the page that opens.") }
        guard let sealed = Data(base64Encoded: body), let them = JWT.b64url(Substring(sender)), sealed.count > 24 + 16, them.count == 32,
              let opened = NaCl.boxOpen(sealed: sealed.subdata(in: 24..<sealed.count), nonce: sealed.subdata(in: 0..<24), sender: them, secret: a.keys.secret) else {
            throw GateError(why: "What came back from the sign-in wasn't sealed for this app, so it wasn't used.")
        }
        guard let o = try? JSONSerialization.jsonObject(with: opened) as? [String: Any], let tok = o["app_token"] as? String,
              tok.range(of: #"^[\w-]+\.[\w-]+\.[\w-]+$"#, options: .regularExpression) != nil else {
            throw GateError(why: "The sign-in came back without a token.")
        }
        return try check(tok, gate, keys: try await teamKeys(gate.team))
    }

    /// A token is used only if the team signed it, for this app, and it has time left.
    static func check(_ tok: String, _ gate: GateInfo, keys: [[String: Any]], now: Double = Date().timeIntervalSince1970) throws -> SavedToken {
        let c: [String: Any]
        do { c = try JWT.verify(tok, keys: keys) } catch { throw GateError(why: "The sign-in's token didn't check out (\(error.localizedDescription)).") }
        let auds = (c["aud"] as? [String]) ?? [(c["aud"] as? String) ?? ""]
        guard auds.contains(gate.aud) else { throw GateError(why: "The sign-in came back for another app.") }
        guard let exp = (c["exp"] as? NSNumber)?.doubleValue, exp > now + SavedToken.minLeft else { throw GateError(why: "The sign-in came back already run out. Try again.") }
        if let iss = c["iss"] as? String, teamOf(iss) != gate.team { throw GateError(why: "The sign-in came back from another team.") }
        return SavedToken(token: tok, exp: exp)
    }
}

/// One sign-in on a Safari sheet. The sheet shares Safari's cookies, so when the person is still signed in to the team
/// (Google, or the gate's own session) the page passes straight through and the sheet closes by itself.
@MainActor
final class SignIn: NSObject, ASWebAuthenticationPresentationContextProviding {
    nonisolated func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        MainActor.assumeIsolated {
            let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            return scenes.flatMap(\.windows).first(where: \.isKeyWindow) ?? scenes.first.map { UIWindow(windowScene: $0) } ?? UIWindow()
        }
    }

    /// The token for origin, or nil if the person closed the sheet before signing in.
    func run(_ origin: URL, _ gate: GateInfo) async throws -> SavedToken? {
        let a = Gate.ask(origin, gate)
        let waiter = Task { try await Gate.wait(gate, a) }
        // The callback scheme never fires: the token comes through the transfer store, and the sheet is closed from here.
        // When the person closes it, wait a few seconds more, as the token may be on its way.
        let w = ASWebAuthenticationSession(url: a.url, callbackURLScheme: "hiveboard-never") { _, _ in
            Task { try? await Task.sleep(nanoseconds: 8_000_000_000); waiter.cancel() }
        }
        w.presentationContextProvider = self
        w.prefersEphemeralWebBrowserSession = false
        guard w.start() else { waiter.cancel(); throw GateError(why: "The sign-in sheet didn't open.") }
        defer { w.cancel() }
        return try await withTaskCancellationHandler { try await waiter.value } onCancel: { waiter.cancel() }
    }
}
