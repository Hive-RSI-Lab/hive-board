import Foundation
import SwiftUI
import WebKit

/// A Hive is one dash, reached at its https address.
struct Hive: Codable, Identifiable, Hashable {
    var name: String
    var host: String   // "dash.example.com"
    var id: String { host }
    var origin: URL { URL(string: "https://\(host)")! }

    /// The Hives in a set-up link, in order: hiveboard://add?H2=dash.example.com&H4=h4.example.com
    /// (each query item is a name and its address). Anything that isn't a good https host is left out.
    static func fromLink(_ url: URL) -> [Hive] {
        guard url.scheme?.lowercased() == "hiveboard", url.host?.lowercased() == "add",
              let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems else { return [] }
        var out: [Hive] = []
        for i in items {
            let n = i.name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let h = host(from: i.value ?? ""), !out.contains(where: { $0.host == h }) else { continue }
            out.append(Hive(name: n.isEmpty ? h : String(n.prefix(24)), host: h))
        }
        return out
    }

    /// A bare host from what the person typed ("h4.example.com", "https://h4.example.com/x"), or nil.
    static func host(from typed: String) -> String? {
        var s = typed.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !s.contains("://") { s = "https://" + s }
        guard let u = URL(string: s), u.scheme == "https", let h = u.host, h.contains("."),
              h.range(of: #"^[a-z0-9.-]{1,253}$"#, options: .regularExpression) != nil else { return nil }
        return h
    }
}

/// One whiteboard, as /api/sheets lists it.
struct Sheet: Decodable, Identifiable, Hashable {
    let thread: String
    let sid: String
    let title: String
    let at: String
    let made: String?
    let by: String?
    let sends: Int?
    let name: String?
    var hive = ""

    var id: String { "\(hive)|\(thread)|\(sid)" }
    var date: Date? { Sheet.parse(at) }

    enum CodingKeys: String, CodingKey { case thread, sid, title, at, made, by, sends, name }

    // Made once: a formatter is slow to make, and the list sorts on every redraw.
    private static let isoFrac: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter(); f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]; return f
    }()
    private static let iso = ISO8601DateFormatter()
    private static let local: DateFormatter = {
        let g = DateFormatter(); g.locale = Locale(identifier: "en_US_POSIX"); g.dateFormat = "yyyy-MM-dd'T'HH:mm:ss"; return g
    }()

    static func parse(_ s: String) -> Date? {
        if let d = isoFrac.date(from: s) ?? iso.date(from: s) { return d }
        // The board writes local times without a zone (2026-12-13T01:25:13): read them as this iPad's time.
        return local.date(from: String(s.prefix(19)))
    }
}

/// What the list knows about one Hive right now.
enum HiveState: Equatable {
    case idle, loading, signIn(String?), old, failed(String), loaded
}

/// Where the board view goes: one sheet on one Hive.
struct Opened: Identifiable, Equatable {
    let hive: Hive
    let thread: String
    let sid: String
    let fresh: Bool
    var id: String { "\(hive.host)|\(thread)|\(sid)" }

    var url: URL {
        var c = URLComponents()
        c.scheme = "https"
        c.host = hive.host
        c.path = "/"
        c.percentEncodedQuery = Net.query([("wb", sid)] + (fresh ? [("new", "1")] : []))
        c.percentEncodedFragment = "comms/" + (thread.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-._~:"))) ?? thread)
        return c.url!
    }
}

@MainActor
final class AppModel: ObservableObject {
    @Published var hives: [Hive] { didSet { saveHives() } }
    @Published var state: [String: HiveState] = [:]
    @Published var sheets: [String: [Sheet]] = [:]
    @Published var opened: Opened?
    @Published var signingIn: String?

    private var gates: [String: GateInfo] = [:]
    private let sheetSignIn = SignIn()
    private var reSignIns: [String: [Date]] = [:]

    init() {
        if let d = UserDefaults.standard.data(forKey: "hives"), let h = try? JSONDecoder().decode([Hive].self, from: d) {
            hives = h
        } else {
            hives = []   // none built in: the person adds theirs once (typed, or a hiveboard://add link)
        }
        if let d = UserDefaults.standard.data(forKey: "gates"), let g = try? JSONDecoder().decode([String: GateInfo].self, from: d) {
            gates = g
        }
    }

    private func saveHives() {
        if let d = try? JSONEncoder().encode(hives) { UserDefaults.standard.set(d, forKey: "hives") }
    }

    private func saveGates() {
        if let d = try? JSONEncoder().encode(gates) { UserDefaults.standard.set(d, forKey: "gates") }
    }

    /// Every Hive's whiteboards, newest first.
    var all: [Sheet] {
        hives.flatMap { sheets[$0.host] ?? [] }
            .map { ($0, $0.date ?? .distantPast) }   // each date read once, not on every comparison
            .sorted { $0.1 > $1.1 }
            .map(\.0)
    }

    func hive(_ host: String) -> Hive? { hives.first { $0.host == host } }

    func refreshAll() async {
        await withTaskGroup(of: Void.self) { g in
            for h in hives { g.addTask { await self.refresh(h) } }
        }
    }

    /// The token to send to h, or "" for a Hive with no gate; nil when a sign-in is needed first.
    private func token(_ h: Hive) async throws -> String? {
        if gates[h.host] == nil {
            guard let g = try await Gate.probe(h.origin) else { return "" }
            gates[h.host] = g
            saveGates()
        }
        guard let t = Keychain.load(h.host), t.fresh else { return nil }
        return t.token
    }

    func refresh(_ h: Hive) async {
        if case .loaded = state[h.host] {} else { state[h.host] = .loading }
        do {
            guard let tok = try await token(h) else { state[h.host] = .signIn(nil); return }
            var r = URLRequest(url: h.origin.appendingPathComponent("api/sheets"))
            r.setValue("application/json", forHTTPHeaderField: "accept")
            if !tok.isEmpty { r.setValue("CF_Authorization=\(tok)", forHTTPHeaderField: "Cookie") }
            let (d, resp) = try await Net.quick.data(for: r)
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            let loc = ((resp as? HTTPURLResponse)?.value(forHTTPHeaderField: "location") ?? "").lowercased()
            switch code {
            case 200:
                struct List: Decodable { let sheets: [Sheet] }
                guard let l = try? JSONDecoder().decode(List.self, from: d) else {
                    // A gate's sign-in page answers 200 too; a dash answers JSON.
                    state[h.host] = .signIn(nil); return
                }
                sheets[h.host] = l.sheets.map { var s = $0; s.hive = h.host; return s }
                state[h.host] = .loaded
            case 404:
                state[h.host] = .old
            case 300..<400 where !(loc.contains("cloudflareaccess.com") || loc.contains("/cdn-cgi/access/")):
                state[h.host] = .failed("\(h.name) sent the app somewhere else (HTTP \(code)).")
            case 300..<400, 401, 403:
                Keychain.remove(h.host)
                state[h.host] = .signIn(nil)
            default:
                state[h.host] = .failed("\(h.name) answered HTTP \(code).")
            }
        } catch {
            state[h.host] = .failed(error.localizedDescription)
        }
    }

    /// Signs in to h on a Safari sheet; true when a token came back.
    @discardableResult
    func signIn(_ h: Hive) async -> Bool {
        guard signingIn == nil else { return false }
        signingIn = h.host
        defer { signingIn = nil }
        do {
            gates[h.host] = nil   // ask the edge again: an Access app can be replaced
            guard let g = try await Gate.probe(h.origin) else { await refresh(h); return true }
            gates[h.host] = g
            saveGates()
            guard let t = try await sheetSignIn.run(h.origin, g) else { state[h.host] = .signIn(nil); return false }
            Keychain.save(t, for: h.host)
            await refresh(h)
            return true
        } catch {
            state[h.host] = .signIn(error.localizedDescription)
            return false
        }
    }

    /// Puts h's token in the web view's cookie store (host-only, Secure, HttpOnly, until it runs out). False if none.
    func prepareCookie(_ h: Hive) async -> Bool {
        let store = WKWebsiteDataStore.default().httpCookieStore
        guard let t = Keychain.load(h.host), t.fresh else { return await ungated(h) }
        var p: [HTTPCookiePropertyKey: Any] = [
            .name: "CF_Authorization", .value: t.token, .domain: h.host, .path: "/", .secure: "TRUE",
            .expires: Date(timeIntervalSince1970: t.exp),
        ]
        p[HTTPCookiePropertyKey("HttpOnly")] = "TRUE"
        p[.sameSitePolicy] = HTTPCookieStringPolicy.sameSiteLax
        guard let c = HTTPCookie(properties: p) else { return false }
        await store.setCookie(c)
        return true
    }

    /// True only when the edge answered and no gate guards h (then the page needs no cookie).
    private func ungated(_ h: Hive) async -> Bool {
        if gates[h.host] != nil { return false }
        do { return try await Gate.probe(h.origin) == nil } catch { return false }
    }

    func open(_ s: Sheet) {
        guard let h = hive(s.hive) else { return }
        Task { await openChecked(Opened(hive: h, thread: s.thread, sid: s.sid, fresh: false)) }
    }

    func newBoard(on h: Hive) {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyyMMdd"
        let rand = (0..<3).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined()
        Task { await openChecked(Opened(hive: h, thread: "wb-\(f.string(from: Date()))-\(rand)", sid: "board", fresh: true)) }
    }

    private func openChecked(_ o: Opened) async {
        if await prepareCookie(o.hive) { opened = o; return }
        if await signIn(o.hive), await prepareCookie(o.hive) { opened = o }
    }

    /// The board's page went to the gate's sign-in: the token ran out while the sheet was open.
    func boardNeedsSignIn(_ o: Opened) {
        Keychain.remove(o.hive.host)
        opened = nil
        // A gate that keeps refusing a fresh token (a clock far off, a changed app) would loop sheet, board, sheet: stop at two.
        let now = Date()
        reSignIns[o.hive.host] = (reSignIns[o.hive.host] ?? []).filter { now.timeIntervalSince($0) < 120 } + [now]
        if reSignIns[o.hive.host]!.count > 2 {
            reSignIns[o.hive.host] = nil
            state[o.hive.host] = .signIn("\(o.hive.name) keeps asking to sign in again. Check the iPad's date and time, then sign in.")
            return
        }
        Task {
            try? await Task.sleep(nanoseconds: 700_000_000)   // let the board close before the sign-in sheet opens
            if await signIn(o.hive), await prepareCookie(o.hive) { opened = o }
        }
    }

    func signOut(_ h: Hive) async {
        Keychain.remove(h.host)
        let store = WKWebsiteDataStore.default().httpCookieStore
        for c in await store.allCookies() where c.domain == h.host || c.domain == "." + h.host {
            await store.deleteCookie(c)
        }
        sheets[h.host] = nil
        state[h.host] = .signIn(nil)
    }

    func add(name: String, typed: String) -> String? {
        guard let host = Hive.host(from: typed) else { return "That isn't a web address (for example h4.example.com)." }
        guard !hives.contains(where: { $0.host == host }) else { return "That Hive is already in the list." }
        let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let h = Hive(name: n.isEmpty ? host : String(n.prefix(24)), host: host)
        hives.append(h)
        Task { await refresh(h) }
        return nil
    }

    /// Adds the Hives from a set-up link that aren't in the list yet; returns how many were new.
    @discardableResult
    func add(_ new: [Hive]) -> Int {
        let fresh = new.filter { n in !hives.contains { $0.host == n.host } }
        hives.append(contentsOf: fresh)
        for h in fresh { Task { await refresh(h) } }
        return fresh.count
    }

    func remove(_ h: Hive) {
        Task { await signOut(h) }
        hives.removeAll { $0.host == h.host }
        sheets[h.host] = nil
        state[h.host] = nil
        gates[h.host] = nil
        saveGates()
    }
}
