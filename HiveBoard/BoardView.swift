import SwiftUI
import UIKit
import WebKit

/// One whiteboard, full screen: the dash's own page (its Write view of one sheet) in a web view, with the Pencil's
/// double-tap and squeeze passed to the page as the person's Pencil settings say.
struct BoardView: View {
    let opened: Opened
    @EnvironmentObject var model: AppModel
    @State private var phase: Phase = .loading
    @State private var showBack = false
    @AppStorage(LatencyProbe.key) private var inkLatency = false
    @StateObject private var meter = LatencyMeter()
    @AppStorage(NativeInk.key) private var nativeInk = false

    enum Phase: Equatable { case loading, open, missing, failed(String) }

    var body: some View {
        ZStack(alignment: .topLeading) {
            BoardWeb(opened: opened, phase: $phase, close: close, needsSignIn: { model.boardNeedsSignIn(opened) },
                     meter: inkLatency ? meter : nil, nativeInk: nativeInk)
                .ignoresSafeArea()
            if phase != .open {
                cover
            }
            if showBack || phase == .missing {
                Button(action: close) {
                    Label("Whiteboards", systemImage: "chevron.left")
                        .font(.body.weight(.semibold))
                        .padding(.horizontal, 14).padding(.vertical, 9)
                        .background(.regularMaterial, in: Capsule())
                }
                .padding(.leading, 16).padding(.top, 14)
                .accessibilityIdentifier("board-back")
            }
            if inkLatency && phase == .open {
                LatencyReadout(meter: meter)
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottomTrailing)
                    .padding(16)
            }
        }
        .statusBarHidden()
        .persistentSystemOverlays(.hidden)
        .defersSystemGestures(on: .all)
        .task {
            // The page says "ready" and then "open" within a second or two; a Hive that never does gets a way back.
            try? await Task.sleep(nanoseconds: 15_000_000_000)
            if phase != .open { showBack = true }
        }
    }

    @ViewBuilder private var cover: some View {
        ZStack {
            Color("LaunchBackground").ignoresSafeArea()
            VStack(spacing: 14) {
                switch phase {
                case .missing:
                    Image(systemName: "questionmark.square.dashed").font(.system(size: 44)).foregroundStyle(.secondary)
                    Text("This whiteboard isn't on \(opened.hive.name) any more.").font(.headline)
                case .failed(let why):
                    Image(systemName: "wifi.exclamationmark").font(.system(size: 44)).foregroundStyle(.secondary)
                    Text(why).font(.headline).multilineTextAlignment(.center).padding(.horizontal, 40)
                    Button("Try again") { phase = .loading; NotificationCenter.default.post(name: .boardReload, object: nil) }
                        .buttonStyle(.borderedProminent)
                default:
                    ProgressView().controlSize(.large)
                    Text("Opening on \(opened.hive.name)…").foregroundStyle(.secondary)
                }
            }
        }
        .transition(.opacity)
    }

    private func close() {
        model.opened = nil
        Task { await model.refresh(opened.hive) }
    }
}

extension Notification.Name {
    static let boardReload = Notification.Name("HiveBoardReload")
}

/// What the page's handler sees. WKUserContentController keeps its handlers strongly, so this holds the real one weakly.
final class WeakHandler: NSObject, WKScriptMessageHandler {
    weak var to: WKScriptMessageHandler?
    init(_ to: WKScriptMessageHandler) { self.to = to }
    func userContentController(_ c: WKUserContentController, didReceive m: WKScriptMessage) {
        to?.userContentController(c, didReceive: m)
    }
}

/// The Pencil actions the page knows (window.wbPencil in the dash's js/ink/sheet.js).
enum PencilAction: String {
    case eraser, previous, palette, ignore

    static func from(_ p: UIPencilPreferredAction) -> PencilAction {
        switch p {
        case .switchEraser: return .eraser
        case .switchPrevious: return .previous
        case .showColorPalette, .showInkAttributes, .showContextualPalette: return .palette
        case .ignore, .runSystemShortcut: return .ignore
        @unknown default: return .ignore
        }
    }

    /// The script that hands the action to the page. Only fixed words and numbers go in; nothing the page sent.
    func script(squeeze: Bool, at p: CGPoint?) -> String {
        let pos = p.map { String(format: ", %.1f, %.1f", Double($0.x), Double($0.y)) } ?? ""
        return squeeze
            ? "window.wbPencil && window.wbPencil.squeeze(\"\(rawValue)\"\(pos))"
            : "window.wbPencil && window.wbPencil.tap(\"\(rawValue)\")"
    }
}

/// A squeeze acts the moment it starts. A short squeeze leaves the new tool on; holding it longer than `hold` makes the
/// switch last only while held (hold to erase, let go to write), for the eraser and previous-tool actions.
struct SqueezeHold {
    static let hold: TimeInterval = 0.5
    private(set) var began: TimeInterval?
    private(set) var action: PencilAction = .ignore

    mutating func start(_ a: PencilAction, at t: TimeInterval) { began = t; action = a }

    /// True when the squeeze that just ended should switch the tool back.
    mutating func end(at t: TimeInterval) -> Bool {
        defer { began = nil }
        guard let b = began, action == .eraser || action == .previous else { return false }
        return t - b >= SqueezeHold.hold
    }
}

struct BoardWeb: UIViewRepresentable {
    let opened: Opened
    @Binding var phase: BoardView.Phase
    let close: () -> Void
    let needsSignIn: () -> Void
    /// Set while the hidden ink-latency switch is on: the page's timings go here.
    var meter: LatencyMeter? = nil
    /// Set while the hidden native-ink switch is on: the app draws the Pencil's in-flight stroke (NativeInk.swift).
    var nativeInk = false

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIView(context: Context) -> WKWebView {
        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = .default()
        cfg.applicationNameForUserAgent = "HiveBoard/\(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1")"
        cfg.allowsInlineMediaPlayback = true
        cfg.defaultWebpagePreferences.preferredContentMode = .recommended
        cfg.userContentController.add(WeakHandler(context.coordinator), name: "hiveBoard")
        if meter != nil { cfg.userContentController.addUserScript(LatencyProbe.userScript) }
        if nativeInk { cfg.userContentController.addUserScript(NativeInk.userScript) }
        let w = WKWebView(frame: .zero, configuration: cfg)
        w.navigationDelegate = context.coordinator
        w.uiDelegate = context.coordinator
        w.allowsBackForwardNavigationGestures = false
        w.allowsLinkPreview = false
        w.isOpaque = false
        w.backgroundColor = UIColor(named: "LaunchBackground")
        w.scrollView.contentInsetAdjustmentBehavior = .never
        w.scrollView.bounces = false
        let pencil = UIPencilInteraction()
        pencil.delegate = context.coordinator
        w.addInteraction(pencil)
        context.coordinator.web = w
        if nativeInk { context.coordinator.attachInk(w) }
        context.coordinator.load()
        return w
    }

    func updateUIView(_ w: WKWebView, context: Context) { context.coordinator.parent = self }

    static func dismantleUIView(_ w: WKWebView, coordinator: Coordinator) {
        w.stopLoading()
        w.configuration.userContentController.removeScriptMessageHandler(forName: "hiveBoard")
    }

    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler, UIPencilInteractionDelegate {
        var parent: BoardWeb
        weak var web: WKWebView?
        private var reload: NSObjectProtocol?

        init(_ p: BoardWeb) {
            parent = p
            super.init()
            reload = NotificationCenter.default.addObserver(forName: .boardReload, object: nil, queue: .main) { [weak self] _ in self?.load() }
        }

        deinit { if let r = reload { NotificationCenter.default.removeObserver(r) } }

        func load() {
            guard let w = web else { return }
            inkTool = InkTool()   // a page that loads again says its tool again; until then the Pencil is the page's
            // Read the cookie store once first: the cookie the list set reaches the page's first request.
            w.configuration.websiteDataStore.httpCookieStore.getAllCookies { [weak self, weak w] _ in
                guard let self, let w else { return }
                w.load(URLRequest(url: self.parent.opened.url, cachePolicy: .reloadRevalidatingCacheData, timeoutInterval: 30))
            }
        }

        private var host: String { parent.opened.hive.host }

        // MARK: the page's messages: ready, open {th, sid, title, found}, close {th}, latency {down, frame},
        // tool {pen, color, width, alpha, area, holes}

        func userContentController(_ c: WKUserContentController, didReceive m: WKScriptMessage) {
            guard m.frameInfo.isMainFrame, m.frameInfo.securityOrigin.host == host,
                  let b = m.body as? [String: Any], let type = b["type"] as? String else { return }
            switch type {
            case "open":
                withAnimation(.easeOut(duration: 0.2)) { parent.phase = (b["found"] as? Bool ?? true) ? .open : .missing }
            case "close":
                parent.close()
            case "latency":
                parent.meter?.add(b)
            case "tool":
                if parent.nativeInk { inkTool = InkTool(b) }
            default:
                break
            }
        }

        // MARK: the native live stroke (off unless the hidden switch is on)

        private(set) var inkTool = InkTool()
        private(set) var inkOverlay: InkOverlay?
        private(set) var inkRecognizer: InkRecognizer?
        /// Strokes handed to the page, and what its wbPencil.stroke answered for the last one.
        private(set) var inkSent = 0
        private(set) var inkAnswer: Any?

        func attachInk(_ w: WKWebView) {
            let o = InkOverlay(frame: w.bounds)
            w.addSubview(o)
            let r = InkRecognizer()
            r.overlay = o
            r.tool = { [weak self] in
                guard let self, self.parent.phase == .open, self.parent.nativeInk else { return nil }
                return self.inkTool
            }
            r.finished = { [weak self] s in self?.sendStroke(s) }
            w.addGestureRecognizer(r)
            inkOverlay = o
            inkRecognizer = r
        }

        /// Hands a finished stroke to the page, then takes the app's line away once the page has drawn its own.
        func sendStroke(_ s: InkStroke) {
            guard let w = web, !s.points.isEmpty else { inkOverlay?.clear(); return }
            inkSent += 1
            w.evaluateJavaScript(s.script) { [weak self] r, _ in
                self?.inkAnswer = r
                // a page without wbPencil.stroke answers false: the next strokes go to the page as before
                if (r as? NSNumber)?.intValue ?? 0 <= 0 { self?.inkTool = InkTool() }
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) { [weak self] in
                    if self?.inkOverlay?.drawing == false { self?.inkOverlay?.clear() }
                }
            }
        }

        // MARK: the Pencil

        private func send(_ a: PencilAction, squeeze: Bool, at p: CGPoint?) {
            guard a != .ignore, parent.phase == .open, let w = web else { return }
            w.evaluateJavaScript(a.script(squeeze: squeeze, at: p), completionHandler: nil)
        }

        func pencilInteraction(_ i: UIPencilInteraction, didReceiveTap tap: UIPencilInteraction.Tap) {
            send(.from(UIPencilInteraction.preferredTapAction), squeeze: false, at: tap.hoverPose?.location)
        }

        private var hold = SqueezeHold()

        func pencilInteraction(_ i: UIPencilInteraction, didReceiveSqueeze squeeze: UIPencilInteraction.Squeeze) {
            let now = ProcessInfo.processInfo.systemUptime
            switch squeeze.phase {
            case .began:
                let a = PencilAction.from(UIPencilInteraction.preferredSqueezeAction)
                hold.start(a, at: now)
                send(a, squeeze: true, at: squeeze.hoverPose?.location)
            case .ended, .cancelled:
                // a long squeeze was a hold: the same toggle again puts the tool back
                let a = hold.action
                if hold.end(at: now) { send(a, squeeze: true, at: nil) }
            default:
                break
            }
        }

        // MARK: where the page may go

        private func isGate(_ u: URL) -> Bool {
            let h = u.host?.lowercased() ?? ""
            return h.hasSuffix(".cloudflareaccess.com") || (h == host && u.path.hasPrefix("/cdn-cgi/access"))
        }

        func webView(_ w: WKWebView, decidePolicyFor a: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            guard let u = a.request.url else { return decisionHandler(.cancel) }
            let main = a.targetFrame?.isMainFrame ?? true
            if isGate(u) {
                decisionHandler(.cancel)
                if main { parent.needsSignIn() }
                return
            }
            if u.scheme == "https" && u.host?.lowercased() == host { return decisionHandler(.allow) }
            if ["about", "blob", "data"].contains(u.scheme ?? "") && !main { return decisionHandler(.allow) }
            decisionHandler(.cancel)
            if main && a.navigationType == .linkActivated, ["https", "http", "mailto"].contains(u.scheme ?? "") {
                UIApplication.shared.open(u)
            } else if main && parent.phase == .loading {
                // the page tried to send the board elsewhere before it opened: say so rather than spin
                parent.phase = .failed("\(parent.opened.hive.name) sent the board to \(u.host ?? "another page"), which this app doesn't open.")
            }
        }

        func webView(_ w: WKWebView, createWebViewWith c: WKWebViewConfiguration, for a: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
            if let u = a.request.url {
                if u.host?.lowercased() == host && u.scheme == "https" { w.load(a.request) }
                else if ["https", "http"].contains(u.scheme ?? "") { UIApplication.shared.open(u) }
            }
            return nil
        }

        func webView(_ w: WKWebView, didFailProvisionalNavigation n: WKNavigation!, withError e: Error) { failed(e) }
        func webView(_ w: WKWebView, didFail n: WKNavigation!, withError e: Error) { failed(e) }

        private func failed(_ e: Error) {
            let ns = e as NSError
            if ns.domain == NSURLErrorDomain && ns.code == NSURLErrorCancelled { return }
            if ns.domain == "WebKitErrorDomain" && ns.code == 102 { return }   // a navigation this view stopped
            parent.phase = .failed("\(parent.opened.hive.name) didn't open: \(e.localizedDescription)")
        }

        func webViewWebContentProcessDidTerminate(_ w: WKWebView) {
            parent.phase = .loading
            load()
        }

        // MARK: the page's alert, confirm and prompt

        private func present(_ a: UIAlertController) -> Bool {
            guard var top = web?.window?.rootViewController else { return false }
            while let p = top.presentedViewController { top = p }
            top.present(a, animated: true)
            return true
        }

        func webView(_ w: WKWebView, runJavaScriptAlertPanelWithMessage m: String, initiatedByFrame f: WKFrameInfo, completionHandler done: @escaping () -> Void) {
            let a = UIAlertController(title: nil, message: m, preferredStyle: .alert)
            a.addAction(UIAlertAction(title: "OK", style: .default) { _ in done() })
            if !present(a) { done() }
        }

        func webView(_ w: WKWebView, runJavaScriptConfirmPanelWithMessage m: String, initiatedByFrame f: WKFrameInfo, completionHandler done: @escaping (Bool) -> Void) {
            let a = UIAlertController(title: nil, message: m, preferredStyle: .alert)
            a.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in done(false) })
            a.addAction(UIAlertAction(title: "OK", style: .default) { _ in done(true) })
            if !present(a) { done(false) }
        }

        func webView(_ w: WKWebView, runJavaScriptTextInputPanelWithPrompt p: String, defaultText: String?, initiatedByFrame f: WKFrameInfo, completionHandler done: @escaping (String?) -> Void) {
            let a = UIAlertController(title: nil, message: p, preferredStyle: .alert)
            a.addTextField { $0.text = defaultText }
            a.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in done(nil) })
            a.addAction(UIAlertAction(title: "OK", style: .default) { [weak a] _ in done(a?.textFields?.first?.text ?? "") })
            if !present(a) { done(nil) }
        }
    }
}
