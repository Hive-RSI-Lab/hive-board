import SwiftUI
import UIKit
import UIKit.UIGestureRecognizerSubclass
import WebKit

/// The native live-stroke layer (Settings, long-press the version, "Draw the stroke natively"; off by default).
///
/// With it on, a Pencil stroke on the sheet is drawn by the app while the Pencil is down: a layer over the web view paints
/// the in-flight line from the Pencil's coalesced touches, plus its predicted ones (drawn, never sent), so the line keeps up
/// with the tip without waiting for the page. When the Pencil lifts, the points go to the page in one call,
/// window.wbPencil.stroke([[x, y, pressure, ms], ...]), and the page saves the stroke as if it had drawn it. The last point
/// carries the lift time, so the page can tell a Pencil that rested before lifting (hold-to-snap).
///
/// The page decides where this applies. It sends {type: "tool", pen, color, width, alpha, area, holes}: pen is true while a
/// drawing tool (pen, highlighter) is on; area is the sheet's rectangle and holes the toolbars over it, all in the page's
/// CSS pixels, which are the web view's points. A Pencil touch that starts anywhere else, or while pen is false, goes to the
/// page as before. Until the page sends that message the layer never engages, so an older dash is unchanged.
enum NativeInk {
    static let key = "nativeInk"

    /// Tells the page the app draws Pencil strokes, so it starts sending "tool" messages. Added only while the switch is on.
    static var userScript: WKUserScript {
        WKUserScript(source: "window.__hbNativeInk = 1;", injectionTime: .atDocumentStart, forMainFrameOnly: true)
    }
    /// More points than any real stroke; a stroke past it is cut there.
    static let maxPoints = 20_000
}

/// One stroke's points, in web-view points: x, y, pressure (0...1) and milliseconds since the stroke began.
struct InkPoint: Equatable {
    var x: Double, y: Double, p: Double, t: Double

    var finite: Bool { x.isFinite && y.isFinite && p.isFinite && t.isFinite }
}

/// The finished stroke as the call that hands it to the page. Only numbers go in; nothing the page sent.
struct InkStroke: Equatable {
    private(set) var points: [InkPoint] = []

    mutating func add(_ q: InkPoint) {
        guard q.finite, points.count < NativeInk.maxPoints else { return }
        var q = q
        q.p = min(1, max(0, q.p))
        q.t = max(points.last?.t ?? 0, q.t)
        if let l = points.last, l.x == q.x, l.y == q.y { return }   // a still Pencil sends the same point again
        points.append(q)
    }

    /// The Pencil lifted at `t` (ms). A Pencil held still sends no new place, so without this the page could not tell how
    /// long it rested before the lift, and hold-to-snap needs that: the last place again, at the lift time.
    mutating func lift(at t: Double) {
        guard t.isFinite, let l = points.last, t > l.t, points.count < NativeInk.maxPoints else { return }
        points.append(InkPoint(x: l.x, y: l.y, p: l.p, t: t))
    }

    var json: String {
        "[" + points.map { String(format: "[%.2f,%.2f,%.3f,%.1f]", $0.x, $0.y, $0.p, $0.t) }.joined(separator: ",") + "]"
    }

    var script: String { "window.wbPencil && window.wbPencil.stroke ? window.wbPencil.stroke(\(json)) : false" }
}

/// What the page said about its tool: whether a Pencil stroke is the app's to draw, and how it looks.
struct InkTool: Equatable {
    var pen = false
    var color = UIColor.black
    var width: CGFloat = 2
    var alpha: CGFloat = 1
    var area: CGRect = .null
    var holes: [CGRect] = []

    /// True when a Pencil touch at p starts a native stroke.
    func takes(_ p: CGPoint) -> Bool { pen && area.contains(p) && !holes.contains { $0.contains(p) } }

    /// Reads a "tool" message. Anything missing or odd leaves the layer off.
    init(_ b: [String: Any]) {
        func num(_ k: String) -> Double? { (b[k] as? NSNumber).map { $0.doubleValue }.flatMap { $0.isFinite ? $0 : nil } }
        func rect(_ v: Any?) -> CGRect? {
            guard let a = v as? [NSNumber], a.count == 4 else { return nil }
            let d = a.map { $0.doubleValue }
            guard d.allSatisfy({ $0.isFinite }), d[2] > d[0], d[3] > d[1] else { return nil }
            return CGRect(x: d[0], y: d[1], width: d[2] - d[0], height: d[3] - d[1])
        }
        guard let area = rect(b["area"]) else { return }
        self.area = area
        holes = ((b["holes"] as? [Any]) ?? []).prefix(16).compactMap { rect($0) }
        if let w = num("width"), w > 0, w < 400 { width = CGFloat(w) }
        if let a = num("alpha"), a > 0, a <= 1 { alpha = CGFloat(a) }
        if let c = (b["color"] as? String).flatMap(InkTool.hex) { color = c }
        pen = b["pen"] as? Bool ?? false
    }

    init() {}

    /// #rgb or #rrggbb; anything else is nil.
    static func hex(_ s: String) -> UIColor? {
        var h = s.trimmingCharacters(in: .whitespaces)
        guard h.hasPrefix("#") else { return nil }
        h.removeFirst()
        if h.count == 3 { h = h.map { "\($0)\($0)" }.joined() }
        guard h.count == 6, let v = UInt32(h, radix: 16) else { return nil }
        return UIColor(red: CGFloat((v >> 16) & 255) / 255, green: CGFloat((v >> 8) & 255) / 255, blue: CGFloat(v & 255) / 255, alpha: 1)
    }
}

/// The layer that paints the in-flight stroke. It takes no touches; the recogniser below feeds it.
final class InkOverlay: UIView {
    private let line = CAShapeLayer()
    private(set) var stroke = InkStroke()
    private(set) var predicted: [CGPoint] = []
    private var t0: TimeInterval = 0
    private(set) var drawing = false

    override init(frame: CGRect) {
        super.init(frame: frame)
        isUserInteractionEnabled = false
        backgroundColor = .clear
        autoresizingMask = [.flexibleWidth, .flexibleHeight]
        line.fillColor = nil
        line.lineCap = .round
        line.lineJoin = .round
        layer.addSublayer(line)
        accessibilityIdentifier = "native-ink"
    }

    required init?(coder: NSCoder) { return nil }

    func begin(_ tool: InkTool, at q: InkPoint, time: TimeInterval) {
        stroke = InkStroke()
        predicted = []
        t0 = time
        drawing = true
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        line.strokeColor = tool.color.withAlphaComponent(tool.alpha).cgColor
        line.lineWidth = tool.width
        CATransaction.commit()
        stroke.add(InkPoint(x: q.x, y: q.y, p: q.p, t: 0))
        paint()
    }

    /// Points from the Pencil (coalesced, in order) and where it is about to be (predicted, drawn only).
    func move(_ qs: [(CGPoint, Double, TimeInterval)], predicted ps: [CGPoint]) {
        guard drawing else { return }
        for (at, p, time) in qs { stroke.add(InkPoint(x: Double(at.x), y: Double(at.y), p: p, t: (time - t0) * 1000)) }
        predicted = ps
        paint()
    }

    /// The Pencil lifted (at `time`, when known): the stroke to send. The line stays painted until `clear`, so nothing blinks
    /// before the page draws it.
    func end(at time: TimeInterval? = nil) -> InkStroke? {
        guard drawing else { return nil }
        drawing = false
        if let time { stroke.lift(at: (time - t0) * 1000) }
        predicted = []
        paint()
        return stroke
    }

    func clear() {
        drawing = false
        stroke = InkStroke()
        predicted = []
        paint()
    }

    private func paint() {
        let path = UIBezierPath()
        let pts = stroke.points.map { CGPoint(x: $0.x, y: $0.y) } + predicted
        if let f = pts.first {
            path.move(to: f)
            if pts.count == 1 { path.addLine(to: f) }   // a dot
            for p in pts.dropFirst() { path.addLine(to: p) }
        }
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        line.path = path.cgPath
        CATransaction.commit()
    }
}

/// Takes a Pencil touch that starts on the sheet while a drawing tool is on, before WebKit sees it, and feeds the overlay.
/// Every other touch fails it at once, so fingers and other Pencil touches reach the page as before.
final class InkRecognizer: UIGestureRecognizer, UIGestureRecognizerDelegate {
    weak var overlay: InkOverlay?
    var tool: () -> InkTool? = { nil }
    var finished: (InkStroke) -> Void = { _ in }
    private var touch: UITouch?

    init() {
        super.init(target: nil, action: nil)
        delegate = self
        cancelsTouchesInView = true
        delaysTouchesBegan = false
        requiresExclusiveTouchType = true
    }

    static func pressure(_ t: UITouch) -> Double {
        t.maximumPossibleForce > 0 ? Double(t.force / t.maximumPossibleForce) : 0.5
    }

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
        guard touch == nil, touches.count == 1, let t = touches.first, t.type == .pencil, let o = overlay, let tl = self.tool(),
              tl.takes(t.location(in: o)) else {
            if touch == nil { state = .failed }
            else { touches.forEach { ignore($0, for: event) } }
            return
        }
        touch = t
        let at = t.preciseLocation(in: o)
        o.begin(tl, at: InkPoint(x: Double(at.x), y: Double(at.y), p: Self.pressure(t), t: 0), time: t.timestamp)
        state = .began
    }

    override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent) {
        guard let t = touch, touches.contains(t), let o = overlay else { return }
        let cs = event.coalescedTouches(for: t) ?? [t]
        let ps = event.predictedTouches(for: t) ?? []
        o.move(cs.map { ($0.preciseLocation(in: o), Self.pressure($0), $0.timestamp) }, predicted: ps.map { $0.preciseLocation(in: o) })
        state = .changed
    }

    override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent) {
        guard let t = touch, touches.contains(t), let o = overlay else { return }
        let cs = event.coalescedTouches(for: t) ?? [t]
        o.move(cs.map { ($0.preciseLocation(in: o), Self.pressure($0), $0.timestamp) }, predicted: [])
        if let s = o.end(at: t.timestamp) { finished(s) }
        state = .ended
    }

    override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent) {
        guard let t = touch, touches.contains(t) else { return }
        overlay?.clear()
        state = .cancelled
    }

    override func reset() {
        super.reset()
        touch = nil
    }

    // WebKit's own recognisers wait for this one to fail; it fails at once for any touch it doesn't take.
    func gestureRecognizer(_ g: UIGestureRecognizer, shouldBeRequiredToFailBy other: UIGestureRecognizer) -> Bool {
        other.view.map { $0.isDescendant(of: view ?? $0) } ?? false
    }

    func gestureRecognizer(_ g: UIGestureRecognizer, shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer) -> Bool { false }
}
