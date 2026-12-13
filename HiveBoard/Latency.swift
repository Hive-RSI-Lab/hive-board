import Foundation
import SwiftUI
import WebKit

/// The hidden ink-latency readout (Settings, long-press the version): the page's own timings, so the iPad's number can
/// be read in one session without a Mac. The app adds a small script that times the Pencil's events inside the page;
/// it needs nothing from the dash and is only added while the switch is on.
///
/// What it measures, both from the event's own timestamp (when WebKit made the event), in milliseconds:
/// - down: a pen-down to the first frame painted after it (the frame's callback, then a task after it).
/// - frame: a pen move (its earliest coalesced sample) to the next animation frame.
/// The digitizer's time before WebKit makes the event is not in either; that part needs a camera.
enum LatencyProbe {
    static let key = "inkLatency"

    static let script = #"""
    (() => {
      if (window.__hbLatency) return;
      window.__hbLatency = 1;
      const down = [], frame = [];
      const post = m => { try { window.webkit.messageHandlers.hiveBoard.postMessage(m); } catch (_) {} };
      let timer = 0, move = -1;
      const flush = () => {
        timer = 0;
        if (down.length || frame.length) post({ type: "latency", down: down.splice(0, 200), frame: frame.splice(0, 200) });
        if (down.length || frame.length) soon();
      };
      const soon = () => { if (!timer) timer = setTimeout(flush, 500); };
      const afterPaint = f => requestAnimationFrame(() => {
        const c = new MessageChannel();
        c.port1.onmessage = f;
        c.port2.postMessage(0);
      });
      addEventListener("pointerdown", e => {
        if (e.pointerType !== "pen") return;
        const t0 = e.timeStamp;
        afterPaint(() => { down.push(Math.max(0, performance.now() - t0)); soon(); });
      }, { capture: true, passive: true });
      addEventListener("pointermove", e => {
        if (e.pointerType !== "pen" || e.buttons === 0) return;
        let t0 = e.timeStamp;
        const cs = e.getCoalescedEvents ? e.getCoalescedEvents() : [];
        for (const c of cs) if (c.timeStamp > 0 && c.timeStamp < t0) t0 = c.timeStamp;
        if (move >= 0) { move = Math.min(move, t0); return; }
        move = t0;
        requestAnimationFrame(() => { frame.push(Math.max(0, performance.now() - move)); move = -1; soon(); });
      }, { capture: true, passive: true });
    })();
    """#

    static var userScript: WKUserScript {
        WKUserScript(source: script, injectionTime: .atDocumentStart, forMainFrameOnly: true)
    }
}

/// Median and 95th percentile (nearest rank) of a set of times.
struct LatencyStats: Equatable {
    let median: Double
    let p95: Double
    let count: Int

    init?(_ xs: [Double]) {
        guard !xs.isEmpty else { return nil }
        let s = xs.sorted(), n = s.count
        median = n % 2 == 1 ? s[n / 2] : (s[n / 2 - 1] + s[n / 2]) / 2
        p95 = s[max(0, Int((0.95 * Double(n)).rounded(.up)) - 1)]
        count = n
    }

    var text: String { String(format: "%.1f / %.1f ms", median, p95) }
}

/// The samples the page sent while a board is open: the newest `keep` of each kind.
final class LatencyMeter: ObservableObject {
    static let keep = 600
    @Published private(set) var down: [Double] = []
    @Published private(set) var frame: [Double] = []

    /// Reads one "latency" message. Only finite times from 0 to 2 s count, at most 200 of each per message.
    func add(_ body: [String: Any]) {
        func times(_ k: String) -> [Double] {
            ((body[k] as? [Any]) ?? []).prefix(200).compactMap { ($0 as? NSNumber)?.doubleValue }.filter { $0.isFinite && $0 >= 0 && $0 <= 2000 }
        }
        let d = times("down"), f = times("frame")
        if !d.isEmpty { down = Array((down + d).suffix(Self.keep)) }
        if !f.isEmpty { frame = Array((frame + f).suffix(Self.keep)) }
    }

    func reset() { down = []; frame = [] }

    var downStats: LatencyStats? { LatencyStats(down) }
    var frameStats: LatencyStats? { LatencyStats(frame) }
}

/// The readout drawn over the board: median / 95th for each kind. Tap it to start again.
struct LatencyReadout: View {
    @ObservedObject var meter: LatencyMeter

    var body: some View {
        VStack(alignment: .trailing, spacing: 2) {
            Text("pen-down→paint " + (meter.downStats.map { "\($0.text) (\($0.count))" } ?? "–"))
            Text("event→frame " + (meter.frameStats.map { "\($0.text) (\($0.count))" } ?? "–"))
            Text("median / 95th · tap to reset").foregroundStyle(.secondary)
        }
        .font(.caption.monospacedDigit())
        .padding(.horizontal, 10).padding(.vertical, 6)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
        .onTapGesture { meter.reset() }
        .accessibilityIdentifier("ink-latency")
    }
}
