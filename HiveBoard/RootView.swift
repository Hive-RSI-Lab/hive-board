import SwiftUI

@main
struct HiveBoardApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView().environmentObject(model)
        }
    }
}

/// The list: every Hive's whiteboards in one list, newest first, and a New whiteboard button.
struct RootView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var only: String = ""   // "" every Hive, else one host
    @State private var search = ""
    @State private var settings = false
    @State private var link: [Hive] = []   // Hives from a hiveboard://add link, waiting for a yes

    private var shown: [Sheet] {
        model.all.filter { s in
            (only.isEmpty || s.hive == only) &&
            (search.isEmpty || s.title.localizedCaseInsensitiveContains(search) || s.thread.localizedCaseInsensitiveContains(search))
        }
    }

    private var busy: Bool { model.hives.contains { model.state[$0.host] == .loading } }

    var body: some View {
        NavigationStack {
            List {
                ForEach(model.hives) { h in
                    if let note = HiveNote(hive: h, state: model.state[h.host] ?? .idle, signingIn: model.signingIn == h.host) {
                        note
                    }
                }
                ForEach(shown) { s in
                    Button { model.open(s) } label: { SheetRow(sheet: s, hive: model.hive(s.hive), many: model.hives.count > 1) }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("sheet-\(s.thread)")
                }
            }
            .listStyle(.insetGrouped)
            .overlay { empty }
            .navigationTitle("Whiteboards")
            .searchable(text: $search, prompt: "Find a whiteboard")
            .refreshable { await model.refreshAll() }
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button { settings = true } label: { Label("Hives", systemImage: "gearshape") }
                }
                if model.hives.count > 1 {
                    ToolbarItem(placement: .principal) {
                        Picker("Hive", selection: $only) {
                            Text("All").tag("")
                            ForEach(model.hives) { Text($0.name).tag($0.host) }
                        }
                        .pickerStyle(.segmented)
                        .frame(maxWidth: 360)
                    }
                }
                ToolbarItem(placement: .topBarTrailing) { newButton }
            }
        }
        .fullScreenCover(item: $model.opened) { o in
            BoardView(opened: o).environmentObject(model)
        }
        .sheet(isPresented: $settings) { HivesView().environmentObject(model) }
        .task { await model.refreshAll() }
        .onOpenURL { u in
            let new = Hive.fromLink(u).filter { model.hive($0.host) == nil }
            if !new.isEmpty { settings = false; link = new }   // asks once any open board is closed
        }
        .confirmationDialog(link.count == 1 ? "Add this Hive?" : "Add these Hives?",
                            isPresented: Binding(get: { !link.isEmpty && model.opened == nil }, set: { if !$0 { link = [] } }),
                            titleVisibility: .visible) {
            Button(link.count == 1 ? "Add it" : "Add them") { model.add(link); link = [] }
            Button("Cancel", role: .cancel) { link = [] }
        } message: {
            Text(link.map { "\($0.name): \($0.host)" }.joined(separator: "\n"))
        }
        .onChange(of: scenePhase) { _, p in
            if p == .active && model.opened == nil && model.signingIn == nil { Task { await model.refreshAll() } }
        }
    }

    @ViewBuilder private var newButton: some View {
        let can = model.hives.filter { model.state[$0.host] != .old }
        if can.count == 1, let h = can.first {
            Button { model.newBoard(on: h) } label: { Label("New whiteboard", systemImage: "square.and.pencil") }
                .labelStyle(.titleAndIcon)
                .accessibilityIdentifier("new-board")
        } else {
            Menu {
                ForEach(can) { h in Button("On \(h.name)") { model.newBoard(on: h) } }
            } label: { Label("New whiteboard", systemImage: "square.and.pencil").labelStyle(.titleAndIcon) }
                .disabled(can.isEmpty)
                .accessibilityIdentifier("new-board")
        }
    }

    @ViewBuilder private var empty: some View {
        if model.hives.isEmpty {
            ContentUnavailableView {
                Label("Add your Hive", systemImage: "server.rack")
            } description: {
                Text("Type your dash's address once, or open a Hive Board set-up link on this iPad.")
            } actions: {
                Button("Add a Hive") { settings = true }.buttonStyle(.borderedProminent)
            }
        } else if shown.isEmpty && !busy {
            if !search.isEmpty {
                ContentUnavailableView.search(text: search)
            } else if model.hives.contains(where: { model.state[$0.host] == .loaded }) {
                ContentUnavailableView("No whiteboards yet", systemImage: "scribble.variable",
                                       description: Text("Make one with New whiteboard."))
            }
        } else if shown.isEmpty && busy {
            ProgressView()
        }
    }
}

/// A line at the top for a Hive that needs something: sign in, an error, or an older dash.
struct HiveNote: View {
    let hive: Hive
    let state: HiveState
    let signingIn: Bool
    @EnvironmentObject var model: AppModel

    init?(hive: Hive, state: HiveState, signingIn: Bool) {
        switch state {
        case .signIn, .failed, .old: break
        default: return nil
        }
        self.hive = hive
        self.state = state
        self.signingIn = signingIn
    }

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: icon).font(.title3).foregroundStyle(.secondary).frame(width: 28)
            VStack(alignment: .leading, spacing: 2) {
                Text(hive.name).font(.headline)
                Text(words).font(.subheadline).foregroundStyle(.secondary)
            }
            Spacer()
            if signingIn {
                ProgressView()
            } else if case .signIn = state {
                Button("Sign in") { Task { await model.signIn(hive) } }.buttonStyle(.borderedProminent)
                    .accessibilityIdentifier("signin-\(hive.host)")
            } else if case .failed = state {
                Button("Try again") { Task { await model.refresh(hive) } }.buttonStyle(.bordered)
            }
        }
        .padding(.vertical, 4)
    }

    private var icon: String {
        switch state {
        case .signIn: return "person.crop.circle.badge.questionmark"
        case .old: return "clock.arrow.circlepath"
        default: return "exclamationmark.triangle"
        }
    }

    private var words: String {
        switch state {
        case .signIn(let why?): return why
        case .signIn: return "Sign in once to see its whiteboards (it lasts about a day)."
        case .old: return "Its dash is older and can't list whiteboards yet."
        case .failed(let why): return why
        default: return ""
        }
    }
}

struct SheetRow: View {
    let sheet: Sheet
    let hive: Hive?
    let many: Bool

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: "scribble").font(.title2).foregroundStyle(.tint).frame(width: 32)
            VStack(alignment: .leading, spacing: 3) {
                Text(sheet.title.isEmpty ? "Untitled" : sheet.title).font(.body.weight(.medium)).lineLimit(1)
                HStack(spacing: 6) {
                    if let d = sheet.date { Text(d.formatted(.relative(presentation: .named))) }
                    if let by = sheet.by, !by.isEmpty { Text("· \(by)") }
                    if let n = sheet.name, !n.isEmpty, n != sheet.title { Text("· \(n)").lineLimit(1) }
                }
                .font(.subheadline).foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            if many, let h = hive {
                Text(h.name).font(.caption.weight(.semibold))
                    .padding(.horizontal, 8).padding(.vertical, 3)
                    .background(Color.accentColor.opacity(0.12), in: Capsule())
                    .foregroundStyle(.tint)
            }
            Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(.tertiary)
        }
        .contentShape(Rectangle())
        .padding(.vertical, 6)
    }
}

/// The Hives the app looks in: sign in or out of each, add one by address, or remove one.
struct HivesView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var address = ""
    @State private var problem: String?
    @AppStorage(LatencyProbe.key) private var inkLatency = false
    @AppStorage(NativeInk.key) private var nativeInk = false
    @State private var tools = false   // the hidden switches: long-press the version to show them

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    ForEach(model.hives) { h in
                        HStack {
                            VStack(alignment: .leading) {
                                Text(h.name).font(.headline)
                                Text(h.host).font(.subheadline).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if model.signingIn == h.host {
                                ProgressView()
                            } else if case .signIn = model.state[h.host] ?? .idle {
                                Button("Sign in") { Task { await model.signIn(h) } }
                            } else {
                                Button("Sign out", role: .destructive) { Task { await model.signOut(h) } }
                            }
                        }
                    }
                    .onDelete { at in at.map { model.hives[$0] }.forEach(model.remove) }
                } header: { Text("Hives") } footer: { Text("Swipe a Hive to remove it from this iPad.") }

                Section {
                    TextField("Name (for example H5)", text: $name)
                    TextField("Address (for example h5.example.com)", text: $address)
                        .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                    Button("Add") {
                        problem = model.add(name: name, typed: address)
                        if problem == nil { name = ""; address = "" }
                    }
                    .disabled(address.isEmpty)
                    if let p = problem { Text(p).foregroundStyle(.red) }
                } header: { Text("Add a Hive") }

                Section {
                    LabeledContent("Version", value: "\(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "?") (\(Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "?"))")
                        .contentShape(Rectangle())
                        .onLongPressGesture { tools.toggle() }
                        .accessibilityIdentifier("version")
                }

                if tools || inkLatency || nativeInk {
                    Section {
                        Toggle("Show ink latency", isOn: $inkLatency).accessibilityIdentifier("ink-latency-switch")
                    } footer: {
                        Text("Times the Pencil inside an open whiteboard: pen-down to paint and event to frame, median and 95th. Takes effect the next time a board opens.")
                    }
                    Section {
                        Toggle("Draw the stroke natively", isOn: $nativeInk).accessibilityIdentifier("native-ink-switch")
                    } footer: {
                        Text("The app paints the Pencil's line while it is down and hands the finished stroke to the board. Needs a Hive whose board supports it. Takes effect the next time a board opens.")
                    }
                }
            }
            .navigationTitle("Hives")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
    }
}
