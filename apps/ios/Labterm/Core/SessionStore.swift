import Foundation
import LabtermCore

/// Where a terminal session came from — drives its title and how it can be
/// reopened after it closes.
enum SessionOrigin: Hashable {
    case host(id: String, vaultId: String, label: String, transport: Transport)
    case local
    case quick(QuickTarget)

    var title: String {
        switch self {
        case let .host(_, _, label, _): label
        case .local: "Local shell"
        case let .quick(target): target.username.isEmpty ? target.host : "\(target.username)@\(target.host)"
        }
    }
}

/// One terminal session as the UI sees it. All mutation happens on the main
/// actor; the Rust `SshSession` behind `handle` is thread-safe.
@Observable
@MainActor
final class TerminalSession: Identifiable {
    struct PendingPrompt: Identifiable, Equatable {
        let id: UInt64
        let request: PromptRequest
    }

    let id = UUID().uuidString
    let origin: SessionOrigin
    let startedAt = Date()

    private(set) var handle: SshSession?
    var title: String
    var state: SessionState = .connecting(detail: "Starting…", stage: .connecting, hop: nil)
    /// Bumped by the core whenever the grid changed; the terminal view
    /// re-reads `frame()` on the next display cycle.
    var frameTick = 0
    var prompt: PendingPrompt?
    var osName: String?
    var bellTick = 0
    var lastClipboard: String?
    /// Tab groups this session is in (several allowed); see `SessionStore.tabGroups`.
    var tabGroupIds: Set<String> = []
    /// Tags and host group labels of the saved host, for automatic command targets.
    var hostTags: [String] = []
    var hostGroupPath: [String] = []
    /// The saved host's icon and colour, so the session looks like its host.
    var hostIcon: String?
    var hostColor: String?
    var hostOsName: String?
    /// The session reached a shell at least once, so ending now is a drop, not a failed connect.
    var wasConnected = false
    /// Called once when a connected session drops (no exit status, no Disconnect); the store
    /// then starts its automatic reconnect.
    var onDrop: (() -> Void)?

    /// The session ended on purpose (`exit`, Ctrl-D, Disconnect) rather than dropping.
    var endedOnPurpose: Bool { handle?.endedOnPurpose() ?? false }

    /// An automatic attempt stopped for a password, host key or sign-in: it waits for Reconnect.
    var needsUser: Bool {
        if case let .failed(kind, _) = state { return kind == "needs_user" }
        return false
    }

    init(origin: SessionOrigin) {
        self.origin = origin
        self.title = origin.title
    }

    fileprivate func attach(_ handle: SshSession) {
        self.handle = handle
    }

    fileprivate func fail(_ message: String) {
        state = .failed(kind: "connect", message: message)
    }

    var isLive: Bool {
        switch state {
        case .connecting, .connected: true
        case .closed, .failed: false
        }
    }

    var stateLabel: String {
        switch state {
        case let .connecting(detail, _, _): detail.isEmpty ? "Connecting…" : detail
        case .connected: "Connected"
        case let .closed(reason): reason.map { "Closed · \($0)" } ?? "Closed"
        case let .failed(_, message): message
        }
    }

    // MARK: Input

    func send(text: String, mods: KeyMods = KeyMods(ctrl: false, alt: false, shift: false)) {
        handle?.sendText(text: text, mods: mods)
    }

    func send(key: SpecialKey, mods: KeyMods = KeyMods(ctrl: false, alt: false, shift: false)) {
        handle?.sendKey(key: key, mods: mods)
    }

    func paste(_ text: String) {
        handle?.paste(text: text)
        handle?.scrollToBottom()
    }

    func run(command: String) {
        handle?.runCommand(command: command)
        handle?.scrollToBottom()
    }

    func resize(cols: UInt16, rows: UInt16) {
        guard cols > 1, rows > 1 else { return }
        handle?.resize(cols: cols, rows: rows)
    }

    /// Positive = towards history. On the alternate screen (less, vim…) the
    /// gesture becomes arrow keys, like a mouse wheel would.
    func scroll(lines: Int32, altScreen: Bool) {
        guard let handle, lines != 0 else { return }
        if altScreen {
            let key: SpecialKey = lines > 0 ? .up : .down
            for _ in 0 ..< min(abs(Int(lines)), 200) {
                handle.sendKey(key: key, mods: KeyMods(ctrl: false, alt: false, shift: false))
            }
        } else {
            handle.scroll(lines: lines)
        }
    }

    func scrollToBottom() {
        handle?.scrollToBottom()
    }

    func answer(_ prompt: PendingPrompt, _ answer: PromptAnswer) {
        if self.prompt?.id == prompt.id { self.prompt = nil }
        _ = handle?.answer(promptId: prompt.id, answer: answer)
    }

    func disconnect() {
        handle?.disconnect()
    }

    var frame: GridFrame? { handle?.frame() }
    var visibleText: [String] { handle?.visibleText() ?? [] }
    var typedLine: String? { handle?.typedLine() }
    var suggestions: [SuggestionItem] { handle?.suggestions() ?? [] }

    func suggestionInsert(_ item: SuggestionItem) -> String? {
        handle?.suggestionInsert(item: item)
    }

    /// Tap on a cell: moves the cursor there when it is on the line being typed.
    func placeCursor(row: Int, col: Int) {
        guard row >= 0, col >= 0 else { return }
        _ = handle?.placeCursor(row: Int32(clamping: row), col: UInt32(clamping: col))
    }
}

/// `SessionListener` for one session. The core calls these from its worker
/// threads; everything is forwarded to the main actor. Renders are coalesced:
/// at most one main-queue hop is in flight per burst of output.
final class SessionBridge: SessionListener, @unchecked Sendable {
    private weak var session: TerminalSession?
    private let lock = NSLock()
    private var renderQueued = false

    @MainActor
    init(session: TerminalSession) {
        self.session = session
    }

    private func onMain(_ body: @escaping @MainActor (TerminalSession) -> Void) {
        DispatchQueue.main.async { [weak session] in
            MainActor.assumeIsolated {
                guard let session else { return }
                body(session)
            }
        }
    }

    func onState(state: SessionState) {
        onMain {
            let wasLive = $0.isLive && $0.wasConnected
            $0.state = state
            if case .connected = state { $0.wasConnected = true }
            if wasLive, !$0.isLive, !$0.endedOnPurpose { $0.onDrop?() }
        }
    }

    func onRender() {
        lock.lock()
        let queued = renderQueued
        renderQueued = true
        lock.unlock()
        if queued { return }
        DispatchQueue.main.async { [weak self, weak session] in
            guard let self else { return }
            self.lock.lock()
            self.renderQueued = false
            self.lock.unlock()
            MainActor.assumeIsolated {
                session?.frameTick &+= 1
            }
        }
    }

    func onPrompt(promptId: UInt64, request: PromptRequest) {
        onMain { $0.prompt = TerminalSession.PendingPrompt(id: promptId, request: request) }
    }

    func onTitle(title: String?) {
        onMain { session in
            let trimmed = title?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            session.title = trimmed.isEmpty ? session.origin.title : trimmed
        }
    }

    func onBell() {
        onMain { $0.bellTick &+= 1 }
    }

    func onClipboard(text: String) {
        onMain { $0.lastClipboard = text }
    }

    func onOsDetected(osName: String) {
        onMain { $0.osName = osName }
    }
}

/// All live terminal sessions of the opened profile. Sessions stay listed
/// after they close so the Connections tab can show why and offer reopen;
/// `remove` drops them.
@Observable
@MainActor
final class SessionStore {
    let repository: VaultRepository
    private(set) var sessions: [TerminalSession] = []
    var activeId: String?
    /// Whether the full-screen terminal is showing.
    var terminalPresented = false
    private var bridges: [String: SessionBridge] = [:]
    /// Pending automatic attempt per session id.
    private var retries: [String: Task<Void, Never>] = [:]
    /// Sessions that dropped and wait for their next automatic attempt; a host tap attaches to them.
    private(set) var waiting: Set<String> = []

    init(repository: VaultRepository) {
        self.repository = repository
    }

    var active: TerminalSession? {
        sessions.first { $0.id == activeId } ?? sessions.last
    }

    var liveCount: Int { sessions.filter { $0.isLive }.count }

    /// Open sessions of one saved host, for the "Active" badge on host rows.
    func liveCount(hostId: String) -> Int {
        sessions.filter { s in
            guard s.isLive, case let .host(id, _, _, _) = s.origin else { return false }
            return id == hostId
        }.count
    }

    func session(id: String) -> TerminalSession? {
        sessions.first { $0.id == id }
    }

    // MARK: Connect

    @discardableResult
    func connect(host: HostItem, transport: Transport = .auto, tabGroup: String? = nil) -> TerminalSession {
        let session = start(origin: .host(id: host.id, vaultId: host.vaultId, label: host.label.isEmpty ? host.address : host.label, transport: transport)) { listener in
            try repository.app.connectHost(hostId: host.id, vaultId: host.vaultId, options: Self.options(transport: transport), listener: listener)
        }
        session.hostTags = host.tags
        session.hostGroupPath = host.groupPath
        session.hostIcon = host.icon
        session.hostColor = host.color
        session.hostOsName = host.osName
        if let tabGroup { session.tabGroupIds.insert(ensureTabGroup(tabGroup)) }
        return session
    }

    // MARK: Tab groups and sending to many sessions

    /// Tab groups by id; one goes away with its last session. In memory only.
    private(set) var tabGroups: [String: TabGroup] = [:]

    /// The tab group called `name`, created when there is none.
    func ensureTabGroup(_ name: String) -> String {
        if let found = tabGroups.values.first(where: { $0.name == name }) { return found.id }
        let group = TabGroup(id: UUID().uuidString, name: name)
        tabGroups[group.id] = group
        return group.id
    }

    func setInTabGroup(_ session: TerminalSession, groupId: String, member: Bool) {
        guard tabGroups[groupId] != nil else { return }
        if member { session.tabGroupIds.insert(groupId) } else { session.tabGroupIds.remove(groupId) }
        pruneTabGroups()
    }

    private func pruneTabGroups() {
        let used = Set(sessions.flatMap { $0.tabGroupIds })
        tabGroups = tabGroups.filter { used.contains($0.key) }
    }

    /// Connected sessions a command for `target` reaches, each once.
    func sessions(for target: CommandTarget) -> [TerminalSession] {
        let picked: [TerminalSession]
        switch target {
        case .active: picked = active.map { [$0] } ?? []
        case .all: picked = sessions
        case let .group(id): picked = sessions.filter { $0.tabGroupIds.contains(id) }
        case let .tag(tag): picked = sessions.filter { $0.hostTags.contains { CommandTarget.tagCovers(tag, $0) } }
        case let .hostGroup(path): picked = sessions.filter { CommandTarget.pathCovers(path, $0.hostGroupPath) }
        }
        var seen = Set<String>()
        return picked.filter { session in
            guard case .connected = session.state else { return false }
            return seen.insert(session.id).inserted
        }
    }

    /// Run `command` (Enter included) in every session `target` reaches; returns how many.
    @discardableResult
    func send(command: String, to target: CommandTarget) -> Int {
        let reached = sessions(for: target)
        reached.forEach { $0.run(command: command) }
        return reached.count
    }

    @discardableResult
    func connectLocal() -> TerminalSession {
        start(origin: .local) { listener in
            let home = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first?.path ?? ""
            return try repository.app.connectLocal(
                shell: LocalShell(argv: [], home: home, env: ["TERM_PROGRAM=Labterm"]),
                options: Self.options(transport: .auto),
                listener: listener
            )
        }
    }

    @discardableResult
    func connectQuick(_ target: QuickTarget) -> TerminalSession {
        start(origin: .quick(target)) { listener in
            try repository.app.connectQuick(target: target, options: Self.options(transport: .auto), listener: listener)
        }
    }

    /// Start the same target again (closed sessions keep their tab until
    /// removed, like desktop Termius). `unattended` for automatic attempts:
    /// no prompts (it fails with `needs_user` instead).
    @discardableResult
    func reopen(_ session: TerminalSession, unattended: Bool = false) -> TerminalSession {
        switch session.origin {
        case let .host(id, vaultId, _, transport):
            let next = start(origin: session.origin) { listener in
                try repository.app.connectHost(
                    hostId: id,
                    vaultId: vaultId,
                    options: Self.options(transport: transport, unattended: unattended),
                    listener: listener
                )
            }
            next.hostTags = session.hostTags
            next.hostGroupPath = session.hostGroupPath
            next.hostIcon = session.hostIcon
            next.hostColor = session.hostColor
            next.hostOsName = session.osName ?? session.hostOsName
            return next
        case .local:
            return connectLocal()
        case let .quick(target):
            if unattended {
                return start(origin: .quick(target)) { listener in
                    try repository.app.connectQuick(
                        target: target,
                        options: Self.options(transport: .auto, unattended: true),
                        listener: listener
                    )
                }
            }
            return connectQuick(target)
        }
    }

    private func start(origin: SessionOrigin, _ launch: (SessionListener) throws -> SshSession) -> TerminalSession {
        let session = TerminalSession(origin: origin)
        session.onDrop = { [weak self, weak session] in
            guard let self, let session else { return }
            self.dropped(session)
        }
        let bridge = SessionBridge(session: session)
        bridges[session.id] = bridge
        sessions.append(session)
        activeId = session.id
        terminalPresented = true
        do {
            session.attach(try launch(bridge))
        } catch {
            session.fail(userMessage(for: error))
        }
        return session
    }

    private static func options(transport: Transport, unattended: Bool = false) -> TerminalOptions {
        TerminalOptions(
            cols: 80, rows: 24, termType: "", palette: nil, transport: transport, admin: false,
            unattended: unattended
        )
    }

    // MARK: Automatic reconnect

    private var autoReconnectOn: Bool { (try? repository.settings().autoReconnect) ?? true }

    /// A connected remote session dropped on its own: try again on the shared schedule.
    private func dropped(_ session: TerminalSession) {
        if case .local = session.origin { return }
        guard autoReconnectOn else { return }
        retry(session.id, attempt: 1)
    }

    /// After the schedule's wait (2, 5, 15, 30 s, then every minute), replace the session in its
    /// tab with a fresh one, without prompts, and follow it: up = done, needs the user or ended
    /// on purpose = stop, failed = the next attempt. Until the tab closes or the setting is off.
    private func retry(_ id: String, attempt: UInt32) {
        retries[id]?.cancel()
        waiting.insert(id)
        retries[id] = Task { [weak self] in
            try? await Task.sleep(nanoseconds: reconnectDelayMs(attempt: attempt) * 1_000_000)
            guard let self, !Task.isCancelled else { return }
            self.retries[id] = nil
            self.waiting.remove(id)
            guard self.autoReconnectOn, let old = self.sessions.first(where: { $0.id == id }), !old.isLive
            else { return }
            let fresh = self.replace(old, unattended: true)
            self.follow(fresh, attempt: attempt)
        }
    }

    private func follow(_ session: TerminalSession, attempt: UInt32) {
        waiting.insert(session.id)
        retries[session.id] = Task { [weak self, weak session] in
            while let s = session, case .connecting = s.state, !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 500_000_000)
            }
            guard let self, let session, !Task.isCancelled else { return }
            self.retries[session.id] = nil
            self.waiting.remove(session.id)
            guard self.sessions.contains(where: { $0.id == session.id }) else { return }
            if case .connected = session.state { return }
            if session.needsUser || session.endedOnPurpose { return }
            self.retry(session.id, attempt: attempt &+ 1)
        }
    }

    /// Put a fresh session to the same target where `old` was, keeping the tab in front and
    /// whether the terminal shows.
    @discardableResult
    private func replace(_ old: TerminalSession, unattended: Bool) -> TerminalSession {
        let presented = terminalPresented
        let active = activeId
        let index = sessions.firstIndex(where: { $0.id == old.id }) ?? sessions.count
        remove(old)
        let fresh = reopen(old, unattended: unattended)
        fresh.tabGroupIds = old.tabGroupIds
        if let at = sessions.firstIndex(where: { $0.id == fresh.id }) {
            let moved = sessions.remove(at: at)
            sessions.insert(moved, at: min(index, sessions.count))
        }
        activeId = active == old.id ? fresh.id : (active ?? fresh.id)
        terminalPresented = presented || !unattended
        return fresh
    }

    /// A host tap on a session that waits for its automatic reconnect: try now, with prompts.
    func reconnectNow(_ session: TerminalSession) {
        retries[session.id]?.cancel()
        retries[session.id] = nil
        waiting.remove(session.id)
        let fresh = replace(session, unattended: false)
        activeId = fresh.id
        terminalPresented = true
    }

    // MARK: Lifecycle

    func disconnect(_ session: TerminalSession) {
        session.disconnect()
    }

    /// Ask before closing [session]: it is still connected and the setting is on
    /// (the desktop app and Android do the same).
    func shouldConfirmClose(_ session: TerminalSession) -> Bool {
        guard case .connected = session.state else { return false }
        return (try? repository.settings().confirmCloseSession) ?? true
    }

    /// The app is in front again. iOS cuts connections in the background; with auto-reconnect on,
    /// sessions that dropped after connecting come back in their tab. Closed tabs are gone from the
    /// list, so they stay closed; the terminal is not brought to the front for this.
    func reconnectDropped() {
        guard autoReconnectOn else { return }
        let presented = terminalPresented
        let dropped = sessions.filter { !$0.isLive && $0.wasConnected && !$0.endedOnPurpose && !$0.needsUser }
        for old in dropped {
            if case .local = old.origin { continue }
            retries[old.id]?.cancel()
            retries[old.id] = nil
            waiting.remove(old.id)
            follow(replace(old, unattended: true), attempt: 1)
        }
        terminalPresented = presented && !sessions.isEmpty
    }

    /// Disconnect (if live) and forget the session.
    func remove(_ session: TerminalSession) {
        session.onDrop = nil
        retries[session.id]?.cancel()
        retries[session.id] = nil
        waiting.remove(session.id)
        session.disconnect()
        sessions.removeAll { $0.id == session.id }
        bridges[session.id] = nil
        pruneTabGroups()
        if activeId == session.id {
            activeId = sessions.last?.id
        }
        if sessions.isEmpty {
            terminalPresented = false
        }
    }

    func show(_ session: TerminalSession) {
        activeId = session.id
        terminalPresented = true
    }

    /// Drop every closed/failed session from the list.
    func clearFinished() {
        for session in sessions where !session.isLive {
            bridges[session.id] = nil
        }
        sessions.removeAll { !$0.isLive }
        if let activeId, !sessions.contains(where: { $0.id == activeId }) {
            self.activeId = sessions.last?.id
        }
    }
}

/// A named set of sessions the command sheet can send to. A session can be in several.
struct TabGroup: Identifiable, Hashable {
    let id: String
    let name: String
}

/// Where the command sheet sends a line.
enum CommandTarget: Hashable {
    case active
    case all
    case group(String)
    /// Every session whose host has this tag or a sub-tag (`kube` covers `kube.oak`).
    case tag(String)
    /// Every session whose host is in this host group or below it.
    case hostGroup([String])

    static func tagCovers(_ group: String, _ tag: String) -> Bool {
        let g = group.lowercased(), t = tag.lowercased()
        return t == g || t.hasPrefix(g + ".")
    }

    static func pathCovers(_ group: [String], _ path: [String]) -> Bool {
        !group.isEmpty && group.count <= path.count && Array(path.prefix(group.count)) == group
    }

    /// Each tag and all its parents.
    static func tagGroups(_ tags: [String]) -> [String] {
        var out = Set<String>()
        for tag in tags {
            let parts = tag.split(separator: ".").map(String.init)
            for i in parts.indices { out.insert(parts[...i].joined(separator: ".")) }
        }
        return out.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    /// Each host group path and all its parents.
    static func hostGroups(_ paths: [[String]]) -> [[String]] {
        var out = Set<[String]>()
        for p in paths { for i in p.indices { out.insert(Array(p[...i])) } }
        return out.sorted { $0.joined(separator: "\u{0}") < $1.joined(separator: "\u{0}") }
    }
}
