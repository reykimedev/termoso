import Foundation

/// Reusing an open session, and the tab groups a connect joins.
extension SessionStore {
    /// The session a plain connect to `hostId` goes back to instead of opening
    /// another: the one in front if it is for this host, else the newest live one.
    /// One waiting for its automatic reconnect counts.
    func liveSession(hostId: String) -> TerminalSession? {
        let live = sessions.filter { s in
            guard s.isLive || waiting.contains(s.id), case let .host(id, _, _, _) = s.origin else { return false }
            return id == hostId
        }
        return live.first { $0.id == activeId } ?? live.last
    }

    /// Connect from the hosts list. A plain connect to a host with a live
    /// session shows that session; `newSession` or an explicit transport opens
    /// another. New sessions join a tab group per host group and tag, reusing
    /// groups of the same name, as on the desktop.
    @discardableResult
    func open(host: HostItem, transport: Transport = .auto, tabGroup: String? = nil, newSession: Bool = false) -> TerminalSession {
        if !newSession, transport == .auto, let live = liveSession(hostId: host.id) {
            if !live.isLive {
                reconnectNow(live)
                return active ?? live
            }
            activeId = live.id
            terminalPresented = true
            return live
        }
        let session = connect(host: host, transport: transport, tabGroup: tabGroup)
        let names = (host.groupPath.last.map { [$0] } ?? []) + host.tags
        for name in Set(names) { session.tabGroupIds.insert(ensureTabGroup(name)) }
        return session
    }
}
