package dev.labdex.labterm.data

import dev.labdex.labterm.core.SessionState

/**
 * The session a plain connect to [hostId] attaches to instead of opening
 * another: the one on screen if it is for this host, else the newest that is
 * up or still coming up. A failed or closed session is not worth attaching to,
 * unless it waits for its automatic reconnect (see [SessionManager.waiting]).
 */
fun SessionManager.liveFor(hostId: String): TerminalSession? {
    val waitingIds = waiting.value
    val live = sessions.value.filter {
        it.hostId == hostId && it.reconnectable &&
            (it.state.value is SessionState.Connecting || it.state.value is SessionState.Connected || it.id in waitingIds)
    }
    return live.firstOrNull { it.id == activeId.value } ?: live.lastOrNull()
}

/**
 * Puts a new session into a tab group per host group and tag of its host,
 * reusing a group of the same name, so single connects and "Connect all" end
 * up together (same rule as the desktop).
 */
fun SessionManager.joinHostTabGroups(session: TerminalSession) {
    val info = session.hostInfo
    (listOfNotNull(info.groupPath.lastOrNull()) + info.tags).distinct().forEach {
        setInTabGroup(session.id, ensureTabGroup(it), true)
    }
}
