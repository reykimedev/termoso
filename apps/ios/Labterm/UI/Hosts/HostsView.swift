import SwiftUI
import LabtermCore

/// Hosts and sub-groups of one group (nil = vault root) with search and a
/// tag filter. Tapping a host connects; long-press (or the pencil) edits.
struct HostsView: View {
    @Bindable var model: VaultsModel
    let groupId: String?

    @Environment(SessionStore.self) private var sessions
    @State private var search = ""
    @State private var tagFilter: String?
    @State private var editor: HostEditorTarget?
    @State private var newGroupName: String?
    @State private var alert: String?
    /// A big group's "Connect all" waiting for a yes.
    @State private var confirmConnect: (label: String, hosts: [HostItem])?
    @State private var transfer: TransferRequestState?
    /// A host or group delete waiting for a yes (Android asks the same way).
    @State private var confirmDelete: DeleteTarget?
    /// Reachability of hosts whose VPN network connects directly on the LAN, by host id.
    @State private var reach: [String: HostReachItem] = [:]
    /// The host whose Docker dashboard is open.
    @State private var dockerHost: HostItem?

    /// Opening more sessions than this at once asks first.
    private static let connectAllConfirmAbove = 10

    private var title: String {
        groupId.flatMap { model.group($0)?.label } ?? "Hosts"
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                SearchField(prompt: "Search hosts", text: $search, identifier: "hosts.search")
                if let tagFilter {
                    HStack {
                        Button {
                            self.tagFilter = nil
                        } label: {
                            Label(tagFilter, systemImage: "xmark")
                                .font(.footnote.weight(.medium))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(Color.accentColor.opacity(0.14), in: Capsule())
                        }
                        .buttonStyle(.plain)
                        Spacer()
                    }
                }
                if search.isEmpty {
                    let groups = model.groups(inGroup: groupId)
                    if !groups.isEmpty {
                        CardSection("Groups") {
                            ForEach(Array(groups.enumerated()), id: \.element.id) { index, group in
                                if index > 0 { RowDivider() }
                                NavigationLink {
                                    HostsView(model: model, groupId: group.id)
                                } label: {
                                    GroupRow(group: group)
                                }
                                .buttonStyle(.plain)
                                .accessibilityIdentifier("hosts.group.\(group.label)")
                                .contextMenu {
                                    Button("Connect all", systemImage: "play.fill") { connectAll(group.id, label: group.label) }
                                    transferMenus(hostIds: [], groupIds: [group.id])
                                    Button("Delete group", systemImage: "trash", role: .destructive) { confirmDelete = .group(group) }
                                }
                            }
                        }
                    }
                }

                if groupId == nil && search.isEmpty && tagFilter == nil {
                    CardSection("Kubernetes") {
                        NavigationLink {
                            ClustersView(model: model)
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: "point.3.connected.trianglepath.dotted")
                                    .frame(width: 36, height: 36)
                                    .background(Color.accentColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 9))
                                Text("Clusters")
                                Spacer()
                                Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 10)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("hosts.clusters")
                    }
                    CardSection("Claude Code") {
                        NavigationLink {
                            ClaudeProjectsView(model: model)
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: "apple.terminal")
                                    .frame(width: 36, height: 36)
                                    .background(Color.accentColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 9))
                                Text("Projects")
                                Spacer()
                                Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 10)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("hosts.projects")
                    }
                }

                let hosts = model.hosts(inGroup: groupId, matching: search, tag: tagFilter)
                CardSection(search.isEmpty ? "Hosts" : "Results") {
                    if hosts.isEmpty {
                        emptyState
                    } else {
                        ForEach(Array(hosts.enumerated()), id: \.element.id) { index, host in
                            if index > 0 { RowDivider() }
                            Button {
                                sessions.open(host: host)
                            } label: {
                                HostRow(host: host, showPath: !search.isEmpty, reach: reach[host.id], openCount: sessions.liveCount(hostId: host.id)) {
                                    editor = .edit(id: host.id)
                                }
                            }
                            .buttonStyle(.plain)
                            .accessibilityIdentifier("hosts.host.\(host.label)")
                            .contextMenu {
                                hostMenu(host)
                            }
                        }
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
        }
        .pageBackground()
        .navigationTitle(title)
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                if let groupId {
                    Button("Connect all", systemImage: "play.fill") { connectAll(groupId, label: title) }
                        .accessibilityIdentifier("hosts.connectAll")
                }
                tagMenu
                addMenu
            }
        }
        .task(id: reachIds) { await pollReach(reachIds) }
        .navigationDestination(isPresented: Binding(get: { dockerHost != nil }, set: { if !$0 { dockerHost = nil } })) {
            if let h = dockerHost { DockerDashboardView(model: model, host: h) }
        }
        .fullScreenCover(item: $editor) { target in
            HostEditorView(model: model, target: target)
        }
        .sheet(item: $transfer) { request in
            VaultTransferSheet(model: model, request: request)
        }
        .confirmationDialog(
            confirmDelete?.title ?? "",
            isPresented: Binding(get: { confirmDelete != nil }, set: { if !$0 { confirmDelete = nil } }),
            titleVisibility: .visible,
            presenting: confirmDelete
        ) { target in
            switch target {
            case .host(let host):
                Button("Delete", role: .destructive) { model.deleteHost(id: host.id) }
                    .accessibilityIdentifier("hosts.delete.confirm")
            case .group(let group) where group.hostCount == 0 && group.groupCount == 0:
                Button("Delete", role: .destructive) { model.deleteGroup(id: group.id) }
                    .accessibilityIdentifier("hosts.delete.confirm")
            case .group(let group):
                Button("Delete group, keep contents") { model.deleteGroup(id: group.id) }
                    .accessibilityIdentifier("hosts.delete.keepContents")
                Button("Delete group and contents", role: .destructive) { model.deleteGroup(id: group.id, withContents: true) }
                    .accessibilityIdentifier("hosts.delete.withContents")
            }
            Button("Cancel", role: .cancel) {}
        } message: { target in
            Text(target.message)
        }
        .alert("New group", isPresented: Binding(
            get: { newGroupName != nil },
            set: { if !$0 { newGroupName = nil } }
        )) {
            TextField("Name", text: Binding(get: { newGroupName ?? "" }, set: { newGroupName = $0 }))
                .accessibilityIdentifier("hosts.newGroup.name")
            Button("Cancel", role: .cancel) { newGroupName = nil }
            Button("Create") {
                let name = (newGroupName ?? "").trimmingCharacters(in: .whitespaces)
                if !name.isEmpty { model.createGroup(label: name, parentId: groupId) }
                newGroupName = nil
            }
            .accessibilityIdentifier("hosts.newGroup.create")
        }
        .alert(
            "Connect \(confirmConnect?.hosts.count ?? 0) hosts?",
            isPresented: Binding(get: { confirmConnect != nil }, set: { if !$0 { confirmConnect = nil } })
        ) {
            Button("Cancel", role: .cancel) { confirmConnect = nil }
            Button("Connect all") {
                if let c = confirmConnect { c.hosts.forEach { sessions.open(host: $0, tabGroup: c.label, newSession: true) } }
                confirmConnect = nil
            }
        } message: {
            Text("Opens a session for every host in “\(confirmConnect?.label ?? "")” and its sub-groups.")
        }
        .alert("Error", isPresented: Binding(get: { alert != nil }, set: { if !$0 { alert = nil } })) {
            Button("OK", role: .cancel) { alert = nil }
        } message: {
            Text(alert ?? "")
        }
        .onChange(of: model.error) { _, newValue in
            if let newValue { alert = newValue }
        }
    }

    private var reachIds: [String] {
        model.hosts(inGroup: groupId, matching: search, tag: tagFilter).filter { $0.vpn != nil }.map(\.id)
    }

    /// The core answers from a cache and checks each host at most every 5 s
    /// in the background, so reading every few seconds stays cheap.
    private func pollReach(_ ids: [String]) async {
        guard !ids.isEmpty else {
            reach = [:]
            return
        }
        let app = model.repository.app
        while !Task.isCancelled {
            let list = await Task.detached { app.hostReach(hostIds: ids) }.value
            reach = Dictionary(list.map { ($0.hostId, $0) }, uniquingKeysWith: { a, _ in a })
            // Reading the cache is cheap; the core rechecks every 5 s, so a
            // new result shows within a second of the ping.
            try? await Task.sleep(for: .seconds(1))
        }
    }

    /// One session per terminal host in the group and its sub-groups.
    private func connectAll(_ id: String, label: String) {
        let hosts = model.connectAllHosts(inGroup: id)
        if hosts.isEmpty {
            alert = "No hosts to connect in “\(label)”."
        } else if hosts.count > Self.connectAllConfirmAbove {
            confirmConnect = (label, hosts)
        } else {
            hosts.forEach { sessions.open(host: $0, tabGroup: label, newSession: true) }
        }
    }

    private var emptyState: some View {
        VStack(spacing: 8) {
            Image(systemName: search.isEmpty ? "server.rack" : "magnifyingglass")
                .font(.largeTitle)
                .foregroundStyle(.tertiary)
            Text(search.isEmpty ? "No hosts yet" : "Nothing matches “\(search)”")
                .font(.headline)
            if search.isEmpty {
                Text("Add a server with the + button. Everything is stored encrypted on this device.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 24)
        .padding(.horizontal, 16)
        .accessibilityIdentifier("hosts.empty")
    }

    /// "Move to vault" / "Copy to vault" submenus, one entry per writable vault.
    @ViewBuilder
    private func transferMenus(hostIds: [String], groupIds: [String]) -> some View {
        let targets = model.transferTargets
        if !targets.isEmpty {
            Menu("Move to vault", systemImage: "folder") {
                ForEach(targets, id: \.id) { v in
                    Button(v.name) { transfer = TransferRequestState(hostIds: hostIds, groupIds: groupIds, targetId: v.id, move: true) }
                }
            }
            Menu("Copy to vault", systemImage: "doc.on.doc") {
                ForEach(targets, id: \.id) { v in
                    Button(v.name) { transfer = TransferRequestState(hostIds: hostIds, groupIds: groupIds, targetId: v.id, move: false) }
                }
            }
        }
    }

    @ViewBuilder
    private func hostMenu(_ host: HostItem) -> some View {
        Button("Connect", systemImage: "terminal") { sessions.open(host: host) }
            .accessibilityIdentifier("hosts.menu.connect")
        if sessions.liveCount(hostId: host.id) > 0 {
            Button("New session", systemImage: "plus.rectangle.on.rectangle") { sessions.open(host: host, newSession: true) }
                .accessibilityIdentifier("hosts.menu.newSession")
        }
        if host.telnetPort != nil {
            Button("Connect with Telnet", systemImage: "network") { sessions.open(host: host, transport: .telnet) }
        }
        if host.useMosh {
            Button("Connect with Mosh", systemImage: "antenna.radiowaves.left.and.right") { sessions.open(host: host, transport: .mosh) }
        }
        if host.docker {
            Button("Docker dashboard", systemImage: "shippingbox") { dockerHost = host }
                .accessibilityIdentifier("hosts.menu.docker")
        }
        Divider()
        Button("Edit", systemImage: "pencil") { editor = .edit(id: host.id) }
            .accessibilityIdentifier("hosts.menu.edit")
        transferMenus(hostIds: [host.id], groupIds: [])
        Button("Delete", systemImage: "trash", role: .destructive) { confirmDelete = .host(host) }
            .accessibilityIdentifier("hosts.menu.delete")
    }

    private var addMenu: some View {
        Menu {
            Button {
                editor = .new(groupId: groupId)
            } label: {
                Label("New host", systemImage: "plus.rectangle.on.rectangle")
            }
            .accessibilityIdentifier("hosts.newHost")
            Button {
                newGroupName = ""
            } label: {
                Label("New group", systemImage: "folder.badge.plus")
            }
            .accessibilityIdentifier("hosts.newGroupButton")
        } label: {
            Image(systemName: "plus")
        }
        .accessibilityIdentifier("hosts.add")
    }

    @ViewBuilder
    private var tagMenu: some View {
        if !model.tags.isEmpty {
            Menu {
                Button {
                    tagFilter = nil
                } label: {
                    Label("All tags", systemImage: tagFilter == nil ? "checkmark" : "")
                }
                Divider()
                ForEach(model.tags, id: \.id) { tag in
                    Button {
                        tagFilter = tagFilter == tag.label ? nil : tag.label
                    } label: {
                        Label("\(tag.label) (\(tag.hosts))", systemImage: tagFilter == tag.label ? "checkmark" : "")
                    }
                }
            } label: {
                Image(systemName: tagFilter == nil ? "tag" : "tag.fill")
            }
            .accessibilityIdentifier("hosts.tagFilter")
        }
    }
}

struct GroupRow: View {
    let group: GroupItem

    var body: some View {
        CardRow(title: group.label, subtitle: summary, chevron: true) {
            GroupAvatar(icon: group.icon, color: group.color)
        }
    }

    private var summary: String {
        var parts: [String] = []
        if group.hostCount > 0 { parts.append("\(group.hostCount) host\(group.hostCount == 1 ? "" : "s")") }
        if group.groupCount > 0 { parts.append("\(group.groupCount) group\(group.groupCount == 1 ? "" : "s")") }
        if group.hasConfig { parts.append("shared settings") }
        return parts.isEmpty ? "Empty" : parts.joined(separator: " · ")
    }
}

struct HostRow: View {
    let host: HostItem
    var showPath = false
    var reach: HostReachItem? = nil
    /// Open sessions of this host.
    var openCount = 0
    var onEdit: (() -> Void)? = nil

    var body: some View {
        HStack(spacing: 12) {
            HostAvatar(host: host)
            VStack(alignment: .leading, spacing: 2) {
                Text(host.label.isEmpty ? host.address : host.label)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Text(subtitle)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                if !host.tags.isEmpty {
                    Text(host.tags.joined(separator: " · "))
                        .font(.caption2)
                        .foregroundStyle(Color.accentColor)
                        .lineLimit(1)
                }
                HostBadgesRow(host: host, reach: reach, openCount: openCount)
            }
            Spacer(minLength: 8)
            if let onEdit {
                Button(action: onEdit) {
                    Image(systemName: "pencil")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 32, height: 32)
                        .background(Theme.cardInset, in: Circle())
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("hosts.edit.\(host.label)")
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .contentShape(Rectangle())
    }

    private var subtitle: String {
        var text = host.username.isEmpty ? host.address : "\(host.username)@\(host.address)"
        if host.port != 22 || host.protocol != "ssh" {
            text += ":\(host.port)"
        }
        if host.protocol != "ssh" {
            text += " · \(host.protocol)"
        }
        // "+2": the host has two other addresses besides the one shown.
        if host.extraAddressCount > 0 {
            text += " · +\(host.extraAddressCount)"
        }
        if showPath, !host.groupPath.isEmpty {
            text = host.groupPath.joined(separator: " / ") + " · " + text
        }
        return text
    }
}

/// VPN network and connection facts under a host row, the same set as Android and desktop.
/// iOS cannot join a VPN network yet, so the network chip has no tunnel state colour; for
/// networks that connect directly on the host's LAN it says whether the host is on this LAN.
struct HostBadgesRow: View {
    let host: HostItem
    /// Whether the host is on this LAN, for networks that connect directly there.
    var reach: HostReachItem? = nil
    /// Open sessions of this host: shows the "Active" pill, like Android and desktop.
    var openCount = 0

    private struct Fact: Identifiable {
        let id: String
        let symbol: String
        let label: String
        var warn = false
    }

    /// Where the login comes from, as one line: "YubiKey (Personal) via Ops login".
    static func credentialSource(_ c: HostCredentialItem) -> String {
        let vault: String
        switch c.vaultKind {
        case "personal": vault = "Personal"
        case "local": vault = "This device"
        default: vault = c.vaultName
        }
        let from = c.label.map { "\($0) (\(vault))" } ?? "Set on the host (\(vault))"
        return c.memberLabel.map { "\(from) via \($0)" } ?? from
    }

    private var facts: [Fact] {
        let b = host.badges
        var out: [Fact] = []
        let source = b.credentialUnlinked ? nil : b.credential.map(Self.credentialSource)
        func auth(_ symbol: String, _ label: String) {
            out.append(Fact(id: "auth", symbol: symbol, label: source.map { "\(label) · \($0)" } ?? label))
        }
        switch b.auth {
        case "opkssh": auth("person.text.rectangle", "OpenID (opkssh)")
        case "ssh_id": auth("touchid", "SSH ID")
        case "certificate": auth("checkmark.shield", "Certificate")
        case "key": auth("key", "SSH key")
        case "password": auth("ellipsis.rectangle", "Password")
        default: break
        }
        if b.credentialUnlinked {
            let login = b.credential?.memberLabel ?? "this login"
            out.append(Fact(id: "link", symbol: "link.badge.plus", label: "Link your credential for \(login)", warn: true))
        }
        if b.overlayPaused {
            out.append(Fact(id: "overlay", symbol: "person.slash", label: "My credentials paused", warn: true))
        } else if b.overlay {
            out.append(Fact(id: "overlay", symbol: "person", label: "My credentials"))
        }
        if b.hostKeyTrusted == false {
            out.append(Fact(id: "hostKey", symbol: "exclamationmark.shield", label: "Server key not yet trusted", warn: true))
        }
        if b.jump { out.append(Fact(id: "jump", symbol: "point.3.connected.trianglepath.dotted", label: "Jump host")) }
        if b.gateway { out.append(Fact(id: "gateway", symbol: "wifi.router", label: "Gateway")) }
        if b.proxy { out.append(Fact(id: "proxy", symbol: "shield", label: "Proxy")) }
        if host.useMosh { out.append(Fact(id: "mosh", symbol: "bolt", label: "Mosh")) }
        return out
    }

    private func vpnLabel(_ vpn: HostVpnItem) -> String {
        vpn.inherited ? "VPN network \(vpn.label), from its group" : "VPN network \(vpn.label)"
    }

    private func reachLabel(_ r: HostReachItem) -> String {
        let stats = r.stats.map { ". " + Self.statsSentence($0) }.joined()
        if r.state == .lan {
            let ms = r.lanUs.map { " (\(Self.formatMs($0)) ms)" } ?? ""
            return "Reachable on this LAN at \(r.lanAddress ?? ""): connects directly, without the VPN" + ms + stats
        }
        let untrusted = r.lanUntrusted ? ". A LAN address answered with a different server key, so it isn't used" : ""
        let resolved = r.lanResolved.isEmpty
            ? ". Its name doesn't resolve on this network"
            : ". Resolves to \(r.lanResolved.joined(separator: ", ")) here"
        return "Not on this LAN" + untrusted + resolved + stats
    }

    /// Microseconds as milliseconds: one decimal below 10 ms, whole above.
    static func formatMs(_ us: UInt64) -> String {
        let ms = Double(us) / 1000
        return ms < 10 ? String(format: "%.1f", ms) : String(Int(ms.rounded()))
    }

    /// Min, average, max and loss on one path over the last hour (memory only).
    static func statsSentence(_ s: HostReachStats) -> String {
        let name = s.path == "lan" ? "LAN" : "VPN"
        let minutes = max(1, Int((Double(s.windowSecs) / 60).rounded()))
        guard s.answered > 0, let lo = s.minUs, let avg = s.avgUs, let hi = s.maxUs else {
            return "\(name), last \(minutes) min: no answer to \(s.sent) checks"
        }
        return "\(name), last \(minutes) min: min \(formatMs(lo)), avg \(formatMs(avg)), max \(formatMs(hi)) ms, \(s.lossPercent)% lost of \(s.sent) checks"
    }

    var body: some View {
        let list = facts
        if host.vpn != nil || !list.isEmpty || openCount > 0 {
            HStack(spacing: 6) {
                if openCount > 0 {
                    Label(openCount == 1 ? "Active" : "\(openCount) active", systemImage: "circle.fill")
                        .labelStyle(ActivePillLabelStyle())
                        .font(.caption2.weight(.semibold))
                        .lineLimit(1)
                        .foregroundStyle(Color.green)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.green.opacity(0.14), in: Capsule())
                        .accessibilityLabel("Open sessions: \(openCount)")
                }
                if let vpn = host.vpn {
                    Label(vpn.label, systemImage: "lock.shield")
                        .font(.caption2.weight(.semibold))
                        .lineLimit(1)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(vpn.inherited ? Color.clear : Theme.cardInset, in: Capsule())
                        .overlay(Capsule().strokeBorder(vpn.inherited ? Color.secondary.opacity(0.5) : Color.clear))
                        .accessibilityLabel(vpnLabel(vpn))
                }
                if host.vpn != nil, let reach, reach.state != .checking {
                    let onLan = reach.state == .lan
                    Label(onLan ? "LAN" : "Not on LAN", systemImage: onLan ? "house.fill" : "wifi.slash")
                        .font(.caption2.weight(.semibold))
                        .lineLimit(1)
                        .foregroundStyle(onLan ? Color.green : Color.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(onLan ? Color.green.opacity(0.14) : Color.clear, in: Capsule())
                        .overlay(Capsule().strokeBorder(onLan ? Color.clear : Color.secondary.opacity(0.5)))
                        .accessibilityLabel(reachLabel(reach))
                }
                ForEach(list) { f in
                    Image(systemName: f.symbol)
                        .font(.caption2)
                        .foregroundStyle(f.warn ? Color.orange : Color.secondary)
                        .accessibilityLabel(f.label)
                }
            }
            .padding(.top, 2)
        }
    }
}

/// Small dot before the text, for the "Active" pill.
private struct ActivePillLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 4) {
            configuration.icon.font(.system(size: 5))
            configuration.title
        }
    }
}

/// What a delete confirmation is about.
private enum DeleteTarget {
    case host(HostItem)
    case group(GroupItem)

    var title: String {
        switch self {
        case .host(let host): "Delete \(host.label)?"
        case .group(let group): "Delete group \(group.label)?"
        }
    }

    var message: String {
        switch self {
        case .host:
            "The host and its settings are removed from the vault."
        case .group(let group) where group.hostCount == 0 && group.groupCount == 0:
            "The group is empty."
        case .group(let group):
            "It holds \(group.hostCount) host(s) and \(group.groupCount) sub-group(s). Keeping the contents moves them up one level."
        }
    }
}
