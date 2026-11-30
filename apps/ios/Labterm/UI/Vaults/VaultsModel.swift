import Foundation
import Observation
import LabtermCore

/// Vault selection plus the address book of the selected vault. Re-reads
/// from the core after every mutation — the store is local and fast.
@Observable
@MainActor
final class VaultsModel {
    let repository: VaultRepository

    private(set) var vaults: [VaultInfo] = []
    /// Pinned vault ids, first pin first.
    private(set) var pins: [String] = []
    private(set) var hosts: [HostItem] = []
    private(set) var groups: [GroupItem] = []
    private(set) var tags: [TagItem] = []
    private(set) var error: String?

    /// The vault whose settings page is open (long press on a bar tile, or the gear).
    var settingsVaultId: String?

    var selectedVaultId: String? {
        didSet { if oldValue != selectedVaultId { reloadAddressBook() } }
    }

    init(repository: VaultRepository) {
        self.repository = repository
    }

    /// Pinned vaults first, in pin order, then the rest.
    var pinnedVaults: [VaultInfo] {
        pins.compactMap { id in vaults.first { $0.id == id } }
    }

    var unpinnedVaults: [VaultInfo] {
        vaults.filter { !pins.contains($0.id) }
    }

    func isPinned(_ id: String) -> Bool { pins.contains(id) }

    func togglePin(_ id: String) {
        do {
            try repository.toggleVaultPin(vaultId: id)
            pins = try repository.vaultPins()
        } catch {
            self.error = userMessage(for: error)
        }
    }

    var selectedVault: VaultInfo? {
        vaults.first { $0.id == selectedVaultId }
    }

    func reload() {
        do {
            vaults = try repository.vaults()
            pins = (try? repository.vaultPins()) ?? pins
            if selectedVaultId == nil || !vaults.contains(where: { $0.id == selectedVaultId }) {
                selectedVaultId = vaults.first { $0.kind == .local }?.id ?? vaults.first?.id
            }
            reloadAddressBook()
        } catch {
            self.error = userMessage(for: error)
        }
    }

    /// Whether this user may change a vault's colour and icon.
    func canStyle(_ vault: VaultInfo) -> Bool {
        vault.kind == .local || (vault.access == .manage && !vault.locked)
    }

    func setVaultStyle(_ vault: VaultInfo, color: String?, icon: String?) {
        do {
            try repository.setVaultStyle(vaultId: vault.id, color: color, icon: icon)
            vaults = try repository.vaults()
            error = nil
        } catch {
            self.error = userMessage(for: error)
        }
    }

    func reloadAddressBook() {
        guard let vaultId = selectedVaultId else {
            hosts = []
            groups = []
            tags = []
            return
        }
        do {
            hosts = try repository.hosts(vaultId: vaultId)
            groups = try repository.groups(vaultId: vaultId)
            tags = try repository.tags(vaultId: vaultId)
            error = nil
        } catch {
            self.error = userMessage(for: error)
        }
    }

    // MARK: Queries

    func hosts(inGroup groupId: String?, matching search: String, tag: String?) -> [HostItem] {
        let needle = search.trimmingCharacters(in: .whitespaces).lowercased()
        return hosts.filter { host in
            if let tag, !host.tags.contains(tag) { return false }
            if needle.isEmpty {
                return host.groupId == groupId
            }
            return host.label.lowercased().contains(needle)
                || host.address.lowercased().contains(needle)
                || host.username.lowercased().contains(needle)
                || host.tags.contains { $0.lowercased().contains(needle) }
        }
        .sorted { $0.label.localizedCaseInsensitiveCompare($1.label) == .orderedAscending }
    }

    func groups(inGroup parentId: String?) -> [GroupItem] {
        groups.filter { $0.parentId == parentId }
            .sorted { $0.label.localizedCaseInsensitiveCompare($1.label) == .orderedAscending }
    }

    func group(_ id: String) -> GroupItem? {
        groups.first { $0.id == id }
    }

    // MARK: Mutations

    func newHostDraft(groupId: String?) throws -> HostDraft {
        guard let vaultId = selectedVaultId else {
            throw MobileError.Invalid(detail: "No vault selected")
        }
        return try repository.newHostDraft(vaultId: vaultId, groupId: groupId)
    }

    func hostDraft(id: String) throws -> HostDraft {
        try repository.hostDraft(id: id)
    }

    func saveHost(_ draft: HostDraft) throws {
        try repository.saveHost(draft)
        reloadAddressBook()
    }

    func deleteHost(id: String) {
        run { try repository.deleteHost(id: id) }
    }

    func createGroup(label: String, parentId: String?) {
        guard let vaultId = selectedVaultId else { return }
        run { try repository.saveGroup(vaultId: vaultId, id: nil, label: label, parentId: parentId) }
    }

    /// `withContents` deletes the hosts and sub-groups too; otherwise they move up one level.
    func deleteGroup(id: String, withContents: Bool = false) {
        run { try withContents ? repository.deleteGroupRecursive(id: id) : repository.deleteGroup(id: id) }
    }

    /// The hosts "Connect all" opens for a group; empty when it has none or on error.
    /// Vaults hosts and groups can move or be copied into: unlocked, writable, not the current one.
    var transferTargets: [VaultInfo] {
        vaults.filter { $0.id != selectedVaultId && !$0.locked && $0.access != .view }
    }

    func transferPlan(_ r: TransferRequestState, withCredentials: Bool) throws -> TransferPlanCard {
        try repository.vaultTransferPlan(hostIds: r.hostIds, groupIds: r.groupIds, vaultId: r.targetId, move: r.move, withCredentials: withCredentials)
    }

    func transfer(_ r: TransferRequestState, withCredentials: Bool) throws {
        _ = try repository.vaultTransfer(hostIds: r.hostIds, groupIds: r.groupIds, vaultId: r.targetId, move: r.move, withCredentials: withCredentials)
        reloadAddressBook()
    }

    func connectAllHosts(inGroup id: String) -> [HostItem] {
        (try? repository.groupConnectAll(groupId: id)) ?? []
    }

    func hostKeyPins(host: String, port: UInt16) throws -> [HostKeyPinItem] {
        try repository.hostKeyPins(host: host, port: port)
    }

    func pinHostKey(vaultId: String, host: String, port: UInt16, publicKey: String?) throws -> [HostKeyPinItem] {
        try repository.pinHostKey(vaultId: vaultId, host: host, port: port, publicKey: publicKey)
    }

    func unpinHostKey(id: String) throws {
        try repository.unpinHostKey(id: id)
    }

    func createTag(label: String) throws -> TagItem {
        guard let vaultId = selectedVaultId else {
            throw MobileError.Invalid(detail: "No vault selected")
        }
        let tag = try repository.createTag(vaultId: vaultId, label: label)
        tags = try repository.tags(vaultId: vaultId)
        return tag
    }

    private func run(_ body: () throws -> Void) {
        do {
            try body()
            reloadAddressBook()
        } catch {
            self.error = userMessage(for: error)
        }
    }
}
