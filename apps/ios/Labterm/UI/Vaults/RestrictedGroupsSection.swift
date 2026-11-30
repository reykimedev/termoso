import SwiftUI
import LabtermCore

/// Restricted groups of a team vault: parts with their own key. After someone
/// leaves one, its managers rotate the key so a copy the person kept is
/// useless for anything changed later.
struct RestrictedGroupsSection: View {
    let model: VaultsModel
    let vaultId: String

    @State private var groups: [RestrictedGroupCard] = []
    @State private var confirm: RestrictedGroupCard?
    @State private var takingOver: RestrictedGroupCard?
    @State private var busy = false
    @State private var failure: String?

    private var owed: [RestrictedGroupCard] { groups.filter { $0.manager && $0.rotationOwed } }

    var body: some View {
        Group {
            if !groups.isEmpty {
                CardSection("Restricted groups") {
                    Text("Parts of this vault with their own key. Only the people in a group can read its hosts.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                    if let warning = owedText {
                        RowDivider(inset: 0)
                        Label(warning, systemImage: "exclamationmark.triangle")
                            .font(.footnote)
                            .foregroundStyle(.orange)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 10)
                    }
                    if groups.contains(where: { $0.canTakeOver }) {
                        RowDivider(inset: 0)
                        Text("A group you're in has no manager left in this vault. You can take it over to add people and rotate its key.")
                            .font(.footnote)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 10)
                    }
                    ForEach(groups, id: \.id) { g in
                        RowDivider()
                        CardRow(title: label(g), subtitle: subtitle(g)) {
                            SymbolTile(systemImage: "lock")
                        } trailing: {
                            if g.manager && g.rotationOwed {
                                Button("Rotate key") { confirm = g }
                                    .buttonStyle(.borderedProminent)
                                    .tint(.orange)
                                    .controlSize(.small)
                                    .disabled(!g.unlocked || busy)
                                    .accessibilityIdentifier("restrictedGroup.rotate")
                            } else if g.canTakeOver {
                                Button("Take over") { takingOver = g }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                    .disabled(busy)
                                    .accessibilityIdentifier("restrictedGroup.takeOver")
                            }
                        }
                    }
                    if let failure {
                        RowDivider(inset: 0)
                        Text(failure)
                            .font(.footnote)
                            .foregroundStyle(.red)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 10)
                    }
                }
            }
        }
        .task(id: vaultId) { await load() }
        .confirmationDialog(
            confirm.map { "Rotate the key of \(label($0))?" } ?? "",
            isPresented: Binding(get: { confirm != nil }, set: { if !$0 { confirm = nil } }),
            titleVisibility: .visible,
            presenting: confirm
        ) { g in
            Button("Rotate key", role: .destructive) { rotate(g) }
        } message: { _ in
            Text("Everything in the group is re-encrypted with a new key and sealed to the people still in it. Whoever left keeps only what they could already read.")
        }
        .confirmationDialog(
            takingOver.map { "Take over \(label($0))?" } ?? "",
            isPresented: Binding(get: { takingOver != nil }, set: { if !$0 { takingOver = nil } }),
            titleVisibility: .visible,
            presenting: takingOver
        ) { g in
            Button("Take over") { takeOver(g) }
        } message: { _ in
            Text("Every manager of this group has left the vault. You become its manager, and the managers who left are taken out of it. Everyone in the group sees that you took it over. Rotate its key afterwards.")
        }
    }

    private var owedText: String? {
        switch owed.count {
        case 0: return nil
        case 1: return "Someone left \(label(owed[0])). Rotate its key so they can't read what changes from now on."
        default: return "Someone left \(owed.count) groups you manage. Rotate their keys so they can't read what changes from now on."
        }
    }

    private func label(_ g: RestrictedGroupCard) -> String { g.name ?? "Locked group" }

    private func subtitle(_ g: RestrictedGroupCard) -> String {
        var parts = ["\(g.members) people · key version \(g.keyVersion)"]
        if g.manager { parts.append("You manage") }
        if g.rotationOwed && !g.manager { parts.append("Rotation owed") }
        if let who = g.takenOverBy { parts.append("Taken over by \(who) after its managers left") }
        return parts.joined(separator: " · ")
    }

    private func load() async {
        let app = model.repository.app
        let id = vaultId
        // Reads the names from the server: off the main actor.
        let result = await Task.detached { try? app.restrictedGroups(vaultId: id) }.value
        if let result { groups = result }
    }

    private func takeOver(_ g: RestrictedGroupCard) {
        takingOver = nil
        busy = true
        let app = model.repository.app
        let vaultId = vaultId
        let groupId = g.id
        Task {
            let message: String? = await Task.detached {
                do {
                    try app.takeOverRestrictedGroup(vaultId: vaultId, id: groupId)
                    return nil
                } catch {
                    return userMessage(for: error)
                }
            }.value
            failure = message
            busy = false
            await load()
        }
    }

    private func rotate(_ g: RestrictedGroupCard) {
        confirm = nil
        busy = true
        let app = model.repository.app
        let vaultId = vaultId
        let groupId = g.id
        Task {
            let message: String? = await Task.detached {
                do {
                    try app.rotateRestrictedGroup(vaultId: vaultId, id: groupId)
                    return nil
                } catch {
                    return userMessage(for: error)
                }
            }.value
            failure = message
            busy = false
            await load()
        }
    }
}
