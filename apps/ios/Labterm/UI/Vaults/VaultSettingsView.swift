import SwiftUI
import LabtermCore

/// A vault's own settings page: its look, whether it is pinned, and the
/// access overview. Reached from the gear on the vault card and from a
/// long press on a tile in the vault bar. iOS has no team screens yet, so
/// team vaults show their access level and point to another client for
/// member changes.
struct VaultSettingsView: View {
    @Bindable var model: VaultsModel
    let vaultId: String

    private var vault: VaultInfo? { model.vaults.first { $0.id == vaultId } }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                if let vault {
                    header(vault)
                    CardSection("General") {
                        if model.canStyle(vault) {
                            NavigationLink {
                                IconColorPicker(
                                    icon: Binding(
                                        get: { self.vault?.icon },
                                        set: { model.setVaultStyle(vault, color: self.vault?.color, icon: $0) }
                                    ),
                                    color: Binding(
                                        get: { self.vault?.color },
                                        set: { model.setVaultStyle(vault, color: $0, icon: self.vault?.icon) }
                                    ),
                                    automaticLabel: "Default",
                                    preview: { _, _ in
                                        AnyView(self.vault.map { VaultAvatar(vault: $0, size: 64) })
                                    }
                                )
                            } label: {
                                CardRow(title: "Icon and colour", subtitle: "Shown on this vault's tile in every app", chevron: true) {
                                    SymbolTile(systemImage: "paintpalette")
                                }
                            }
                            .buttonStyle(.plain)
                            .accessibilityIdentifier("vaultSettings.style")
                            RowDivider()
                        }
                        Toggle(isOn: Binding(
                            get: { model.isPinned(vault.id) },
                            set: { _ in model.togglePin(vault.id) }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Pinned")
                                Text("Show it in the vault bar")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                        .accessibilityIdentifier("vaultSettings.pin")
                    }
                    if !vault.locked {
                        CardSection("Access") {
                            NavigationLink {
                                AccessOverviewView(model: model, vault: vault)
                            } label: {
                                CardRow(title: "Access overview", subtitle: "How each host connects, and who can see it", chevron: true) {
                                    SymbolTile(systemImage: "checkmark.shield")
                                }
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    if vault.kind == .team && !vault.locked {
                        RestrictedGroupsSection(model: model, vaultId: vault.id)
                    }
                    if vault.kind == .team {
                        Text("Members, roles and the vault key are managed on desktop, Android or Labterm Web for now.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 16)
                    }
                } else {
                    Text("This vault is no longer on this device.")
                        .foregroundStyle(.secondary)
                        .padding(32)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
        }
        .pageBackground()
        .navigationTitle("Vault settings")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func header(_ vault: VaultInfo) -> some View {
        HStack(spacing: 12) {
            VaultAvatar(vault: vault, size: 48)
            VStack(alignment: .leading, spacing: 2) {
                Text(vaultDisplayName(vault)).font(.headline)
                Text(summary(vault))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }

    private func summary(_ vault: VaultInfo) -> String {
        switch vault.kind {
        case .local: return "Only this device · not synced"
        case .personal: return "Only you · synced"
        case .team:
            let access = switch vault.access {
            case .view: "View only"
            case .edit: "Can edit"
            case .manage: "You manage this vault"
            }
            return "Team vault · \(access)" + (vault.locked ? " · key pending" : "")
        }
    }
}
