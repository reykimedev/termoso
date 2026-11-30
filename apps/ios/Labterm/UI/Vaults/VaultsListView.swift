import SwiftUI
import LabtermCore

/// Profile → All vaults: pinned first, then the rest. A row opens the
/// vault's settings page.
struct VaultsListView: View {
    @Bindable var model: VaultsModel

    var body: some View {
        Form {
            if !model.pinnedVaults.isEmpty {
                Section("Pinned") { rows(model.pinnedVaults) }
            }
            if !model.unpinnedVaults.isEmpty {
                Section("Vaults") { rows(model.unpinnedVaults) }
            }
        }
        .scrollContentBackground(.hidden)
        .pageBackground()
        .navigationTitle("All vaults")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func rows(_ list: [VaultInfo]) -> some View {
        ForEach(list, id: \.id) { vault in
            NavigationLink {
                VaultSettingsView(model: model, vaultId: vault.id)
            } label: {
                HStack(spacing: 12) {
                    VaultAvatar(vault: vault, size: 32)
                    Text(vaultDisplayName(vault))
                }
            }
            .accessibilityIdentifier("settings.vault.\(vault.id)")
        }
    }
}
