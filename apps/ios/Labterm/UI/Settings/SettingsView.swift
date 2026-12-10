import SwiftUI
import LabtermCore

/// The app's own settings pages, in the order the settings home lists them.
enum SettingsPage: String, CaseIterable, Identifiable {
    case appearance, terminal, ssh, security, about

    var id: String { rawValue }

    var title: String {
        switch self {
        case .appearance: "Appearance"
        case .terminal: "Terminal"
        case .ssh: "SSH"
        case .security: "Security"
        case .about: "About"
        }
    }

    var systemImage: String {
        switch self {
        case .appearance: "paintpalette"
        case .terminal: "terminal"
        case .ssh: "key.horizontal"
        case .security: "lock.shield"
        case .about: "info.circle"
        }
    }
}

/// Settings home: the account, all vaults, then the app's own pages, each
/// on a page of its own instead of one long form. iOS has no team screens
/// yet, so there is no Teams group.
struct SettingsView: View {
    @Environment(AppContainer.self) private var container
    let model: SettingsModel
    @Bindable var vaults: VaultsModel

    var body: some View {
        NavigationStack {
            Form {
                profileHeader
                accountSection
                suite2Section
                vaultsSection
                appSection
            }
            .scrollContentBackground(.hidden)
            .pageBackground()
            .navigationTitle("Profile")
            .navigationDestination(for: SettingsPage.self) { page in
                Form { pageContent(page) }
                    .scrollContentBackground(.hidden)
                    .pageBackground()
                    .navigationTitle(page.title)
                    .navigationBarTitleDisplayMode(.inline)
            }
            .task {
                model.load()
                await model.loadUpgrades()
            }
        }
    }

    private var vaultsSection: some View {
        Section("Vaults") {
            NavigationLink {
                VaultsListView(model: vaults)
            } label: {
                LabeledContent {
                    Text("\(vaults.vaults.count) · \(vaults.pinnedVaults.count) pinned")
                } label: {
                    Label("All vaults", systemImage: "lock.rectangle.stack")
                }
            }
            .accessibilityIdentifier("settings.vaults")
        }
    }

    private var appSection: some View {
        Section("App") {
            ForEach(SettingsPage.allCases) { page in
                NavigationLink(value: page) {
                    Label(page.title, systemImage: page.systemImage)
                }
                .accessibilityIdentifier("settings.page.\(page.rawValue)")
            }
        }
    }

    @ViewBuilder
    private func pageContent(_ page: SettingsPage) -> some View {
        switch page {
        case .appearance: appearanceSection
        case .terminal: terminalSection
        case .ssh: sshSection
        case .security: securitySection
        case .about: aboutSection
        }
    }

    /// Avatar + server line at the top, like the account card that heads the
    /// profile tab on mobile SSH clients.
    private var profileHeader: some View {
        Section {
            HStack(spacing: 14) {
                Image(systemName: "person.fill")
                    .font(.system(size: 26, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(width: 56, height: 56)
                    .background(Theme.terminalKeyActive, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                VStack(alignment: .leading, spacing: 3) {
                    Text("Not signed in")
                        .font(.headline)
                    Text(serverLabel)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(.vertical, 4)
            .accessibilityIdentifier("settings.profileHeader")
        }
    }

    private var accountSection: some View {
        Section {
            LabeledContent("Server", value: serverLabel)
            Label("Sign in", systemImage: "person.crop.circle")
                .foregroundStyle(.tertiary)
        } header: {
            Text("Account")
        } footer: {
            Text("Sign-in, end-to-end encrypted sync and teams arrive in the account milestone. Your vault already works offline.")
        }
    }

    /// CNSA 2.0 fingerprint, the suggestion to make a new recovery key
    /// after this phone gave the account its suite 2 keys, and the vaults
    /// still on classic keys with an Upgrade button.
    @ViewBuilder
    private var suite2Section: some View {
        if let s = model.suite2 {
            Section {
                if s.recoveryNudge {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Your account now has CNSA 2.0 keys. Your recovery key was made before them and cannot restore them: make a new recovery key in your web account.")
                            .font(.footnote)
                        Button("Done") { model.dismissSuite2Nudge() }
                    }
                }
                if model.upgrades.contains(where: { $0.waitingFor.isEmpty }) {
                    Text("Some of your vaults still use classic keys, which a future quantum computer could break from today's copies. Upgrade them to CNSA 2.0: Labterm makes a new vault key and re-encrypts every item.")
                        .font(.footnote)
                }
                ForEach(model.upgrades, id: \.vaultId) { v in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(v.personal ? "Personal vault" : v.name)
                            Text(v.waitingFor.isEmpty
                                 ? "Classic keys (X25519)"
                                 : "Waiting for an updated Labterm app: \(v.waitingFor.joined(separator: ", "))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(model.upgrading == v.vaultId ? "Upgrading…" : "Upgrade") {
                            Task { await model.upgrade(v) }
                        }
                        .disabled(!v.waitingFor.isEmpty || model.upgrading != nil)
                    }
                }
                if let n = model.notice {
                    Text(n).font(.footnote).foregroundStyle(.secondary)
                }
                LabeledContent("Account fingerprint") {
                    Text(s.shortFingerprint)
                        .font(.system(.footnote, design: .monospaced))
                        .textSelection(.enabled)
                        .multilineTextAlignment(.trailing)
                }
            } header: {
                Text("Post-quantum keys")
            } footer: {
                Text("Covers your classic and your CNSA 2.0 (ML-KEM-1024, ML-DSA-87) account keys. Teammates can compare it with what their app shows for you.")
            }
        }
    }

    private var serverLabel: String {
        switch container.preferences.serverChoice {
        case .cloud: "labdex cloud"
        case .selfHosted: container.preferences.selfHostedURL ?? "Self-hosted"
        case .offline, .none: "Offline"
        }
    }

    private var appearanceSection: some View {
        Section("Appearance") {
            Picker("Theme", selection: model.binding(\.appTheme, default: "system")) {
                Text("System").tag("system")
                Text("Dark").tag("dark")
                Text("Light").tag("light")
            }
            .accessibilityIdentifier("settings.theme")
            Picker("Hosts view", selection: model.binding(\.hostsView, default: "list")) {
                Text("List").tag("list")
                Text("Grid").tag("grid")
            }
        }
    }

    private var terminalSection: some View {
        Section("Terminal") {
            Stepper(value: model.binding(\.terminalFontSize, default: 14), in: 8 ... 32) {
                LabeledContent("Font size", value: "\(model.settings?.terminalFontSize ?? 14) pt")
            }
            .accessibilityIdentifier("settings.fontSize")
            Picker("Cursor", selection: model.binding(\.cursorStyle, default: "block")) {
                Text("Block").tag("block")
                Text("Underline").tag("underline")
                Text("Beam").tag("beam")
            }
            Toggle("Cursor blink", isOn: model.binding(\.cursorBlink, default: true))
            Toggle("Terminal bell", isOn: model.binding(\.terminalBell, default: true))
            Toggle("Haptic feedback", isOn: model.binding(\.hapticFeedback, default: true))
            Toggle("Keep screen on", isOn: model.binding(\.keepScreenOn, default: true))
            Toggle("Confirm before closing a session", isOn: model.binding(\.confirmCloseSession, default: true))
            Toggle("Confirm multi-line paste", isOn: model.binding(\.confirmPasteMultiline, default: true))
            Toggle("Autocomplete", isOn: model.binding(\.autocomplete, default: true))
        }
    }

    private var sshSection: some View {
        Section {
            Toggle(isOn: model.binding(\.postQuantumKex, default: true)) {
                HStack(spacing: 4) {
                    Text("Post-quantum key exchange")
                    HelpButton(topic: .postQuantum)
                }
            }
            .accessibilityIdentifier("settings.pqKex")
            Toggle("Detect OS after connecting", isOn: model.binding(\.detectOs, default: true))
            Toggle("Reconnect when the app comes back", isOn: model.binding(\.autoReconnect, default: true))
            Stepper(value: model.binding(\.keepAliveSeconds, default: 30), in: 0 ... 300, step: 5) {
                LabeledContent(
                    "Keep-alive",
                    value: (model.settings?.keepAliveSeconds ?? 30) == 0 ? "Off" : "\(model.settings?.keepAliveSeconds ?? 30) s"
                )
            }
        } header: {
            Text("SSH")
        } footer: {
            Text("Hybrid ML-KEM + X25519 key exchange is used when the server offers it, with a classical fallback otherwise.")
        }
    }

    private var securitySection: some View {
        Section {
            LabeledContent("Master key", value: "Keychain · this device only")
            Label("Lock with Face ID / Touch ID", systemImage: "faceid")
                .foregroundStyle(.tertiary)
        } header: {
            Text("Security")
        } footer: {
            Text("The vault is an encrypted SQLite database; its key lives in this device's Keychain (never synced, not included in backups). Biometric lock arrives in the next update.")
        }
    }

    private var aboutSection: some View {
        Section {
            LabeledContent("Version", value: appVersion)
            LabeledContent("Core", value: container.coreVersion)
                .accessibilityIdentifier("settings.coreVersion")
            NavigationLink {
                DebugLogView()
            } label: {
                Label("Debug log", systemImage: "ladybug")
            }
            .accessibilityIdentifier("settings.debugLog")
            Link(destination: URL(string: "https://github.com/reykimedev/termoso")!) {
                Label("Source code", systemImage: "chevron.left.forwardslash.chevron.right")
            }
            Link(destination: URL(string: "https://github.com/reykimedev/termoso/blob/main/docs/IOS_SIDELOAD.md")!) {
                Label("Installing & re-signing (7-day sideload)", systemImage: "arrow.triangle.2.circlepath")
            }
        } header: {
            Text("About")
        } footer: {
            Text("Labterm is free software with no telemetry, no analytics and no paywalls. It reports to you — not on you.")
        }
    }

    private var appVersion: String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? "dev"
        let build = info?["CFBundleVersion"] as? String ?? "0"
        return "\(version) (\(build))"
    }
}
