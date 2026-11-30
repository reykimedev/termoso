import SwiftUI

/// Explanations behind the "?" buttons. Same wording as the desktop app
/// (apps/desktop/src/help/topics.ts) and Android (res/values/help.xml).
enum HelpTopic {
    case postQuantum

    var title: String {
        switch self {
        case .postQuantum: "Post-quantum key exchange"
        }
    }

    var body: String {
        switch self {
        case .postQuantum:
            """
            Uses a hybrid of ML-KEM and X25519 when the server offers it. Traffic recorded today then stays safe even if quantum computers later break X25519.

            Servers that don't offer it get the classical key exchange, so leaving it on costs nothing.
            """
        }
    }
}

/// Small "?" that opens a short explanation of the setting next to it.
struct HelpButton: View {
    let topic: HelpTopic
    @State private var open = false

    var body: some View {
        Button {
            open = true
        } label: {
            Image(systemName: "questionmark.circle")
                .foregroundStyle(.secondary)
        }
        // Inside a Form row a plain button would take the whole row's taps.
        .buttonStyle(.borderless)
        .accessibilityLabel("Help: \(topic.title)")
        .alert(topic.title, isPresented: $open) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(topic.body)
        }
    }
}
