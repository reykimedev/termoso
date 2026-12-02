// Texts behind the "?" buttons. Android (res/values/help.xml) and iOS
// (UI/Components/HelpButton.swift) carry the same wording for the topics their screens
// have; change them together.

import { msg } from "@/i18n";

export interface HelpText {
  title: string;
  /** Paragraphs, shown in order. */
  body: string[];
}

export const HELP = {
  accountKeyPin: {
    title: msg("Why the PIN?"),
    body: [
      msg(
        "Signing in to your account with a security key checks the key's PIN as well as the touch, so someone who takes your key still can't sign in as you.",
      ),
      msg(
        "The PIN lives on the key, not in Labterm or on the server. After 3 wrong PINs, unplug the key and plug it in again. After 8 wrong PINs in a row the key locks and has to be reset, which deletes everything stored on it.",
      ),
      msg(
        "Unlocking Labterm needs only a touch. So do SSH keys, unless you turn on Require PIN for one.",
      ),
    ],
  },
  sshKeyTouch: {
    title: msg("Require touch"),
    body: [
      msg(
        "The key signs only after you touch it, so malware on this device can't use it quietly in the background.",
      ),
      msg("Leave it on unless a script has to connect without you."),
    ],
  },
  sshKeyPin: {
    title: msg("Require PIN"),
    body: [
      msg(
        "Every connection asks for the key's PIN as well as a touch. A lost or stolen key is useless without the PIN.",
      ),
      msg(
        "A server can insist on this with the verify-required option in authorized_keys. Most people leave it off: the touch is enough and the key stays quick to use.",
      ),
    ],
  },
  sshKeyResident: {
    title: msg("Resident key"),
    body: [
      msg(
        "The key keeps the credential itself, so you can load it on another computer or phone with the PIN and nothing else.",
      ),
      msg(
        "Off, the key also needs the key handle stored in your vault, and the key alone can't be used for SSH. Keys have room for only a few resident credentials.",
      ),
    ],
  },
  unlockKey: {
    title: msg("Security keys for unlocking"),
    body: [
      msg(
        "A security key can open Labterm instead of a password. It needs only a touch: the key proves it is present and gives Labterm the secret that opens the vault on this device.",
      ),
      msg("The PIN may be asked once while adding the key, never to unlock."),
      msg(
        "Add a second key and keep it somewhere safe. If you lose every way in, only an encrypted backup or signing in to sync gets your data back.",
      ),
    ],
  },
  masterPassword: {
    title: msg("Master password"),
    body: [
      msg(
        "Without a master password, the vault key sits in the OS keychain, and anyone who can sign in to your OS account can open Labterm.",
      ),
      msg(
        "With one, the key is stored only wrapped by your password. Nobody can reset it: if you forget it, only an encrypted backup or signing in to sync gets your data back.",
      ),
    ],
  },
  appLock: {
    title: msg("App lock"),
    body: [
      msg(
        "Locking needs something to check: a master password, Windows Hello or a security key. Without one, Labterm opens for anyone signed in to this computer.",
      ),
      msg(
        "A locked Labterm has closed every connection and forgotten the vault key, so nothing can be read from its memory.",
      ),
    ],
  },
  postQuantum: {
    title: msg("Post-quantum key exchange"),
    body: [
      msg(
        "Uses a hybrid of ML-KEM and X25519 when the server offers it. Traffic recorded today then stays safe even if quantum computers later break X25519.",
      ),
      msg(
        "Servers that don't offer it get the classical key exchange, so leaving it on costs nothing.",
      ),
    ],
  },
  sshId: {
    title: msg("SSH ID"),
    body: [
      msg(
        "SSH ID publishes the public keys of all your signed-in devices at one address. A host that runs the command trusts each of those devices. Private keys never leave the devices.",
      ),
      msg(
        "After you add a device or rotate keys, run the command on the host again so it gets the new list.",
      ),
    ],
  },
  vpnNetwork: {
    title: msg("VPN networks"),
    body: [
      msg(
        "Labterm joins the NetBird or Tailscale network itself, and only while a connection uses it. Nothing is installed, and the rest of this device keeps using its normal network.",
      ),
      msg("Pick the network in a host's or group's settings. Hosts without one connect as usual."),
    ],
  },
  vpnSignIn: {
    title: msg("Signing in to the network"),
    body: [
      msg(
        "Each device signs in to the network provider as you, the same way the provider's own app does.",
      ),
      msg(
        "The sign-in page opens in a private Labterm window with its own cookies, so it never shares a sign-in with your browser or the provider's own app. Use system browser if you need a passkey or your provider refuses in-app windows.",
      ),
      msg(
        "In a team vault every member signs in themselves. Setup keys aren't shared, because anyone holding one could add devices to the network.",
      ),
    ],
  },
  accessRules: {
    title: msg("Access rules"),
    body: [
      msg(
        "Rules decide what a role, a member or an IdP group sees in this vault: hidden, connect-only (use a host without seeing its password or key), read-only or editable.",
      ),
      msg(
        "They keep a vault tidy, but they aren't encryption: every member holds the vault key. Put hosts that some people must never see in a separate vault.",
      ),
    ],
  },
} satisfies Record<string, HelpText>;

export type HelpTopic = keyof typeof HELP;
