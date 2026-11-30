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
} satisfies Record<string, HelpText>;

export type HelpTopic = keyof typeof HELP;
