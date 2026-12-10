import init, * as wasm from "./pkg/labterm_wasm";
import wasmUrl from "./pkg/labterm_wasm_bg.wasm?url";

export type {
  AccountSuite2Keys,
  GeneratedKemKeyPair,
  GeneratedKeyPair,
  NewAccountKeys,
  RecoveryRotation,
} from "./pkg/labterm_wasm";

let ready: Promise<void> | null = null;

/** Loads the WebAssembly module once; safe to call repeatedly. */
export function loadCrypto(): Promise<void> {
  ready ??= init({ module_or_path: wasmUrl }).then(() => undefined);
  return ready;
}

export function protocolVersion(): string {
  return wasm.protocol_version();
}

export interface RegistrationOutput {
  upload: string;
  exportKey: string;
  /** Suite 2 (P-384) upload and export key, when the server answered the suite 2 request. */
  upload2?: string;
  exportKey2?: string;
}

export interface LoginOutput {
  finalization: string;
  exportKey: string;
  /** OPAQUE suite the server answered in: 2 means `exportKey` is a suite 2 export key. */
  suite: 1 | 2;
}

/** One password run through OPAQUE suite 1 and suite 2 (P-384) at once. */
export interface RegistrationStep {
  request: string;
  request2: string;
  /** `response2` is the server's `opaque_response_v2`; servers without suite 2 send none. */
  finish(response: string, response2?: string | null): RegistrationOutput;
}

export interface LoginStep {
  request: string;
  request2: string;
  /** Finish in the suite the server named (`opaque_suite`, absent = 1). */
  finish(response: string, suite?: number | null): LoginOutput;
}

/** OPAQUE identifier: the server binds registration records to the lowercase e-mail. */
export function opaqueUserId(email: string): string {
  return email.trim().toLowerCase();
}

export function beginRegistration(password: string, email: string): RegistrationStep {
  const state = new wasm.OpaqueRegistration(password);
  const state2 = new wasm.OpaqueRegistration2(password);
  return {
    request: state.request,
    request2: state2.request,
    finish(response, response2) {
      const id = opaqueUserId(email);
      const out = state.finish(password, id, response);
      const result: RegistrationOutput = { upload: out.upload, exportKey: out.export_key };
      out.free();
      state.free();
      if (response2) {
        const out2 = state2.finish(password, id, response2);
        result.upload2 = out2.upload;
        result.exportKey2 = out2.export_key;
        out2.free();
      }
      state2.free();
      return result;
    },
  };
}

/** Suite 2 registration alone: moving an account whose suite 1 record stays as it is. */
export function beginSuite2Registration(
  password: string,
  email: string,
): { request: string; finish(response: string): { upload: string; exportKey: string } } {
  const state = new wasm.OpaqueRegistration2(password);
  return {
    request: state.request,
    finish(response) {
      try {
        const out = state.finish(password, opaqueUserId(email), response);
        const result = { upload: out.upload, exportKey: out.export_key };
        out.free();
        return result;
      } finally {
        state.free();
      }
    },
  };
}

export function beginLogin(password: string, email: string): LoginStep {
  const state = new wasm.OpaqueLogin(password);
  const state2 = new wasm.OpaqueLogin2(password);
  return {
    request: state.request,
    request2: state2.request,
    finish(response, suite) {
      const id = opaqueUserId(email);
      try {
        if (suite === 2) {
          const out = state2.finish(password, id, response);
          const result = {
            finalization: out.finalization,
            exportKey: out.export_key,
            suite: 2 as const,
          };
          out.free();
          return result;
        }
        if (suite != null && suite !== 1) throw new Error(`Unknown OPAQUE suite ${suite}`);
        const out = state.finish(password, id, response);
        const result = {
          finalization: out.finalization,
          exportKey: out.export_key,
          suite: 1 as const,
        };
        out.free();
        return result;
      } finally {
        state.free();
        state2.free();
      }
    },
  };
}

export const createAccountKeys = wasm.create_account_keys;
export const unlockAccount = wasm.unlock_account;
export const unlockAccount2 = wasm.unlock_account2;
export const unlockWithRecovery = wasm.unlock_with_recovery;
export const rewrapPrivateKey = wasm.rewrap_private_key;
export const rewrapPrivateKey2 = wasm.rewrap_private_key2;
export const rotateRecovery = wasm.rotate_recovery;
export const accountSuite2Keys = wasm.account_suite2_keys;
export const hasSuite2Seed = wasm.has_suite2_seed;
export const recoveryVerifier = wasm.recovery_verifier;
export const recoveryWords = wasm.recovery_words;
export const publicKeyOf = wasm.public_key_of;
export const generateKeyPair = wasm.generate_key_pair;
export const generateKemKeyPair = wasm.generate_kem_key_pair;
export const vaultKeyCommitment = wasm.vault_key_commitment;
export const generateVaultKey = wasm.generate_vault_key;
export const sealVaultKey = wasm.seal_vault_key;
export const sealVaultKeySelf = wasm.seal_vault_key_self;
export const sealVaultKeyTo = wasm.seal_vault_key_to;
export const sealVaultKeySelfFor = wasm.seal_vault_key_self_for;
export const ownKemPublicKey = wasm.own_kem_public_key;
export const openVaultKey = wasm.open_vault_key;
export const sealedKeyIsSelf = wasm.sealed_key_is_self;
export const encryptField = wasm.encrypt_field;
export const decryptField = wasm.decrypt_field;
export const encryptEntity = wasm.encrypt_entity;
export const decryptEntity = wasm.decrypt_entity;
export const encryptLabeled = wasm.encrypt_labeled;
export const decryptLabeled = wasm.decrypt_labeled;
