//! Windows: security keys through the Windows WebAuthn API.
//!
//! Since Windows 10 1903 an unelevated process cannot open FIDO HID devices,
//! so [`super::usb`] finds nothing there. `webauthn.dll` can: it shows the
//! Windows Security dialog, which picks the key and asks for the PIN and
//! the touch itself. OpenSSH for Windows (libfido2's `winhello`) goes the
//! same way. The WebAuthn API has no credential management, so loading
//! resident keys still needs the HID path (an elevated Labterm).

use super::{
    AssertionData, Fido2Device, Fido2Error, GenerateOptions, SkAlgorithm, SkHandle,
    ctap::attested_credential, signature_blob, sk_material,
};
use crate::error::Result;
use crate::keys::KeyMaterial;
use labterm_winhello as wh;
use russh::keys::ssh_key::PrivateKey;

/// Device path that stands for "whatever key the Windows dialog picks".
pub const DEVICE_PATH: &str = "windows://hello";

/// Whether to go through `webauthn.dll`: on Windows when the API is there.
pub fn available() -> bool {
    wh::api_version().is_some()
}

/// Whether `device` (a path from `list_devices`, `None` = default) means
/// the Windows dialog.
pub fn selected(device: Option<&str>) -> bool {
    available() && device.is_none_or(|d| d == DEVICE_PATH)
}

/// The pseudo-device the UI lists for the Windows dialog.
pub fn device() -> Fido2Device {
    Fido2Device {
        path: DEVICE_PATH.into(),
        product: "Windows Security".into(),
        vendor_id: 0,
        product_id: 0,
        aaguid: None,
        // Windows asks for the PIN itself.
        pin_set: None,
        resident_keys: true,
        algorithms: vec![SkAlgorithm::EcdsaP256, SkAlgorithm::Ed25519],
        versions: Vec::new(),
    }
}

impl From<wh::Error> for Fido2Error {
    fn from(e: wh::Error) -> Self {
        match e {
            wh::Error::Unavailable => Fido2Error::NoDevice,
            wh::Error::Cancelled => Fido2Error::Denied,
            wh::Error::Other(m) => Fido2Error::Other(m),
        }
    }
}

fn uv(required: bool) -> wh::UserVerification {
    if required {
        wh::UserVerification::Required
    } else {
        wh::UserVerification::Discouraged
    }
}

/// Sign SSH `data` with the key behind `key`. Windows hashes the client
/// data with SHA-256, which gives exactly OpenSSH's `SHA256(data)`
/// clientDataHash. A touch is always asked for; the API cannot skip it.
pub fn sign(key: &PrivateKey, data: &[u8]) -> Result<Vec<u8>> {
    let handle = SkHandle::of(key)?;
    let a = wh::get_assertion(&wh::GetAssertion {
        rp_id: &handle.application,
        client_data: data,
        credential_id: &handle.key_handle,
        user_verification: uv(handle.wants_uv()),
    })
    .map_err(Fido2Error::from)?;
    signature_blob(
        handle.algorithm,
        &AssertionData {
            auth_data: a.auth_data,
            signature: a.signature,
        },
    )
}

/// Answer a relying party's WebAuthn `options` (account sign-in) through
/// the Windows dialog, which asks for the PIN itself when the key needs one.
pub fn webauthn_assert(
    options: &super::webauthn::RequestOptions,
    origin: &str,
) -> std::result::Result<serde_json::Value, Fido2Error> {
    super::webauthn::check_rp_id(options.rp_id(), origin)?;
    let (client_data_json, _) =
        super::webauthn::client_data("webauthn.get", options.challenge(), origin);
    let a = wh::webauthn_get(
        options.rp_id(),
        &client_data_json,
        &options.allowed_credentials(),
        uv(options.requires_user_verification()),
    )?;
    Ok(super::webauthn::assertion_json(
        a.credential_id,
        a.auth_data,
        client_data_json,
        a.signature,
        a.user_id,
    ))
}

/// Mint an account security key for a relying party's WebAuthn creation
/// `options` through the Windows dialog: `RegisterPublicKeyCredential`
/// JSON with `none` attestation.
pub fn webauthn_register(
    options: &super::webauthn::CreationOptions,
    origin: &str,
) -> std::result::Result<serde_json::Value, Fido2Error> {
    let rp_id = options.rp_id(origin)?;
    super::webauthn::check_rp_id(&rp_id, origin)?;
    let (client_data_json, _) =
        super::webauthn::client_data("webauthn.create", options.challenge(), origin);
    let algorithms = options.algorithms();
    let cose_alg = if algorithms.contains(&-7) || !algorithms.contains(&-8) {
        -7
    } else {
        -8
    };
    let made = wh::make_credential(&wh::MakeCredential {
        rp_id: &rp_id,
        user_id: options.user_id(),
        user_name: options.user_name(),
        client_data: &client_data_json,
        cose_alg,
        resident: options.resident(),
        user_verification: uv(options.requires_user_verification()),
        hmac_secret: false,
    })?;
    Ok(super::webauthn::registration_json(
        made.credential_id,
        &made.auth_data,
        client_data_json,
        "usb",
    ))
}

/// Create a credential through the Windows dialog and wrap it as an
/// OpenSSH `sk-*` key.
pub fn generate(opts: &GenerateOptions) -> Result<KeyMaterial> {
    let application = opts.application()?;
    let challenge: [u8; 32] = rand::random();
    let made = wh::make_credential(&wh::MakeCredential {
        rp_id: application,
        user_id: &opts.user_id(),
        user_name: opts.user_name(),
        client_data: &challenge,
        cose_alg: opts.algorithm.cose_alg() as i32,
        resident: opts.resident,
        user_verification: uv(opts.user_verification),
        hmac_secret: false,
    })
    .map_err(Fido2Error::from)?;
    let mut cred = attested_credential(&made.auth_data)?;
    if !made.credential_id.is_empty() {
        cred.id = made.credential_id;
    }
    sk_material(
        opts.algorithm,
        &cred,
        application,
        opts.flags(),
        &opts.comment,
        opts.passphrase.as_deref().map(|p| p.as_str()),
    )
}

/// Whether security keys can unlock the vault through `webauthn.dll`
/// (hmac-secret salts need API version 4, Windows 11).
pub fn hmac_available() -> bool {
    wh::api_version().is_some_and(|v| v >= 4)
}

/// Make a non-resident credential with `hmac-secret` for `rp_id` through
/// the Windows dialog (Windows asks for the PIN itself when the key has
/// one). Returns its id.
pub fn hmac_secret_credential(rp_id: &str, user_name: &str) -> Result<Vec<u8>> {
    let challenge: [u8; 32] = rand::random();
    let user_id: [u8; 16] = rand::random();
    let made = wh::make_credential(&wh::MakeCredential {
        rp_id,
        user_id: &user_id,
        user_name,
        client_data: &challenge,
        cose_alg: SkAlgorithm::EcdsaP256.cose_alg() as i32,
        resident: false,
        user_verification: wh::UserVerification::Discouraged,
        hmac_secret: true,
    })
    .map_err(Fido2Error::from)?;
    if !made.credential_id.is_empty() {
        return Ok(made.credential_id);
    }
    Ok(attested_credential(&made.auth_data)?.id)
}

/// `hmac-secret` from whichever of `credentials` (id, salt) the key picked
/// in the Windows dialog holds: that credential's id and the output.
pub fn hmac_secret(
    rp_id: &str,
    credentials: &[(&[u8], &[u8; 32])],
) -> Result<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>)> {
    let (id, secret) = wh::hmac_secret(rp_id, credentials).map_err(Fido2Error::from)?;
    Ok((id, zeroize::Zeroizing::new(secret)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialog_errors_are_typed() {
        assert_eq!(Fido2Error::from(wh::Error::Cancelled), Fido2Error::Denied);
        assert_eq!(
            Fido2Error::from(wh::Error::Unavailable),
            Fido2Error::NoDevice
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn only_on_windows() {
        assert!(!available());
        assert!(!selected(None));
        assert!(!selected(Some(DEVICE_PATH)));
    }
}
