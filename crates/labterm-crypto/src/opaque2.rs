//! OPAQUE suite 2 (decision 0003, `docs/CNSA2_PASSWORDS.md`): the same protocol and
//! API as [`crate::opaque`], with
//!
//! | Part | Suite 1 ([`crate::opaque`]) | Suite 2 (this module) |
//! | --- | --- | --- |
//! | OPRF | ristretto255-SHA512 | P384-SHA384 (RFC 9497) |
//! | Key exchange | 3DH, ristretto255, SHA-512 | 3DH, P-384, SHA-384 |
//! | Key stretching | Argon2id (64 MiB, 3 passes) | PBKDF2-HMAC-SHA-512 and Argon2id, HKDF-SHA-384 ([`CombinedKsf`]) |
//! | Export key | 64 bytes | 48 bytes |
//!
//! P-384 is CNSA 1.0, the interim choice until a post-quantum aPAKE is standardised.
//! A suite 2 record and a suite 1 record are not interchangeable: the server stores
//! which suite a record belongs to, and clients move an account to suite 2 by
//! registering again after a suite 1 sign-in.

use opaque_ke::ciphersuite::CipherSuite;
use opaque_ke::errors::InternalError;
use opaque_ke::generic_array::{ArrayLength, GenericArray};
use opaque_ke::ksf::Ksf;
use opaque_ke::rand::rngs::OsRng;
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, RegistrationRequest, RegistrationResponse, RegistrationUpload, ServerLogin,
    ServerLoginParameters, ServerRegistration, ServerSetup,
};
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::encoding::{b64, unb64};
use crate::opaque::{ids, oe};
use crate::password::{self, PBKDF2_SALT_LEN, PasswordKdfParams, Purpose};

/// The Labterm OPAQUE cipher suite 2.
pub struct Suite;

impl CipherSuite for Suite {
    type OprfCs = p384::NistP384;
    type KeyExchange = opaque_ke::TripleDh<p384::NistP384, sha2::Sha384>;
    type Ksf = CombinedKsf;
}

pub use crate::opaque::SERVER_ID;

/// Salts of the key stretching function. OPAQUE's KSF has no salt of its own: its
/// input is the OPRF output, which is already unique per password, user and server
/// key (opaque-ke's Argon2id KSF uses a zero salt the same way).
const KSF_PBKDF2_SALT: [u8; PBKDF2_SALT_LEN] = [0; PBKDF2_SALT_LEN];
const KSF_ARGON2_SALT: [u8; password::ARGON2_SALT_LEN] = [0; password::ARGON2_SALT_LEN];

/// PBKDF2-HMAC-SHA-512 and Argon2id side by side over the OPRF output, combined
/// with HKDF-SHA-384 ([`crate::password`]). The costs are part of the suite: they
/// are fixed here, not stored, and changing them breaks every suite 2 sign-in.
#[derive(Default)]
pub struct CombinedKsf;

impl CombinedKsf {
    /// 210,000 PBKDF2 iterations, Argon2id at 64 MiB, 3 passes, 1 lane.
    pub const PARAMS: PasswordKdfParams = PasswordKdfParams {
        pbkdf2_iterations: password::MIN_PBKDF2_ITERATIONS,
        argon2_m_cost: 64 * 1024,
        argon2_t_cost: 3,
        argon2_p_cost: 1,
    };

    /// The stretching itself, for tests and reference vectors.
    pub fn stretch(input: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
        let a = password::pbkdf2(input, &KSF_PBKDF2_SALT, Self::PARAMS.pbkdf2_iterations)?;
        let b = password::argon2id(input, &KSF_ARGON2_SALT, &Self::PARAMS)?;
        password::combine_into(&a, &b, &KSF_PBKDF2_SALT, Purpose::Opaque, out)
    }
}

impl Ksf for CombinedKsf {
    fn hash<L: ArrayLength<u8>>(
        &self,
        input: GenericArray<u8, L>,
    ) -> Result<GenericArray<u8, L>, InternalError> {
        let mut out = GenericArray::default();
        Self::stretch(&input, &mut out).map_err(|_| InternalError::KsfError)?;
        Ok(out)
    }
}

// ───────────────────────────── server ─────────────────────────────

/// Long-lived server keying material (OPRF seed + server key pair).
/// Generated once per deployment and stored encrypted at rest.
pub struct Server {
    setup: ServerSetup<Suite>,
}

impl Server {
    /// Generate fresh server setup.
    pub fn generate() -> Self {
        Self {
            setup: ServerSetup::<Suite>::new(&mut OsRng),
        }
    }

    /// Serialize to bytes for storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.setup.serialize().to_vec()
    }

    /// Restore from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self {
            setup: ServerSetup::<Suite>::deserialize(bytes).map_err(oe)?,
        })
    }

    /// Registration step 2: answer the client's registration request.
    pub fn registration_start(
        &self,
        user_id: &str,
        request_b64: &str,
    ) -> Result<String, CryptoError> {
        let req = RegistrationRequest::<Suite>::deserialize(&unb64(request_b64)?).map_err(oe)?;
        let res =
            ServerRegistration::<Suite>::start(&self.setup, req, user_id.as_bytes()).map_err(oe)?;
        Ok(b64(&res.message.serialize()))
    }

    /// Registration step 4: turn the client's upload into the record to store.
    pub fn registration_finish(upload_b64: &str) -> Result<Vec<u8>, CryptoError> {
        let upload = RegistrationUpload::<Suite>::deserialize(&unb64(upload_b64)?).map_err(oe)?;
        Ok(ServerRegistration::<Suite>::finish(upload)
            .serialize()
            .to_vec())
    }

    /// Login step 2. `record` is `None` for unknown users (a fake response is
    /// produced so user enumeration is not possible). Returns
    /// `(credential_response_b64, server_state_bytes)`; keep the state for
    /// [`Server::login_finish`].
    pub fn login_start(
        &self,
        user_id: &str,
        record: Option<&[u8]>,
        request_b64: &str,
    ) -> Result<(String, Vec<u8>), CryptoError> {
        let record = match record {
            Some(r) => Some(ServerRegistration::<Suite>::deserialize(r).map_err(oe)?),
            None => None,
        };
        let req = CredentialRequest::<Suite>::deserialize(&unb64(request_b64)?).map_err(oe)?;
        let res = ServerLogin::start(
            &mut OsRng,
            &self.setup,
            record,
            req,
            user_id.as_bytes(),
            ServerLoginParameters {
                context: None,
                identifiers: ids(user_id),
            },
        )
        .map_err(oe)?;
        Ok((
            b64(&res.message.serialize()),
            res.state.serialize().to_vec(),
        ))
    }

    /// Login step 4: verify the client's finalization. Returns the session key.
    pub fn login_finish(
        user_id: &str,
        state: &[u8],
        finalization_b64: &str,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let state = ServerLogin::<Suite>::deserialize(state).map_err(oe)?;
        let fin =
            CredentialFinalization::<Suite>::deserialize(&unb64(finalization_b64)?).map_err(oe)?;
        let res = state
            .finish(
                fin,
                ServerLoginParameters {
                    context: None,
                    identifiers: ids(user_id),
                },
            )
            .map_err(oe)?;
        Ok(Zeroizing::new(res.session_key.to_vec()))
    }
}

/// HKDF-SHA-384 label of the suite 2 account KEK.
pub const ACCOUNT_KEK_LABEL: &[u8] = b"labterm/v2/account-kek";

/// The account KEK of a suite 2 password: HKDF-SHA-384 of the 48-byte export
/// key with [`ACCOUNT_KEK_LABEL`] and no salt. Wrap the account secret under it
/// with [`crate::suite2::encrypt`] (a v2 envelope) and
/// [`crate::aead::Aad::account_private_key`].
pub fn account_kek(export_key: &[u8]) -> Result<crate::keys::SymmetricKey, CryptoError> {
    let mut key = Zeroizing::new([0u8; 32]);
    crate::suite2::hkdf(export_key, &[], ACCOUNT_KEK_LABEL, key.as_mut_slice())?;
    Ok(crate::keys::SymmetricKey::from_bytes(*key))
}

// ───────────────────────────── client ─────────────────────────────

/// Client-side registration state between step 1 and step 3.
pub struct ClientRegistrationState {
    state: ClientRegistration<Suite>,
}

/// Result of finishing registration on the client.
pub struct ClientRegistrationOutput {
    /// Base64 `RegistrationUpload` to send to the server.
    pub upload_b64: String,
    /// 48-byte export key — derive the account KEK from it. Never send it.
    pub export_key: Zeroizing<Vec<u8>>,
}

/// Registration step 1. Returns `(request_b64, state)`.
pub fn client_registration_start(
    password: &[u8],
) -> Result<(String, ClientRegistrationState), CryptoError> {
    let res = ClientRegistration::<Suite>::start(&mut OsRng, password).map_err(oe)?;
    Ok((
        b64(&res.message.serialize()),
        ClientRegistrationState { state: res.state },
    ))
}

/// Registration step 3.
pub fn client_registration_finish(
    state: ClientRegistrationState,
    password: &[u8],
    user_id: &str,
    response_b64: &str,
) -> Result<ClientRegistrationOutput, CryptoError> {
    let resp = RegistrationResponse::<Suite>::deserialize(&unb64(response_b64)?).map_err(oe)?;
    let ksf = CombinedKsf;
    let res = state
        .state
        .finish(
            &mut OsRng,
            password,
            resp,
            ClientRegistrationFinishParameters::new(ids(user_id), Some(&ksf)),
        )
        .map_err(oe)?;
    Ok(ClientRegistrationOutput {
        upload_b64: b64(&res.message.serialize()),
        export_key: Zeroizing::new(res.export_key.to_vec()),
    })
}

/// Client-side login state between step 1 and step 3.
pub struct ClientLoginState {
    state: ClientLogin<Suite>,
}

impl ClientLoginState {
    /// Serialize (e.g. to hold across an async boundary in a foreign runtime).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.state.serialize().to_vec()
    }

    /// Restore.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self {
            state: ClientLogin::<Suite>::deserialize(bytes).map_err(oe)?,
        })
    }
}

/// Result of finishing login on the client.
pub struct ClientLoginOutput {
    /// Base64 `CredentialFinalization` to send to the server.
    pub finalization_b64: String,
    /// Shared session key (matches the server's).
    pub session_key: Zeroizing<Vec<u8>>,
    /// 48-byte export key — same value as at registration for the same password.
    pub export_key: Zeroizing<Vec<u8>>,
}

/// Login step 1. Returns `(request_b64, state)`.
pub fn client_login_start(password: &[u8]) -> Result<(String, ClientLoginState), CryptoError> {
    let res = ClientLogin::<Suite>::start(&mut OsRng, password).map_err(oe)?;
    Ok((
        b64(&res.message.serialize()),
        ClientLoginState { state: res.state },
    ))
}

/// Login step 3. Fails if the password is wrong (the server learns nothing).
pub fn client_login_finish(
    state: ClientLoginState,
    password: &[u8],
    user_id: &str,
    response_b64: &str,
) -> Result<ClientLoginOutput, CryptoError> {
    let resp = CredentialResponse::<Suite>::deserialize(&unb64(response_b64)?).map_err(oe)?;
    let ksf = CombinedKsf;
    let res = state
        .state
        .finish(
            &mut OsRng,
            password,
            resp,
            ClientLoginFinishParameters::new(None, ids(user_id), Some(&ksf)),
        )
        .map_err(|_| CryptoError::Opaque("invalid credentials".into()))?;
    Ok(ClientLoginOutput {
        finalization_b64: b64(&res.message.serialize()),
        session_key: Zeroizing::new(res.session_key.to_vec()),
        export_key: Zeroizing::new(res.export_key.to_vec()),
    })
}

#[cfg(test)]
mod tests;
