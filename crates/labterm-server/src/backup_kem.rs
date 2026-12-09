//! ML-KEM-1024 encryption of backup dumps (CNSA 2.0, `docs/CNSA2.md`).
//!
//! An *identity* is a 64-byte ML-KEM-1024 seed (base64 in a file, kept with
//! the master key); its *recipient* is the 1568-byte encapsulation key
//! (base64, safe to put in `.env`). Each dump gets a fresh 32-byte file key
//! sealed to the recipient ([`suite2::seal_key`]), and the dump is cut into
//! 1 MiB chunks, each a v2 envelope (AES-256-GCM) whose AAD names its index.
//! A last, empty chunk marked `final` makes truncation detectable.
//!
//! ```text
//! MAGIC ‖ sealed file key (1617) ‖ { u32 BE length ‖ envelope }*
//! ```

use anyhow::Context;
use labterm_crypto::aead::Aad;
use labterm_crypto::encoding::{b64, unb64};
use labterm_crypto::keys::SymmetricKey;
use labterm_crypto::suite2::{self, KemKeyPair, KemPublicKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// File magic, version 1 of this framing.
pub const MAGIC: &[u8; 20] = b"LABTERM-KEM-BACKUP1\n";
/// Plaintext bytes per chunk.
const CHUNK: usize = 1 << 20;
/// Envelope overhead: version byte, salt, tag.
const OVERHEAD: usize = 1 + suite2::SALT_LEN + suite2::TAG_LEN;
/// Binds the sealed file key to this use.
const CONTEXT: &[u8] = b"labterm/v2/backup";

/// A fresh identity (base64 seed) and its recipient (base64 public key).
pub fn keygen() -> (Zeroizing<String>, String) {
    let pair = KemKeyPair::generate();
    (
        Zeroizing::new(b64(pair.seed())),
        b64(&pair.public().to_bytes()),
    )
}

/// Parse a recipient (base64 ML-KEM-1024 encapsulation key).
pub fn recipient(s: &str) -> anyhow::Result<KemPublicKey> {
    let bytes = unb64(s.trim()).context("the ML-KEM recipient is not base64")?;
    KemPublicKey::from_bytes(&bytes).context("not an ML-KEM-1024 public key")
}

/// Parse an identity (base64 seed, as `backup-keygen` writes it).
pub fn identity(s: &str) -> anyhow::Result<KemKeyPair> {
    let bytes = Zeroizing::new(unb64(s.trim()).context("the ML-KEM identity is not base64")?);
    let seed: &[u8; suite2::KEM_SEED_LEN] = bytes[..]
        .try_into()
        .map_err(|_| anyhow::anyhow!("an ML-KEM identity is a 64-byte seed"))?;
    Ok(KemKeyPair::from_seed(seed))
}

fn chunk_aad(index: u64, last: bool) -> Aad {
    Aad::label(&[
        "labterm-backup",
        &index.to_string(),
        if last { "final" } else { "more" },
    ])
}

/// Read up to `buf.len()` bytes, fewer only at end of input.
async fn fill<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        let m = r.read(&mut buf[n..]).await?;
        if m == 0 {
            break;
        }
        n += m;
    }
    Ok(n)
}

/// Encrypt `input` to `to` into `output`.
pub async fn encrypt<R, W>(to: &KemPublicKey, mut input: R, mut output: W) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let key = SymmetricKey::generate();
    output.write_all(MAGIC).await?;
    output
        .write_all(&suite2::seal_key(to, &key, CONTEXT)?)
        .await?;
    let mut buf = Zeroizing::new(vec![0u8; CHUNK]);
    let mut index = 0u64;
    loop {
        let n = fill(&mut input, &mut buf).await?;
        let last = n == 0;
        let env = suite2::encrypt(&key, &chunk_aad(index, last), &buf[..n])?;
        output.write_all(&(env.len() as u32).to_be_bytes()).await?;
        output.write_all(&env).await?;
        if last {
            break;
        }
        index += 1;
    }
    output.flush().await?;
    Ok(())
}

/// Decrypt a file made by [`encrypt`] into `output`. Fails on any change,
/// reordering or truncation, possibly after writing earlier chunks.
pub async fn decrypt<R, W>(identity: &KemKeyPair, mut input: R, mut output: W) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut magic = [0u8; MAGIC.len()];
    input
        .read_exact(&mut magic)
        .await
        .context("not an ML-KEM backup")?;
    anyhow::ensure!(&magic == MAGIC, "not an ML-KEM backup");
    let mut sealed = vec![0u8; suite2::SEALED_KEY_LEN];
    input.read_exact(&mut sealed).await?;
    let key = suite2::open_key(identity, &sealed, CONTEXT)
        .map_err(|_| anyhow::anyhow!("this identity cannot open the backup"))?;
    let mut index = 0u64;
    loop {
        let mut len = [0u8; 4];
        input
            .read_exact(&mut len)
            .await
            .context("the backup is truncated")?;
        let len = u32::from_be_bytes(len) as usize;
        anyhow::ensure!(
            (OVERHEAD..=CHUNK + OVERHEAD).contains(&len),
            "the backup is damaged"
        );
        let mut env = vec![0u8; len];
        input
            .read_exact(&mut env)
            .await
            .context("the backup is truncated")?;
        let last = len == OVERHEAD;
        let pt = Zeroizing::new(
            suite2::decrypt(&key, &chunk_aad(index, last), &env)
                .map_err(|_| anyhow::anyhow!("the backup is damaged (chunk {index})"))?,
        );
        if last {
            break;
        }
        output.write_all(&pt).await?;
        index += 1;
    }
    let mut extra = [0u8; 1];
    anyhow::ensure!(
        input.read(&mut extra).await? == 0,
        "the backup has data after its end"
    );
    output.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn roundtrip(data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (id, rcpt) = keygen();
        let mut enc = Vec::new();
        encrypt(&recipient(&rcpt).unwrap(), data, &mut enc)
            .await
            .unwrap();
        let mut dec = Vec::new();
        decrypt(&identity(&id).unwrap(), &enc[..], &mut dec)
            .await
            .unwrap();
        (enc, dec)
    }

    #[tokio::test]
    async fn roundtrips_empty_small_and_multi_chunk() {
        for len in [0, 5, CHUNK, CHUNK * 2 + 17] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let (enc, dec) = roundtrip(&data).await;
            assert_eq!(dec, data, "len {len}");
            assert!(enc.starts_with(MAGIC));
        }
    }

    #[tokio::test]
    async fn refuses_truncation_tampering_and_the_wrong_key() {
        let data = vec![7u8; CHUNK + 10];
        let (id, rcpt) = keygen();
        let mut enc = Vec::new();
        encrypt(&recipient(&rcpt).unwrap(), &data[..], &mut enc)
            .await
            .unwrap();
        let ident = identity(&id).unwrap();
        let open = |bytes: Vec<u8>, who: KemKeyPair| async move {
            decrypt(&who, &bytes[..], &mut Vec::new()).await
        };
        // Dropping the final chunk.
        let cut = enc.len() - (4 + OVERHEAD);
        assert!(
            open(enc[..cut].to_vec(), identity(&id).unwrap())
                .await
                .is_err()
        );
        // A flipped byte in the first chunk.
        let mut bad = enc.clone();
        bad[MAGIC.len() + suite2::SEALED_KEY_LEN + 40] ^= 1;
        assert!(open(bad, identity(&id).unwrap()).await.is_err());
        // Trailing bytes.
        let mut long = enc.clone();
        long.push(0);
        assert!(open(long, identity(&id).unwrap()).await.is_err());
        // Another identity.
        let (other, _) = keygen();
        assert!(open(enc.clone(), identity(&other).unwrap()).await.is_err());
        assert!(open(enc, ident).await.is_ok());
        assert!(identity("AAAA").is_err());
        assert!(recipient("AAAA").is_err());
    }
}
