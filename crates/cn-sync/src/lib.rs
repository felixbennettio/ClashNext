//! Offline encryption for binary vaults.
//!
//! A version 1 vault contains `b"CNS1\x01"`, a 16-byte salt, a 24-byte nonce,
//! ciphertext, and a 16-byte tag. The 45-byte header through the nonce is
//! XChaCha20-Poly1305 associated data. Argon2id v1.3 derives a 32-byte key with
//! 19 MiB of memory, two passes, and one lane. These settings are fixed by the
//! format version.

pub mod backend;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, AeadInPlace, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use rand::{rngs::OsRng, RngCore};
use thiserror::Error;
use zeroize::Zeroizing;

pub(crate) const PREFIX: &[u8; 5] = b"CNS1\x01";
const SALT_END: usize = PREFIX.len() + 16;
const HEADER_LEN: usize = SALT_END + 24;
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
const KDF_MEMORY_KIB: u32 = 19 * 1024;
const KDF_PASSES: u32 = 2;
const KDF_LANES: u32 = 1;

/// Minimum valid encoded vault size in bytes (header + authentication tag).
pub const MIN_VAULT_LEN: usize = HEADER_LEN + TAG_LEN;
/// Maximum plaintext size in bytes.
pub const MAX_PLAINTEXT_LEN: usize = 16 * 1024 * 1024;
/// Maximum encoded vault size in bytes, including the header and tag.
pub const MAX_VAULT_LEN: usize = HEADER_LEN + MAX_PLAINTEXT_LEN + TAG_LEN;
pub const MAX_PASSWORD_LEN: usize = 1024;

/// A vault operation failed. The error carries no input or underlying cause.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
#[error("vault operation failed")]
pub struct VaultError;

/// Encrypts arbitrary bytes using a nonempty password and fresh OS randomness.
///
/// Returns [`VaultError`] if the inputs exceed their limits, the password is
/// empty, or encryption fails.
pub fn encrypt(plaintext: &[u8], password: &[u8]) -> Result<Vec<u8>, VaultError> {
    if plaintext.len() > MAX_PLAINTEXT_LEN || !valid_password(password) {
        return Err(VaultError);
    }

    let mut header = [0; HEADER_LEN];
    header[..PREFIX.len()].copy_from_slice(PREFIX);
    OsRng
        .try_fill_bytes(&mut header[PREFIX.len()..])
        .map_err(|_| VaultError)?;
    let (cipher, nonce) = cipher_for_header(password, &header)?;

    let mut vault = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
    vault.extend_from_slice(&header);
    vault.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(&nonce, &header, &mut vault[HEADER_LEN..])
        .map_err(|_| VaultError)?;
    vault.extend_from_slice(&tag);
    Ok(vault)
}

/// Decrypts a version 1 vault and returns its authenticated plaintext.
///
/// Returns the same [`VaultError`] for invalid sizes, an unsupported header,
/// an invalid password, or failed authentication.
pub fn decrypt(vault: &[u8], password: &[u8]) -> Result<Vec<u8>, VaultError> {
    if vault.len() > MAX_VAULT_LEN || !valid_password(password) {
        return Err(VaultError);
    }
    let (header, ciphertext) = vault.split_first_chunk::<HEADER_LEN>().ok_or(VaultError)?;
    if ciphertext.len() < TAG_LEN || !header.starts_with(PREFIX) {
        return Err(VaultError);
    }

    let (cipher, nonce) = cipher_for_header(password, header)?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| VaultError)
}

fn valid_password(password: &[u8]) -> bool {
    (1..=MAX_PASSWORD_LEN).contains(&password.len())
}

fn cipher_for_header(
    password: &[u8],
    header: &[u8; HEADER_LEN],
) -> Result<(XChaCha20Poly1305, XNonce), VaultError> {
    let salt = &header[PREFIX.len()..SALT_END];
    let mut nonce = XNonce::default();
    nonce.copy_from_slice(&header[SALT_END..]);

    let params = Params::new(KDF_MEMORY_KIB, KDF_PASSES, KDF_LANES, Some(KEY_LEN))
        .map_err(|_| VaultError)?;
    let kdf = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    kdf.hash_password_into(password, salt, &mut key[..])
        .map_err(|_| VaultError)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| VaultError)?;
    Ok((cipher, nonce))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &[u8] = b"example password\0\xff";
    const PLAINTEXT: &[u8] = b"vault payload\0\x80\xff";

    #[test]
    fn round_trips_binary_and_empty_plaintext() {
        for plaintext in [PLAINTEXT, b""] {
            let vault = encrypt(plaintext, PASSWORD).unwrap();
            assert_eq!(&vault[..5], b"CNS1\x01");
            assert_eq!(vault.len(), 45 + plaintext.len() + 16);
            assert_eq!(decrypt(&vault, PASSWORD).unwrap(), plaintext);
        }
    }

    #[test]
    fn rejects_truncated_vaults() {
        let vault = encrypt(PLAINTEXT, PASSWORD).unwrap();
        for len in [0, HEADER_LEN - 1, HEADER_LEN + TAG_LEN - 1, vault.len() - 1] {
            assert_eq!(decrypt(&vault[..len], PASSWORD), Err(VaultError));
        }
    }

    #[test]
    fn rejects_tampering_with_header_ciphertext_or_tag() {
        let vault = encrypt(PLAINTEXT, PASSWORD).unwrap();
        for offset in [0, 4, PREFIX.len(), SALT_END, HEADER_LEN, vault.len() - 1] {
            let mut changed = vault.clone();
            changed[offset] ^= 1;
            assert_eq!(decrypt(&changed, PASSWORD), Err(VaultError));
        }
    }

    #[test]
    fn authenticates_the_serialized_header_as_associated_data() {
        let vault = encrypt(PLAINTEXT, PASSWORD).unwrap();
        let (header, ciphertext) = vault.split_first_chunk::<HEADER_LEN>().unwrap();
        let (cipher, nonce) = cipher_for_header(PASSWORD, header).unwrap();
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .unwrap();
        assert_eq!(plaintext, PLAINTEXT);

        let mut changed_header = *header;
        changed_header[4] ^= 1;
        assert!(cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &changed_header,
                },
            )
            .is_err());
    }

    #[test]
    fn rejects_wrong_password() {
        let vault = encrypt(PLAINTEXT, PASSWORD).unwrap();
        assert_eq!(decrypt(&vault, b"wrong password"), Err(VaultError));
    }

    #[test]
    fn uses_fresh_salt_and_nonce_for_each_encryption() {
        let first = encrypt(PLAINTEXT, PASSWORD).unwrap();
        let second = encrypt(PLAINTEXT, PASSWORD).unwrap();

        assert_ne!(
            first[PREFIX.len()..SALT_END],
            second[PREFIX.len()..SALT_END]
        );
        assert_ne!(first[SALT_END..HEADER_LEN], second[SALT_END..HEADER_LEN]);
        assert_ne!(first[HEADER_LEN..], second[HEADER_LEN..]);
        assert_eq!(decrypt(&first, PASSWORD).unwrap(), PLAINTEXT);
        assert_eq!(decrypt(&second, PASSWORD).unwrap(), PLAINTEXT);
    }

    #[test]
    fn rejects_input_outside_size_limits() {
        let too_large = vec![0; MAX_VAULT_LEN + 1];
        assert_eq!(
            encrypt(&too_large[..MAX_PLAINTEXT_LEN + 1], PASSWORD),
            Err(VaultError)
        );
        assert_eq!(decrypt(&too_large, PASSWORD), Err(VaultError));

        let long_password = [b'x'; MAX_PASSWORD_LEN + 1];
        let vault = encrypt(PLAINTEXT, PASSWORD).unwrap();
        for password in [b"".as_slice(), long_password.as_slice()] {
            assert_eq!(encrypt(PLAINTEXT, password), Err(VaultError));
            assert_eq!(decrypt(&vault, password), Err(VaultError));
        }
    }
}
