//! XChaCha20-Poly1305 encryption for GitHub tokens at rest.
//!
//! Wire format: 24-byte random nonce || ciphertext (which includes the
//! 16-byte Poly1305 tag). XChaCha20's 192-bit nonce makes a random nonce
//! per encryption safe — we re-encrypt on every token refresh (see
//! docs/DESIGN.md "Token encryption"). No key rotation in v1.
//!
//! Every ciphertext is bound to its owning user by passing the `user_id`
//! bytes as AEAD associated data: a ciphertext copied onto another user's
//! row fails authentication on decrypt.

use base64::Engine as _;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use cja::color_eyre::eyre::{WrapErr as _, eyre};

const NONCE_LEN: usize = 24;

/// Encrypts and decrypts GitHub tokens for storage. Cheap to clone.
///
/// Deliberately does not implement `Debug` — it holds key material.
#[derive(Clone)]
pub struct TokenCrypto {
    cipher: XChaCha20Poly1305,
}

impl TokenCrypto {
    /// Build from a base64-encoded 32-byte key (the `TOKEN_ENC_KEY` env var).
    ///
    /// Fails if the value is not valid base64 or does not decode to exactly
    /// 32 bytes — call this at startup so a misconfigured key fails fast.
    pub fn from_base64_key(key_b64: &str) -> cja::Result<Self> {
        let key = base64::engine::general_purpose::STANDARD
            .decode(key_b64.trim())
            .wrap_err("TOKEN_ENC_KEY is not valid base64")?;
        let key: [u8; 32] = key.try_into().map_err(|bad: Vec<u8>| {
            eyre!(
                "TOKEN_ENC_KEY must decode to exactly 32 bytes, got {}",
                bad.len()
            )
        })?;
        Ok(Self {
            cipher: XChaCha20Poly1305::new(&key.into()),
        })
    }

    /// Encrypt a token, binding it to `aad` (the owning user's `user_id`
    /// bytes). Returns `nonce || ciphertext+tag`.
    pub fn encrypt(&self, plaintext: &str, aad: &[u8]) -> cja::Result<Vec<u8>> {
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad,
                },
            )
            // aead's error type is deliberately opaque; ours carries no
            // secrets either.
            .map_err(|_| eyre!("token encryption failed"))?;

        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypt `nonce || ciphertext+tag`, validating the tag and that the
    /// ciphertext was produced under the same `aad`.
    pub fn decrypt(&self, data: &[u8], aad: &[u8]) -> cja::Result<String> {
        let (nonce, ciphertext) = data
            .split_at_checked(NONCE_LEN)
            .ok_or_else(|| eyre!("encrypted token is too short to contain a nonce"))?;
        let plaintext = self
            .cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| {
                eyre!("token decryption failed (tampered data, wrong key, or wrong owner)")
            })?;
        String::from_utf8(plaintext).wrap_err("decrypted token is not valid UTF-8")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AAD: &[u8] = b"user-id-aad-0001";

    fn key_b64(byte: u8) -> String {
        base64::engine::general_purpose::STANDARD.encode([byte; 32])
    }

    fn crypto(byte: u8) -> TokenCrypto {
        TokenCrypto::from_base64_key(&key_b64(byte)).unwrap()
    }

    #[test]
    fn roundtrip() {
        let c = crypto(0x42);
        let enc = c.encrypt("gho_secret_token_value", AAD).unwrap();
        assert_eq!(c.decrypt(&enc, AAD).unwrap(), "gho_secret_token_value");
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let c = crypto(0x42);
        let mut enc = c.encrypt("gho_secret_token_value", AAD).unwrap();
        // Flip a bit in the ciphertext body (past the nonce).
        let last = enc.len() - 1;
        enc[last] ^= 0x01;
        assert!(c.decrypt(&enc, AAD).is_err());
    }

    #[test]
    fn tampered_nonce_is_rejected() {
        let c = crypto(0x42);
        let mut enc = c.encrypt("gho_secret_token_value", AAD).unwrap();
        enc[0] ^= 0x01;
        assert!(c.decrypt(&enc, AAD).is_err());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let enc = crypto(0x42).encrypt("gho_secret_token_value", AAD).unwrap();
        assert!(crypto(0x43).decrypt(&enc, AAD).is_err());
    }

    #[test]
    fn wrong_aad_is_rejected() {
        let c = crypto(0x42);
        let enc = c.encrypt("gho_secret_token_value", AAD).unwrap();
        // A ciphertext moved to a different user's row must not decrypt.
        assert!(c.decrypt(&enc, b"user-id-aad-0002").is_err());
        assert!(c.decrypt(&enc, b"").is_err());
    }

    #[test]
    fn nonce_is_unique_across_calls() {
        let c = crypto(0x42);
        let a = c.encrypt("same plaintext", AAD).unwrap();
        let b = c.encrypt("same plaintext", AAD).unwrap();
        assert_ne!(a[..NONCE_LEN], b[..NONCE_LEN], "nonces must not repeat");
        assert_ne!(a, b);
    }

    #[test]
    fn key_must_be_32_bytes() {
        let short = base64::engine::general_purpose::STANDARD.encode([0u8; 16]);
        assert!(TokenCrypto::from_base64_key(&short).is_err());
        let long = base64::engine::general_purpose::STANDARD.encode([0u8; 33]);
        assert!(TokenCrypto::from_base64_key(&long).is_err());
        assert!(TokenCrypto::from_base64_key("not base64!!!").is_err());
    }

    #[test]
    fn truncated_ciphertext_is_rejected() {
        let c = crypto(0x42);
        assert!(c.decrypt(&[0u8; 10], AAD).is_err());
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    fn crypto(key: [u8; 32]) -> TokenCrypto {
        TokenCrypto::from_base64_key(&base64::engine::general_purpose::STANDARD.encode(key))
            .unwrap()
    }

    proptest! {
        /// Any token under any key and owner decrypts back to itself, and the
        /// wire format is exactly nonce + plaintext + 16-byte tag.
        #[test]
        fn roundtrip(key in any::<[u8; 32]>(), token in ".{0,64}", aad in prop::collection::vec(any::<u8>(), 0..32)) {
            let c = crypto(key);
            let enc = c.encrypt(&token, &aad).unwrap();
            prop_assert_eq!(enc.len(), NONCE_LEN + token.len() + 16);
            prop_assert_eq!(c.decrypt(&enc, &aad).unwrap(), token);
        }

        /// Flipping any single bit anywhere in the stored bytes (nonce,
        /// ciphertext, or tag) fails authentication.
        #[test]
        fn any_bit_flip_is_rejected(key in any::<[u8; 32]>(), token in ".{0,32}", bit in any::<prop::sample::Index>()) {
            let c = crypto(key);
            let mut enc = c.encrypt(&token, b"owner").unwrap();
            let i = bit.index(enc.len() * 8);
            enc[i / 8] ^= 1 << (i % 8);
            prop_assert!(c.decrypt(&enc, b"owner").is_err());
        }

        /// A ciphertext never decrypts under a different owner's AAD.
        #[test]
        fn other_owner_is_rejected(
            key in any::<[u8; 32]>(),
            a in prop::collection::vec(any::<u8>(), 0..32),
            b in prop::collection::vec(any::<u8>(), 0..32),
        ) {
            prop_assume!(a != b);
            let c = crypto(key);
            let enc = c.encrypt("gho_token", &a).unwrap();
            prop_assert!(c.decrypt(&enc, &b).is_err());
        }
    }
}
