use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use zeroize::Zeroize;

const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

// Argon2id parameters (OWASP recommended)
const ARGON2_M_COST: u32 = 65536; // 64 MiB
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 4;

#[derive(Debug)]
pub enum CryptoError {
    KeyDerivation(String),
    Encryption(String),
    Decryption(String),
    InvalidData(String),
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::KeyDerivation(e) => write!(f, "Key derivation error: {e}"),
            CryptoError::Encryption(e) => write!(f, "Encryption error: {e}"),
            CryptoError::Decryption(e) => write!(f, "Decryption error: {e}"),
            CryptoError::InvalidData(e) => write!(f, "Invalid data: {e}"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Derive a 256-bit key from a password using Argon2id.
/// Returns (key, salt). If salt is provided, uses it; otherwise generates a new one.
pub fn derive_key(password: &[u8], salt: Option<&[u8]>) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let salt_vec = match salt {
        Some(s) => s.to_vec(),
        None => {
            let mut s = vec![0u8; SALT_LEN];
            getrandom::getrandom(&mut s).map_err(|e| CryptoError::KeyDerivation(e.to_string()))?;
            s
        }
    };

    let params = Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, Some(KEY_LEN))
        .map_err(|e| CryptoError::KeyDerivation(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = vec![0u8; KEY_LEN];
    argon2
        .hash_password_into(password, &salt_vec, &mut key)
        .map_err(|e| CryptoError::KeyDerivation(e.to_string()))?;

    Ok((key, salt_vec))
}

/// Encrypt plaintext using ChaCha20-Poly1305.
/// Returns: salt (32) || nonce (12) || ciphertext+tag
pub fn encrypt(plaintext: &[u8], password: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (mut key, salt) = derive_key(password, None)?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce_bytes).map_err(|e| CryptoError::Encryption(e.to_string()))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;

    key.zeroize();

    let mut output = Vec::with_capacity(SALT_LEN + NONCE_LEN + ciphertext.len());
    output.extend_from_slice(&salt);
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);

    Ok(output)
}

/// Decrypt data produced by `encrypt`.
pub fn decrypt(data: &[u8], password: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if data.len() < SALT_LEN + NONCE_LEN + 16 {
        return Err(CryptoError::InvalidData(
            "Data too short to contain salt, nonce, and tag".into(),
        ));
    }

    let salt = &data[..SALT_LEN];
    let nonce_bytes = &data[SALT_LEN..SALT_LEN + NONCE_LEN];
    let ciphertext = &data[SALT_LEN + NONCE_LEN..];

    let (mut key, _) = derive_key(password, Some(salt))?;

    let nonce = Nonce::from_slice(nonce_bytes);
    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| CryptoError::Decryption(e.to_string()))?;

    let plaintext = cipher.decrypt(nonce, ciphertext).map_err(|_| {
        CryptoError::Decryption("Authentication failed — wrong password or corrupted data".into())
    })?;

    key.zeroize();

    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let password = b"correct horse battery staple";
        let plaintext = b"super secret data";

        let encrypted = encrypt(plaintext, password).unwrap();
        let decrypted = decrypt(&encrypted, password).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_wrong_password_fails() {
        let plaintext = b"secret";
        let encrypted = encrypt(plaintext, b"right password").unwrap();
        let result = decrypt(&encrypted, b"wrong password");
        assert!(result.is_err());
    }

    #[test]
    fn test_tampered_data_fails() {
        let encrypted = encrypt(b"data", b"pass").unwrap();
        let mut tampered = encrypted.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(decrypt(&tampered, b"pass").is_err());
    }

    #[test]
    fn test_too_short_data_fails() {
        assert!(decrypt(&[0u8; 10], b"pass").is_err());
    }

    #[test]
    fn test_different_encryptions_differ() {
        let password = b"pass";
        let plaintext = b"same data";
        let e1 = encrypt(plaintext, password).unwrap();
        let e2 = encrypt(plaintext, password).unwrap();
        // Different salt + nonce means different ciphertext
        assert_ne!(e1, e2);
        // But both decrypt correctly
        assert_eq!(decrypt(&e1, password).unwrap(), plaintext);
        assert_eq!(decrypt(&e2, password).unwrap(), plaintext);
    }

    #[test]
    fn test_empty_plaintext() {
        let password = b"pass";
        let encrypted = encrypt(b"", password).unwrap();
        let decrypted = decrypt(&encrypted, password).unwrap();
        assert!(decrypted.is_empty());
    }

    #[test]
    fn test_large_plaintext() {
        let password = b"pass";
        let plaintext = vec![0xABu8; 1_000_000];
        let encrypted = encrypt(&plaintext, password).unwrap();
        let decrypted = decrypt(&encrypted, password).unwrap();
        assert_eq!(decrypted, plaintext);
    }
}
