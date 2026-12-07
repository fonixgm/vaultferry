//! Password-protected exports (Bitwarden `PinKey`):
//! PBKDF2-SHA256 or Argon2id over the password, salted with the base64 salt
//! *string* (Argon2id hashes it with SHA-256 first), then HKDF-Expand into
//! `enc` and `mac` keys. Values are type 2 EncStrings, `2.<iv>|<ct>|<mac>`:
//! AES-256-CBC/PKCS#7 with HMAC-SHA256 over `iv || ct`.

use aes::Aes256;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::encoding::{b64, b64_decode_lenient};
use crate::error::{Error, Result};
use crate::secret::SecretString;

use super::Envelope;

const FORMAT: &str = "Bitwarden JSON";

pub(super) enum Kdf {
    Pbkdf2 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    },
}

struct Keys {
    enc: Zeroizing<[u8; 32]>,
    mac: Zeroizing<[u8; 32]>,
}

fn derive(password: &SecretString, salt: &str, kdf: &Kdf) -> Result<Keys> {
    let mut master = Zeroizing::new([0u8; 32]);
    match *kdf {
        Kdf::Pbkdf2 { iterations } => {
            if !(5_000..=2_000_000).contains(&iterations) {
                return Err(Error::invalid(
                    FORMAT,
                    "PBKDF2 iteration count is outside Bitwarden's range",
                ));
            }
            pbkdf2::pbkdf2_hmac::<Sha256>(
                password.expose().as_bytes(),
                salt.as_bytes(),
                iterations,
                &mut *master,
            );
        }
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => {
            if !(16..=1024).contains(&memory_mib)
                || !(2..=10).contains(&iterations)
                || !(1..=16).contains(&parallelism)
            {
                return Err(Error::invalid(
                    FORMAT,
                    "Argon2id parameters are outside Bitwarden's range",
                ));
            }
            let salt_hash = Sha256::digest(salt.as_bytes());
            let config = argon2::Config {
                variant: argon2::Variant::Argon2id,
                version: argon2::Version::Version13,
                mem_cost: memory_mib * 1024,
                time_cost: iterations,
                lanes: parallelism,
                hash_length: 32,
                ..argon2::Config::default()
            };
            let hash = Zeroizing::new(
                argon2::hash_raw(password.expose().as_bytes(), &salt_hash, &config)
                    .map_err(|e| Error::invalid(FORMAT, e.to_string()))?,
            );
            master.copy_from_slice(&hash);
        }
    }
    let hkdf =
        Hkdf::<Sha256>::from_prk(&*master).map_err(|_| Error::invalid(FORMAT, "bad key length"))?;
    let mut keys = Keys {
        enc: Zeroizing::new([0u8; 32]),
        mac: Zeroizing::new([0u8; 32]),
    };
    hkdf.expand(b"enc", &mut *keys.enc)
        .and_then(|_| hkdf.expand(b"mac", &mut *keys.mac))
        .map_err(|_| Error::invalid(FORMAT, "key expansion failed"))?;
    Ok(keys)
}

fn mac(keys: &Keys, iv: &[u8], ciphertext: &[u8]) -> Hmac<Sha256> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(&*keys.mac).expect("HMAC accepts any key length");
    mac.update(iv);
    mac.update(ciphertext);
    mac
}

fn decrypt(enc_string: &str, keys: &Keys) -> Result<Zeroizing<Vec<u8>>> {
    let body = enc_string.strip_prefix("2.").ok_or_else(|| {
        Error::Unsupported(
            "only AES-256-CBC + HMAC (type 2) encrypted exports are supported".into(),
        )
    })?;
    let mut parts = body.split('|');
    let (Some(iv), Some(ct), Some(tag), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::invalid(FORMAT, "malformed encrypted value"));
    };
    let iv = b64_decode_lenient(iv).filter(|v| v.len() == 16);
    let ct = b64_decode_lenient(ct);
    let tag = b64_decode_lenient(tag);
    let (Some(iv), Some(ct), Some(tag)) = (iv, ct, tag) else {
        return Err(Error::invalid(FORMAT, "malformed encrypted value"));
    };
    mac(keys, &iv, &ct)
        .verify_slice(&tag)
        .map_err(|_| Error::WrongCredentials)?;

    let mut buf = Zeroizing::new(ct);
    let len = cbc::Decryptor::<Aes256>::new_from_slices(&*keys.enc, &iv)
        .map_err(|_| Error::invalid(FORMAT, "bad key or IV length"))?
        .decrypt_padded::<Pkcs7>(&mut buf)
        .map_err(|_| Error::WrongCredentials)?
        .len();
    buf.truncate(len);
    Ok(buf)
}

fn encrypt(plain: &[u8], keys: &Keys) -> Result<String> {
    let mut iv = [0u8; 16];
    getrandom::fill(&mut iv).map_err(|e| Error::output(FORMAT, e.to_string()))?;
    let ct = cbc::Encryptor::<Aes256>::new_from_slices(&*keys.enc, &iv)
        .map_err(|_| Error::output(FORMAT, "bad key or IV length"))?
        .encrypt_padded_vec::<Pkcs7>(plain);
    let tag = mac(keys, &iv, &ct).finalize().into_bytes();
    Ok(format!("2.{}|{}|{}", b64(&iv), b64(&ct), b64(&tag)))
}

pub(super) fn decrypt_export(
    envelope: &Envelope,
    password: &SecretString,
) -> Result<Zeroizing<Vec<u8>>> {
    let missing =
        |what: &str| Error::invalid(FORMAT, format!("encrypted export is missing '{what}'"));
    let salt = envelope.salt.as_deref().ok_or_else(|| missing("salt"))?;
    let iterations = envelope
        .kdf_iterations
        .ok_or_else(|| missing("kdfIterations"))?;
    let kdf = match envelope.kdf_type {
        Some(0) | None => Kdf::Pbkdf2 { iterations },
        Some(1) => Kdf::Argon2id {
            iterations,
            memory_mib: envelope.kdf_memory.ok_or_else(|| missing("kdfMemory"))?,
            parallelism: envelope
                .kdf_parallelism
                .ok_or_else(|| missing("kdfParallelism"))?,
        },
        Some(other) => return Err(Error::Unsupported(format!("Bitwarden KDF type {other}"))),
    };
    let keys = derive(password, salt, &kdf)?;
    if let Some(validation) = &envelope.enc_key_validation {
        decrypt(validation, &keys)?;
    }
    decrypt(
        envelope.data.as_deref().ok_or_else(|| missing("data"))?,
        &keys,
    )
}

pub(super) fn encrypt_export(plain: &[u8], password: &SecretString, kdf: Kdf) -> Result<Envelope> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| Error::output(FORMAT, e.to_string()))?;
    let salt = b64(&salt);
    let keys = derive(password, &salt, &kdf)?;
    let (kdf_type, kdf_iterations, kdf_memory, kdf_parallelism) = match kdf {
        Kdf::Pbkdf2 { iterations } => (0, iterations, None, None),
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => (1, iterations, Some(memory_mib), Some(parallelism)),
    };
    Ok(Envelope {
        encrypted: true,
        password_protected: true,
        salt: Some(salt),
        kdf_type: Some(kdf_type),
        kdf_iterations: Some(kdf_iterations),
        kdf_memory,
        kdf_parallelism,
        enc_key_validation: Some(encrypt(uuid::Uuid::new_v4().to_string().as_bytes(), &keys)?),
        data: Some(encrypt(plain, &keys)?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_pbkdf2_and_argon2() {
        let password = SecretString::new("correct horse battery staple");
        for kdf in [
            Kdf::Pbkdf2 { iterations: 5_000 },
            Kdf::Argon2id {
                iterations: 2,
                memory_mib: 16,
                parallelism: 1,
            },
        ] {
            let envelope = encrypt_export(b"{\"items\":[]}", &password, kdf).unwrap();
            let plain = decrypt_export(&envelope, &password).unwrap();
            assert_eq!(&plain[..], b"{\"items\":[]}");
            let wrong = decrypt_export(&envelope, &SecretString::new("nope"));
            assert!(matches!(wrong, Err(Error::WrongCredentials)));
        }
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let password = SecretString::new("pw");
        let mut envelope =
            encrypt_export(b"hello", &password, Kdf::Pbkdf2 { iterations: 5_000 }).unwrap();
        let data = envelope.data.take().unwrap();
        let mut parts: Vec<String> = data.split('|').map(str::to_string).collect();
        let mut ct = b64_decode_lenient(&parts[1]).unwrap();
        ct[0] ^= 1;
        parts[1] = b64(&ct);
        envelope.data = Some(parts.join("|"));
        assert!(matches!(
            decrypt_export(&envelope, &password),
            Err(Error::WrongCredentials)
        ));
    }
}
