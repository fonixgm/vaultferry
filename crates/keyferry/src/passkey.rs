//! All formats store the same PKCS#8 key, only encoded differently:
//!
//! | Format    | Private key           | Credential ID                     | User handle |
//! |-----------|-----------------------|-----------------------------------|-------------|
//! | KeePassXC | PEM                   | base64url                         | base64url   |
//! | Bitwarden | DER, base64url        | GUID string or `b64.` + base64url | base64url   |
//! | CXF       | DER, base64url        | base64url                         | base64url   |

use chrono::{DateTime, Utc};

use crate::encoding::{b64, b64_decode_lenient, b64url, hex, hex_decode};
use crate::secret::{SecretBytes, SecretString};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Passkey {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub user_handle: Option<Vec<u8>>,
    pub private_key: SecretBytes,
    pub counter: u32,
    pub discoverable: bool,
    pub created: Option<DateTime<Utc>>,
    /// CXF `fido2Extensions` object (hmac-secret, credBlob, largeBlob) as JSON.
    pub fido2_extensions: Option<SecretString>,
}

impl Passkey {
    pub fn report_dropped_extensions(
        &self,
        item: &crate::model::Item,
        report: &mut crate::Report,
        target: &str,
    ) {
        if self.fido2_extensions.is_some() {
            report.lost(
                item,
                format!(
                    "FIDO2 extension data (hmac-secret / credBlob / largeBlob) of the passkey for '{}' has no place in {target}",
                    self.rp_id
                ),
            );
        }
    }

    pub fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::detect(self.private_key.expose())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    EcdsaP256,
    EcdsaOther,
    Ed25519,
    Rsa,
    Unknown,
}

const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
const OID_RSA: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
];

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

impl KeyAlgorithm {
    pub fn detect(pkcs8_der: &[u8]) -> Self {
        let head = &pkcs8_der[..pkcs8_der.len().min(48)];
        if pkcs8_der.first() != Some(&0x30) {
            return KeyAlgorithm::Unknown;
        }
        if contains(head, OID_EC_PUBLIC_KEY) {
            if contains(head, OID_P256) {
                KeyAlgorithm::EcdsaP256
            } else {
                KeyAlgorithm::EcdsaOther
            }
        } else if contains(head, OID_ED25519) {
            KeyAlgorithm::Ed25519
        } else if contains(head, OID_RSA) {
            KeyAlgorithm::Rsa
        } else {
            KeyAlgorithm::Unknown
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            KeyAlgorithm::EcdsaP256 => "ECDSA P-256",
            KeyAlgorithm::EcdsaOther => "ECDSA (non P-256 curve)",
            KeyAlgorithm::Ed25519 => "Ed25519",
            KeyAlgorithm::Rsa => "RSA",
            KeyAlgorithm::Unknown => "unknown",
        }
    }
}

const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";

pub fn pem_to_der(pem: &str) -> Option<SecretBytes> {
    let start = pem.find(PEM_BEGIN)? + PEM_BEGIN.len();
    let end = pem[start..].find(PEM_END)? + start;
    let body = SecretString::new(
        pem[start..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    b64_decode_lenient(body.expose()).map(SecretBytes::new)
}

pub fn der_to_pem(der: &[u8]) -> SecretString {
    let body = SecretString::new(b64(der));
    let mut pem = String::with_capacity(body.expose().len() + 80);
    pem.push_str(PEM_BEGIN);
    pem.push('\n');
    for chunk in body.expose().as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str(PEM_END);
    pem.push('\n');
    SecretString::new(pem)
}

pub fn bitwarden_credential_id_decode(value: &str) -> Option<Vec<u8>> {
    if let Some(rest) = value.strip_prefix("b64.") {
        return b64_decode_lenient(rest);
    }
    let hex_digits: String = value.chars().filter(|c| *c != '-').collect();
    if hex_digits.len() == 32 {
        return hex_decode(&hex_digits);
    }
    None
}

pub fn bitwarden_credential_id_encode(id: &[u8]) -> String {
    if id.len() == 16 {
        let h = hex(id);
        format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    } else {
        format!("b64.{}", b64url(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn fake_p256_pkcs8() -> Vec<u8> {
        let mut der = vec![
            0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
            0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04,
            0x6d,
        ];
        der.extend((0..0x6d).map(|i| i as u8));
        der
    }

    #[test]
    fn detects_algorithms() {
        assert_eq!(
            KeyAlgorithm::detect(&fake_p256_pkcs8()),
            KeyAlgorithm::EcdsaP256
        );
        let ed = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
        ];
        assert_eq!(KeyAlgorithm::detect(&ed), KeyAlgorithm::Ed25519);
        assert_eq!(KeyAlgorithm::detect(b"nope"), KeyAlgorithm::Unknown);
    }

    #[test]
    fn pem_roundtrip() {
        let der = fake_p256_pkcs8();
        let pem = der_to_pem(&der);
        assert!(pem.expose().starts_with(PEM_BEGIN));
        assert!(pem.expose().lines().all(|l| l.len() <= 64));
        assert_eq!(pem_to_der(pem.expose()).unwrap().expose(), &der[..]);
        assert!(pem_to_der("garbage").is_none());
    }

    #[test]
    fn bitwarden_credential_ids() {
        let guid = "e8d88789-e916-e196-3cbd-81dafae71bbc";
        let raw = bitwarden_credential_id_decode(guid).unwrap();
        assert_eq!(b64url(&raw), "6NiHiekW4ZY8vYHa-ucbvA");
        assert_eq!(bitwarden_credential_id_encode(&raw), guid);
        let long = vec![7u8; 32];
        let encoded = bitwarden_credential_id_encode(&long);
        assert!(encoded.starts_with("b64."));
        assert_eq!(bitwarden_credential_id_decode(&encoded).unwrap(), long);
    }
}
