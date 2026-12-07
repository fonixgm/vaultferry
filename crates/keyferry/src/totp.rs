//! Accepts `otpauth://totp` URIs (KeePassXC marks Steam with
//! `encoder=steam`), Bitwarden's `steam://SECRET`, bare base32 secrets,
//! KeeOtp `key=...&size=...` strings, KeePass 2 `TimeOtp-*` fields and the
//! legacy KeePassXC `TOTP Seed` / `TOTP Settings` pair.

use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, CONTROLS};

use crate::encoding::{b32, b32_decode_lenient, b64_decode_lenient, hex_decode};
use crate::secret::SecretBytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OtpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl OtpAlgorithm {
    pub fn uri_name(self) -> &'static str {
        match self {
            OtpAlgorithm::Sha1 => "SHA1",
            OtpAlgorithm::Sha256 => "SHA256",
            OtpAlgorithm::Sha512 => "SHA512",
        }
    }

    pub fn keepass2_name(self) -> &'static str {
        match self {
            OtpAlgorithm::Sha1 => "HMAC-SHA-1",
            OtpAlgorithm::Sha256 => "HMAC-SHA-256",
            OtpAlgorithm::Sha512 => "HMAC-SHA-512",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        let normalized: String = value
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_uppercase();
        match normalized.trim_start_matches("HMAC") {
            "SHA1" => Some(OtpAlgorithm::Sha1),
            "SHA256" => Some(OtpAlgorithm::Sha256),
            "SHA512" => Some(OtpAlgorithm::Sha512),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OtpKind {
    #[default]
    Totp,
    Steam,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Totp {
    pub secret: SecretBytes,
    pub algorithm: OtpAlgorithm,
    pub digits: u8,
    pub period: u32,
    pub kind: OtpKind,
    pub issuer: Option<String>,
    pub account: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TotpError {
    #[error("unrecognised TOTP format")]
    Unrecognized,
    #[error("TOTP secret is missing or not valid base32")]
    BadSecret,
    #[error("counter-based HOTP codes are not supported")]
    Hotp,
    #[error("unsupported TOTP algorithm")]
    Algorithm,
}

const LABEL_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'/')
    .add(b':')
    .add(b'?')
    .add(b'<')
    .add(b'>')
    .add(b'+')
    .add(b'=');

fn encode(value: &str) -> String {
    utf8_percent_encode(value, LABEL_SET).to_string()
}

impl Totp {
    pub fn new(secret: SecretBytes) -> Self {
        Self {
            secret,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            kind: OtpKind::Totp,
            issuer: None,
            account: None,
        }
    }

    pub fn parse(value: &str) -> Result<Self, TotpError> {
        let value = value.trim();
        let lower = value.to_ascii_lowercase();
        if lower.starts_with("otpauth://") {
            return Self::parse_otpauth(value);
        }
        if lower.starts_with("steam://") {
            let secret =
                b32_decode_lenient(&value["steam://".len()..]).ok_or(TotpError::BadSecret)?;
            let mut totp = Self::new(SecretBytes::new(secret));
            totp.kind = OtpKind::Steam;
            totp.digits = 5;
            return Ok(totp);
        }
        if lower.starts_with("key=") {
            return Self::parse_keeotp(value);
        }
        if value.contains("://") {
            return Err(TotpError::Unrecognized);
        }
        let secret = b32_decode_lenient(value).ok_or(TotpError::Unrecognized)?;
        Ok(Self::new(SecretBytes::new(secret)))
    }

    fn parse_otpauth(value: &str) -> Result<Self, TotpError> {
        let url = url::Url::parse(value).map_err(|_| TotpError::Unrecognized)?;
        match url.host_str().map(str::to_ascii_lowercase).as_deref() {
            Some("totp") => {}
            Some("hotp") => return Err(TotpError::Hotp),
            _ => return Err(TotpError::Unrecognized),
        }

        // Split on a literal colon before decoding so an encoded colon inside
        // the issuer survives; fall back to an encoded separator.
        let decode = |s: &str| percent_decode_str(s).decode_utf8_lossy().trim().to_string();
        let raw = url.path().trim_start_matches('/');
        let (mut issuer, account) = match raw.split_once(':') {
            Some((issuer, account)) => (Some(decode(issuer)), Some(decode(account))),
            None => {
                let label = decode(raw);
                match label.split_once(':') {
                    Some((issuer, account)) => (
                        Some(issuer.trim().to_string()),
                        Some(account.trim().to_string()),
                    ),
                    None => (None, Some(label)),
                }
            }
        };

        let mut secret = None;
        let mut totp = Self::new(SecretBytes::default());
        for (key, val) in url.query_pairs() {
            match key.to_ascii_lowercase().as_str() {
                "secret" => secret = b32_decode_lenient(&val),
                "issuer" if !val.is_empty() => issuer = Some(val.into_owned()),
                "algorithm" => {
                    totp.algorithm = OtpAlgorithm::parse(&val).ok_or(TotpError::Algorithm)?;
                }
                "digits" => {
                    if let Ok(d) = val.parse() {
                        totp.digits = d;
                    }
                }
                "period" => {
                    if let Ok(p) = val.parse::<u32>() {
                        if p > 0 {
                            totp.period = p;
                        }
                    }
                }
                "encoder" if val.eq_ignore_ascii_case("steam") => {
                    totp.kind = OtpKind::Steam;
                }
                _ => {}
            }
        }
        if totp.kind == OtpKind::Steam {
            totp.digits = 5;
        }
        totp.secret = SecretBytes::new(secret.ok_or(TotpError::BadSecret)?);
        if totp.secret.is_empty() {
            return Err(TotpError::BadSecret);
        }
        totp.issuer = issuer.filter(|s| !s.is_empty());
        totp.account = account.filter(|s| !s.is_empty());
        Ok(totp)
    }

    fn parse_keeotp(value: &str) -> Result<Self, TotpError> {
        let mut totp = Self::new(SecretBytes::default());
        let mut secret = None;
        for (key, val) in url::form_urlencoded::parse(value.as_bytes()) {
            match key.to_ascii_lowercase().as_str() {
                "key" => secret = b32_decode_lenient(&val),
                "size" => totp.digits = val.parse().unwrap_or(6),
                "step" => totp.period = val.parse().ok().filter(|p| *p > 0).unwrap_or(30),
                "otphashmode" => {
                    totp.algorithm = OtpAlgorithm::parse(&val).ok_or(TotpError::Algorithm)?;
                }
                _ => {}
            }
        }
        totp.secret = SecretBytes::new(secret.ok_or(TotpError::BadSecret)?);
        Ok(totp)
    }

    pub fn from_keepass2<'a>(
        get: impl Fn(&str) -> Option<&'a str>,
    ) -> Option<Result<Self, TotpError>> {
        let secret = if let Some(v) = get("TimeOtp-Secret-Base32") {
            b32_decode_lenient(v)
        } else if let Some(v) = get("TimeOtp-Secret-Hex") {
            hex_decode(v)
        } else if let Some(v) = get("TimeOtp-Secret-Base64") {
            b64_decode_lenient(v)
        } else {
            Some(get("TimeOtp-Secret")?.as_bytes().to_vec())
        };
        let Some(secret) = secret.filter(|s| !s.is_empty()) else {
            return Some(Err(TotpError::BadSecret));
        };
        let mut totp = Self::new(SecretBytes::new(secret));
        if let Some(d) = get("TimeOtp-Length").and_then(|v| v.trim().parse().ok()) {
            totp.digits = d;
        }
        if let Some(p) = get("TimeOtp-Period")
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|p| *p > 0)
        {
            totp.period = p;
        }
        if let Some(a) = get("TimeOtp-Algorithm").filter(|a| !a.trim().is_empty()) {
            match OtpAlgorithm::parse(a) {
                Some(a) => totp.algorithm = a,
                None => return Some(Err(TotpError::Algorithm)),
            }
        }
        Some(Ok(totp))
    }

    pub fn from_legacy_keepassxc(seed: &str, settings: Option<&str>) -> Result<Self, TotpError> {
        let mut totp = Self::parse(seed)?;
        if let Some(settings) = settings {
            let mut parts = settings.split(';').map(str::trim);
            if let Some(p) = parts.next().and_then(|p| p.parse::<u32>().ok()) {
                if p > 0 {
                    totp.period = p;
                }
            }
            match parts.next() {
                Some(s) if s.eq_ignore_ascii_case("S") => {
                    totp.kind = OtpKind::Steam;
                    totp.digits = 5;
                }
                Some(d) => {
                    if let Ok(d) = d.parse() {
                        totp.digits = d;
                    }
                }
                None => {}
            }
            if let Some(a) = parts.next().filter(|a| !a.is_empty()) {
                totp.algorithm = OtpAlgorithm::parse(a).ok_or(TotpError::Algorithm)?;
            }
        }
        Ok(totp)
    }

    pub fn is_spill_field_name(name: &str) -> bool {
        name == "TOTP"
            || name
                .strip_prefix("TOTP ")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    }

    pub fn secret_base32(&self) -> String {
        b32(self.secret.expose())
    }

    pub fn is_default(&self) -> bool {
        self.kind == OtpKind::Totp
            && self.algorithm == OtpAlgorithm::Sha1
            && self.digits == 6
            && self.period == 30
    }

    pub fn to_otpauth(&self) -> String {
        let label = match (&self.issuer, &self.account) {
            (Some(i), Some(a)) => format!("{}:{}", encode(i), encode(a)),
            (Some(i), None) => format!("{}:", encode(i)),
            (None, Some(a)) => encode(a),
            (None, None) => String::new(),
        };
        let mut uri = format!(
            "otpauth://totp/{label}?secret={}&period={}&digits={}",
            self.secret_base32(),
            self.period,
            self.digits
        );
        if let Some(issuer) = &self.issuer {
            uri.push_str("&issuer=");
            uri.push_str(&encode(issuer));
        }
        if self.algorithm != OtpAlgorithm::Sha1 {
            uri.push_str("&algorithm=");
            uri.push_str(self.algorithm.uri_name());
        }
        if self.kind == OtpKind::Steam {
            uri.push_str("&encoder=steam");
        }
        uri
    }

    pub fn to_bitwarden(&self) -> String {
        match self.kind {
            OtpKind::Steam => format!("steam://{}", self.secret_base32()),
            OtpKind::Totp => self.to_otpauth(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "JBSWY3DPEHPK3PXP";

    #[test]
    fn parses_full_otpauth_uri() {
        let t = Totp::parse(
            "otpauth://totp/ACME%20Co:jane@example.com?secret=jbswy3dpehpk3pxp&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!(t.secret_base32(), SECRET);
        assert_eq!(t.algorithm, OtpAlgorithm::Sha256);
        assert_eq!(t.digits, 8);
        assert_eq!(t.period, 60);
        assert_eq!(t.issuer.as_deref(), Some("ACME Co"));
        assert_eq!(t.account.as_deref(), Some("jane@example.com"));
        let again = Totp::parse(&t.to_otpauth()).unwrap();
        assert_eq!(again, t);
    }

    #[test]
    fn label_round_trips_with_colon_issuer_or_no_account() {
        let mut t = Totp::parse(&format!("otpauth://totp/x?secret={SECRET}")).unwrap();
        t.issuer = Some("ACME:Inc".into());
        t.account = Some("jane".into());
        assert_eq!(Totp::parse(&t.to_otpauth()).unwrap(), t);
        t.account = None;
        assert_eq!(Totp::parse(&t.to_otpauth()).unwrap(), t);
    }

    #[test]
    fn parses_bare_secret_and_steam() {
        let t = Totp::parse("jbsw y3dp ehpk 3pxp").unwrap();
        assert!(t.is_default());
        let s = Totp::parse(&format!("steam://{SECRET}")).unwrap();
        assert_eq!(s.kind, OtpKind::Steam);
        assert_eq!(s.digits, 5);
        assert_eq!(s.to_bitwarden(), format!("steam://{SECRET}"));
        let from_kpxc = Totp::parse(&s.to_otpauth()).unwrap();
        assert_eq!(from_kpxc.kind, OtpKind::Steam);
    }

    #[test]
    fn rejects_unknown_algorithm_instead_of_guessing() {
        assert_eq!(
            Totp::parse(&format!("otpauth://totp/x?secret={SECRET}&algorithm=MD5")),
            Err(TotpError::Algorithm)
        );
    }

    #[test]
    fn rejects_hotp_and_garbage() {
        assert_eq!(
            Totp::parse(&format!("otpauth://hotp/x?secret={SECRET}&counter=1")),
            Err(TotpError::Hotp)
        );
        assert_eq!(
            Totp::parse("https://example.com"),
            Err(TotpError::Unrecognized)
        );
        assert_eq!(
            Totp::parse("otpauth://totp/x?digits=6"),
            Err(TotpError::BadSecret)
        );
    }

    #[test]
    fn reads_keepass2_fields() {
        let fields = [
            ("TimeOtp-Secret-Hex", "48656c6c6f21deadbeef"),
            ("TimeOtp-Length", "8"),
            ("TimeOtp-Period", "60"),
            ("TimeOtp-Algorithm", "HMAC-SHA-512"),
        ];
        let get = |k: &str| fields.iter().find(|(n, _)| *n == k).map(|(_, v)| *v);
        let t = Totp::from_keepass2(get).unwrap().unwrap();
        assert_eq!(t.secret_base32(), SECRET);
        assert_eq!(
            (t.digits, t.period, t.algorithm),
            (8, 60, OtpAlgorithm::Sha512)
        );
        assert!(Totp::from_keepass2(|_| None).is_none());
    }

    #[test]
    fn reads_legacy_keepassxc_settings() {
        let t = Totp::from_legacy_keepassxc(SECRET, Some("30;S")).unwrap();
        assert_eq!(t.kind, OtpKind::Steam);
        let t = Totp::from_legacy_keepassxc(SECRET, Some("45;7")).unwrap();
        assert_eq!((t.period, t.digits), (45, 7));
        let t = Totp::parse(&format!("key={SECRET}&size=8&step=60")).unwrap();
        assert_eq!((t.period, t.digits), (60, 8));
    }
}
