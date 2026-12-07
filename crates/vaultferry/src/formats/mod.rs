pub mod bitwarden;
pub mod browser;
pub mod cxf;
pub mod dashlane;
pub mod enpass;
pub mod kdbx;
pub mod keeper;
pub mod lastpass;
pub mod nordpass;
pub mod onepassword;
pub mod protonpass;
pub mod roboform;
mod tabular;

use std::fmt;
use std::str::FromStr;

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::model::Vault;
use crate::report::Report;
use crate::secret::{SecretBytes, SecretString};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    KeePassXc,
    KeePass2,
    Bitwarden,
    Cxf,
    CxfArchive,
    OnePassword,
    ProtonPass,
    Dashlane,
    Enpass,
    Keeper,
    LastPass,
    NordPass,
    RoboForm,
    Chrome,
    Firefox,
    Apple,
}

impl Format {
    pub const ALL: [Format; 16] = [
        Format::KeePassXc,
        Format::KeePass2,
        Format::Bitwarden,
        Format::Cxf,
        Format::CxfArchive,
        Format::OnePassword,
        Format::ProtonPass,
        Format::Dashlane,
        Format::Enpass,
        Format::Keeper,
        Format::LastPass,
        Format::NordPass,
        Format::RoboForm,
        Format::Chrome,
        Format::Firefox,
        Format::Apple,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Format::KeePassXc => "keepassxc",
            Format::KeePass2 => "keepass2",
            Format::Bitwarden => "bitwarden",
            Format::Cxf => "cxf",
            Format::CxfArchive => "cxf-zip",
            Format::OnePassword => "1password",
            Format::ProtonPass => "protonpass",
            Format::Dashlane => "dashlane",
            Format::Enpass => "enpass",
            Format::Keeper => "keeper",
            Format::LastPass => "lastpass",
            Format::NordPass => "nordpass",
            Format::RoboForm => "roboform",
            Format::Chrome => "chrome",
            Format::Firefox => "firefox",
            Format::Apple => "apple",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Format::KeePassXc => "KeePassXC database (.kdbx, KDBX 4)",
            Format::KeePass2 => "KeePass 2 database (.kdbx, KDBX 4, TimeOtp fields)",
            Format::Bitwarden => {
                "Bitwarden / Vaultwarden JSON export (plain, password protected or ZIP with attachments)"
            }
            Format::Cxf => "FIDO Credential Exchange Format 1.0 (JSON)",
            Format::CxfArchive => "CXF 1.0 with attachments (unencrypted ZIP, CXP archive layout)",
            Format::OnePassword => "1Password export (.1pux)",
            Format::ProtonPass => "Proton Pass export (unencrypted .zip or data.json)",
            Format::Dashlane => "Dashlane CSV export (.zip or credentials.csv)",
            Format::Enpass => "Enpass JSON export",
            Format::Keeper => "Keeper JSON export",
            Format::LastPass => "LastPass CSV export",
            Format::NordPass => "NordPass CSV export",
            Format::RoboForm => "RoboForm CSV export",
            Format::Chrome => "Chrome / Edge / Brave passwords CSV",
            Format::Firefox => "Firefox passwords CSV",
            Format::Apple => "Apple Passwords / Safari CSV",
        }
    }

    pub fn can_write(self) -> bool {
        matches!(
            self,
            Format::KeePassXc
                | Format::KeePass2
                | Format::Bitwarden
                | Format::Cxf
                | Format::CxfArchive
        )
    }

    pub fn needs_password_to_read(self) -> bool {
        matches!(self, Format::KeePassXc | Format::KeePass2)
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl FromStr for Format {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "keepassxc" | "kdbx" | "kpxc" => Format::KeePassXc,
            "keepass2" | "keepass" | "kp2" => Format::KeePass2,
            "bitwarden" | "bitwarden-json" | "vaultwarden" | "bw" => Format::Bitwarden,
            "cxf" | "fido-cxf" => Format::Cxf,
            "cxf-zip" | "cxf-archive" => Format::CxfArchive,
            "1password" | "1pux" | "onepassword" | "op" => Format::OnePassword,
            "protonpass" | "proton" | "proton-pass" => Format::ProtonPass,
            "dashlane" => Format::Dashlane,
            "enpass" => Format::Enpass,
            "keeper" => Format::Keeper,
            "lastpass" | "lp" => Format::LastPass,
            "nordpass" => Format::NordPass,
            "roboform" => Format::RoboForm,
            "chrome" | "edge" | "brave" | "chromium" => Format::Chrome,
            "firefox" => Format::Firefox,
            "apple" | "safari" | "icloud" => Format::Apple,
            other => return Err(format!("unknown format '{other}'")),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KdfStrength {
    #[default]
    Default,
    Insecure,
}

#[derive(Debug, Clone, Default)]
pub struct ReadOptions {
    pub password: Option<SecretString>,
    pub keyfile: Option<SecretBytes>,
}

#[derive(Debug, Clone, Default)]
pub struct WriteOptions {
    pub password: Option<SecretString>,
    pub keyfile: Option<SecretBytes>,
    pub kdf: KdfStrength,
}

pub fn detect(data: &[u8]) -> Option<Format> {
    if data.starts_with(&kdbx::SIGNATURE) {
        return Some(Format::KeePassXc);
    }
    if tabular::is_zip(data) {
        let names = tabular::zip_names(data);
        return if cxf::detect_archive(&names) {
            Some(Format::CxfArchive)
        } else if onepassword::detect(&names) {
            Some(Format::OnePassword)
        } else if protonpass::detect_zip(&names) {
            Some(Format::ProtonPass)
        } else if dashlane::detect_zip(&names) {
            Some(Format::Dashlane)
        } else if bitwarden::archive::detect(&names) {
            Some(Format::Bitwarden)
        } else {
            None
        };
    }
    let text = std::str::from_utf8(data).ok()?;
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with('{') {
        return detect_csv(data);
    }
    if trimmed.contains("\"exporterRpId\"") && trimmed.contains("\"accounts\"") {
        return Some(Format::Cxf);
    }
    if protonpass::detect_json(trimmed) {
        return Some(Format::ProtonPass);
    }
    if keeper::detect(trimmed) {
        return Some(Format::Keeper);
    }
    if trimmed.contains("\"encrypted\"")
        && (trimmed.contains("\"items\"") || trimmed.contains("\"passwordProtected\""))
    {
        return Some(Format::Bitwarden);
    }
    if enpass::detect(trimmed) {
        return Some(Format::Enpass);
    }
    None
}

fn detect_csv(data: &[u8]) -> Option<Format> {
    let header = tabular::first_line(data)?;
    if let Some(b) = browser::Browser::detect(&header) {
        return Some(match b {
            browser::Browser::Chrome => Format::Chrome,
            browser::Browser::Firefox => Format::Firefox,
            browser::Browser::Apple => Format::Apple,
        });
    }
    if lastpass::detect(&header) {
        Some(Format::LastPass)
    } else if dashlane::detect_csv(&header) {
        Some(Format::Dashlane)
    } else if nordpass::detect(&header) {
        Some(Format::NordPass)
    } else if roboform::detect(&header) {
        Some(Format::RoboForm)
    } else {
        None
    }
}

pub fn read(
    format: Format,
    data: &[u8],
    options: &ReadOptions,
    report: &mut Report,
) -> Result<Vault> {
    let vault = match format {
        Format::KeePassXc | Format::KeePass2 => kdbx::read(data, options, report)?,
        Format::Bitwarden => bitwarden::read(data, options, report)?,
        Format::Cxf | Format::CxfArchive => cxf::read(data, report)?,
        Format::OnePassword => onepassword::read(data, report)?,
        Format::ProtonPass => protonpass::read(data, report)?,
        Format::Dashlane => dashlane::read(data, report)?,
        Format::Enpass => enpass::read(data, report)?,
        Format::Keeper => keeper::read(data, report)?,
        Format::LastPass => lastpass::read(data, report)?,
        Format::NordPass => nordpass::read(data, report)?,
        Format::RoboForm => roboform::read(data, report)?,
        Format::Chrome => browser::read(data, browser::Browser::Chrome, report)?,
        Format::Firefox => browser::read(data, browser::Browser::Firefox, report)?,
        Format::Apple => browser::read(data, browser::Browser::Apple, report)?,
    };
    report.items_read = vault.items.len();
    note_certificates(&vault, report);
    Ok(vault)
}

const CERTIFICATE_EXTENSIONS: &[&str] = &[
    "pem", "crt", "cer", "der", "p12", "pfx", "p7b", "p7c", "key", "csr",
];

/// No supported manager has a certificate type, so certificates and keys stay
/// attachments; the report says so rather than leaving it implicit.
fn note_certificates(vault: &Vault, report: &mut Report) {
    for item in &vault.items {
        for attachment in &item.attachments {
            let extension = attachment
                .name
                .rsplit_once('.')
                .map(|(_, e)| e.to_ascii_lowercase())
                .unwrap_or_default();
            if CERTIFICATE_EXTENSIONS.contains(&extension.as_str())
                || attachment.data.expose().starts_with(b"-----BEGIN ")
            {
                report.info(
                    item,
                    format!(
                        "attachment '{}' looks like a certificate or key; kept byte-for-byte as                          an attachment",
                        attachment.name
                    ),
                );
            }
        }
    }
}

pub fn write(
    format: Format,
    vault: &Vault,
    options: &WriteOptions,
    report: &mut Report,
) -> Result<Zeroizing<Vec<u8>>> {
    match format {
        Format::KeePassXc => kdbx::write(vault, kdbx::Flavor::KeePassXc, options, report),
        Format::KeePass2 => kdbx::write(vault, kdbx::Flavor::KeePass2, options, report),
        Format::Bitwarden => bitwarden::write(vault, options, report),
        Format::Cxf => cxf::write(vault, report),
        Format::CxfArchive => cxf::write_archive(vault, report),
        other => Err(Error::Unsupported(format!(
            "{} can only be read; write to keepassxc, keepass2, bitwarden, cxf or cxf-zip",
            other.description()
        ))),
    }
}

pub fn convert(
    input: &[u8],
    from: Format,
    to: Format,
    read_options: &ReadOptions,
    write_options: &WriteOptions,
) -> Result<(Zeroizing<Vec<u8>>, Report)> {
    let mut report = Report::new();
    let vault = read(from, input, read_options, &mut report)?;
    let output = write(to, &vault, write_options, &mut report)?;
    Ok((output, report))
}

pub(crate) fn require_password(options: &WriteOptions, format: &'static str) -> Result<()> {
    if options.password.is_none() && options.keyfile.is_none() {
        return Err(Error::output(
            format,
            "an output password or key file is required",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_ids_roundtrip() {
        for f in Format::ALL {
            assert_eq!(f.id().parse::<Format>().unwrap(), f);
        }
        assert!("onenote".parse::<Format>().is_err());
    }

    #[test]
    fn detects_formats() {
        assert_eq!(detect(&kdbx::SIGNATURE), Some(Format::KeePassXc));
        assert_eq!(
            detect(br#"{"encrypted": false, "folders": [], "items": []}"#),
            Some(Format::Bitwarden)
        );
        assert_eq!(
            detect(br#" {"version":{"major":1,"minor":0},"exporterRpId":"x","accounts":[]}"#),
            Some(Format::Cxf)
        );
        assert_eq!(detect(b"name,url,username,password"), Some(Format::Chrome));
        assert_eq!(
            detect(b"url,username,password,totp,extra,name,grouping,fav\n"),
            Some(Format::LastPass)
        );
        assert_eq!(detect(b"a,b,c\n"), None);
        assert_eq!(
            detect(br#"{"version":"1","userId":"u","encrypted":false,"vaults":{}}"#),
            Some(Format::ProtonPass)
        );
        assert_eq!(
            detect(br#"{"shared_folders":[],"records":[{"login_url":""}]}"#),
            Some(Format::Keeper)
        );
        assert_eq!(
            detect(br#"{"folders":[],"items":[{"uuid":"x","fields":[]}]}"#),
            Some(Format::Enpass)
        );
        let pux = onepassword::tests::zip(&[("export.data", b"{}")]);
        assert_eq!(detect(&pux), Some(Format::OnePassword));
        let dash = onepassword::tests::zip(&[("credentials.csv", b"x")]);
        assert_eq!(detect(&dash), Some(Format::Dashlane));
    }
}
