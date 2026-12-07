pub mod bitwarden;
pub mod cxf;
pub mod kdbx;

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
}

impl Format {
    pub const ALL: [Format; 4] = [
        Format::KeePassXc,
        Format::KeePass2,
        Format::Bitwarden,
        Format::Cxf,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Format::KeePassXc => "keepassxc",
            Format::KeePass2 => "keepass2",
            Format::Bitwarden => "bitwarden",
            Format::Cxf => "cxf",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Format::KeePassXc => "KeePassXC database (.kdbx, KDBX 4)",
            Format::KeePass2 => "KeePass 2 database (.kdbx, KDBX 4, TimeOtp fields)",
            Format::Bitwarden => {
                "Bitwarden / Vaultwarden JSON export (plain or password protected)"
            }
            Format::Cxf => "FIDO Credential Exchange Format 1.0 (JSON)",
        }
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
    let text = std::str::from_utf8(data).ok()?;
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with('{') {
        return None;
    }
    if trimmed.contains("\"exporterRpId\"") && trimmed.contains("\"accounts\"") {
        return Some(Format::Cxf);
    }
    if trimmed.contains("\"encrypted\"")
        && (trimmed.contains("\"items\"") || trimmed.contains("\"passwordProtected\""))
    {
        return Some(Format::Bitwarden);
    }
    None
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
        Format::Cxf => cxf::read(data, report)?,
    };
    report.items_read = vault.items.len();
    Ok(vault)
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
        assert!("lastpass".parse::<Format>().is_err());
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
        assert_eq!(detect(b"name,url,username,password"), None);
    }
}
