use chrono::{DateTime, Utc};

use crate::passkey::Passkey;
use crate::secret::{SecretBytes, SecretString};
use crate::totp::Totp;

pub type FolderPath = Vec<String>;

#[derive(Debug, Clone, Default)]
pub struct Vault {
    pub items: Vec<Item>,
    pub folders: Vec<FolderPath>,
}

impl Vault {
    pub fn all_folders(&self) -> Vec<FolderPath> {
        let mut out: Vec<FolderPath> = Vec::new();
        let candidates = self
            .folders
            .iter()
            .chain(self.items.iter().map(|item| &item.folder));
        for path in candidates {
            for depth in 1..=path.len() {
                let prefix = path[..depth].to_vec();
                if !out.contains(&prefix) {
                    out.push(prefix);
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ItemKind {
    #[default]
    Login,
    Note,
    Card,
    Identity,
    SshKey,
}

impl ItemKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ItemKind::Login => "login",
            ItemKind::Note => "note",
            ItemKind::Card => "card",
            ItemKind::Identity => "identity",
            ItemKind::SshKey => "ssh-key",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "login" => ItemKind::Login,
            "note" => ItemKind::Note,
            "card" => ItemKind::Card,
            "identity" => ItemKind::Identity,
            "ssh-key" => ItemKind::SshKey,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct Item {
    pub id: String,
    pub kind: ItemKind,
    pub title: String,
    pub folder: FolderPath,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub notes: Option<SecretString>,
    pub created: Option<DateTime<Utc>>,
    pub modified: Option<DateTime<Utc>>,
    pub username: Option<String>,
    pub password: Option<SecretString>,
    pub urls: Vec<Url>,
    pub totp: Vec<Totp>,
    pub passkeys: Vec<Passkey>,
    pub card: Option<Card>,
    pub identity: Option<Identity>,
    pub ssh_key: Option<SshKey>,
    pub fields: Vec<CustomField>,
    pub attachments: Vec<Attachment>,
    pub password_history: Vec<PasswordHistoryEntry>,
}

impl Item {
    pub fn label(&self) -> String {
        if self.title.is_empty() {
            format!("(untitled {})", self.kind.as_str())
        } else {
            self.title.clone()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Url {
    pub url: String,
    pub match_rule: Option<u8>,
}

impl Url {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            match_rule: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FieldKind {
    #[default]
    Text,
    Hidden,
    Boolean,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CustomField {
    pub name: String,
    pub value: SecretString,
    pub kind: FieldKind,
}

impl CustomField {
    pub fn new(name: impl Into<String>, value: impl Into<SecretString>, kind: FieldKind) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            kind,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Attachment {
    pub name: String,
    pub data: SecretBytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PasswordHistoryEntry {
    pub password: SecretString,
    pub last_used: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Card {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<SecretString>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<SecretString>,
    pub pin: Option<SecretString>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub struct Identity {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub company: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub ssn: Option<SecretString>,
    pub username: Option<String>,
    pub passport_number: Option<SecretString>,
    pub license_number: Option<SecretString>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SshKey {
    pub private_key: SecretString,
    pub public_key: Option<String>,
    pub fingerprint: Option<String>,
}
