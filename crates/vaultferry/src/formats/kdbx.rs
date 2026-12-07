//! KeePassXC keeps TOTP in `otp` (and still reads the old `TOTP Seed` /
//! `TOTP Settings` pair); KeePass 2.47+ uses `TimeOtp-*` fields. Passkeys
//! use KeePassXC's `KPEX_PASSKEY_*` attributes, with StrongBox's
//! `KPEX_PASSKEY_GENERATED_USER_ID` and `KPXC_PASSKEY_USERNAME` as fallbacks.
//! KeePass has no item types or favourites, so those are kept in entry
//! custom data to survive a round trip.

use std::collections::{HashMap, HashSet};

use chrono::NaiveDateTime;
use keepass::config::KdfConfig;
use keepass::db::{
    fields, CustomDataItem, CustomDataValue, Entry, EntryMut, EntryRef, GroupId, GroupRef, Value,
};
use keepass::{Database, DatabaseKey};
use zeroize::Zeroizing;

use crate::encoding::{b64_decode_lenient, b64url};
use crate::error::{Error, Result};
use crate::model::{
    Attachment, Card, CustomField, FieldKind, FolderPath, Identity, Item, ItemKind,
    PasswordHistoryEntry, SshKey, Url, Vault,
};
use crate::passkey::{der_to_pem, pem_to_der, Passkey};
use crate::report::{Report, Severity};
use crate::secret::{SecretBytes, SecretString};
use crate::totp::{OtpKind, Totp};

use super::{require_password, KdfStrength, ReadOptions, WriteOptions};

const FORMAT: &str = "kdbx";

pub const SIGNATURE: [u8; 4] = [0x03, 0xd9, 0xa2, 0x9a];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    KeePassXc,
    KeePass2,
}

mod kpex {
    pub const PREFIX: &str = "KPEX_PASSKEY";
    pub const USERNAME: &str = "KPEX_PASSKEY_USERNAME";
    pub const CREDENTIAL_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
    pub const PRIVATE_KEY_PEM: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
    pub const RELYING_PARTY: &str = "KPEX_PASSKEY_RELYING_PARTY";
    pub const USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
    pub const FLAG_BE: &str = "KPEX_PASSKEY_FLAG_BE";
    pub const FLAG_BS: &str = "KPEX_PASSKEY_FLAG_BS";
    pub const GENERATED_USER_ID: &str = "KPEX_PASSKEY_GENERATED_USER_ID";
    pub const STRONGBOX_USERNAME: &str = "KPXC_PASSKEY_USERNAME";
    pub const STRONGBOX_PREFIX: &str = "KPXC_PASSKEY";
    pub const TAG: &str = "Passkey";
}

mod otp {
    pub const URI: &str = "otp";
    pub const LEGACY_SEED: &str = "TOTP Seed";
    pub const LEGACY_SETTINGS: &str = "TOTP Settings";
    pub const KP2_PREFIX: &str = "TimeOtp-";
    pub const KP2_SECRET_BASE32: &str = "TimeOtp-Secret-Base32";
    pub const KP2_LENGTH: &str = "TimeOtp-Length";
    pub const KP2_PERIOD: &str = "TimeOtp-Period";
    pub const KP2_ALGORITHM: &str = "TimeOtp-Algorithm";
}

const EXTRA_URL_PREFIX: &str = "KP2A_URL";

const MARKER_KIND: &str = "vaultferry:kind";
const MARKER_FAVORITE: &str = "vaultferry:favorite";

const CARD_FIELDS: [&str; 7] = [
    "Cardholder Name",
    "Card Brand",
    "Card Number",
    "Expiry Month",
    "Expiry Year",
    "Security Code",
    "PIN",
];

const IDENTITY_FIELDS: [&str; 18] = [
    "Name Title",
    "First Name",
    "Middle Name",
    "Last Name",
    "Address 1",
    "Address 2",
    "Address 3",
    "City",
    "State",
    "Postal Code",
    "Country",
    "Company",
    "Email",
    "Phone",
    "SSN",
    "Identity Username",
    "Passport Number",
    "License Number",
];

const SSH_PRIVATE: &str = "SSH Private Key";
const SSH_PUBLIC: &str = "SSH Public Key";
const SSH_FINGERPRINT: &str = "SSH Fingerprint";

fn database_key(
    password: Option<&SecretString>,
    keyfile: Option<&SecretBytes>,
) -> Result<DatabaseKey> {
    let mut key = DatabaseKey::new();
    if let Some(password) = password {
        key = key.with_password(password.expose());
    }
    if let Some(keyfile) = keyfile {
        let mut reader = keyfile.expose();
        key = key.with_keyfile(&mut reader)?;
    }
    Ok(key)
}

pub fn read(data: &[u8], options: &ReadOptions, report: &mut Report) -> Result<Vault> {
    if !data.starts_with(&SIGNATURE) {
        return Err(Error::invalid(FORMAT, "not a KeePass database"));
    }
    if options.password.is_none() && options.keyfile.is_none() {
        return Err(Error::PasswordRequired);
    }
    let key = database_key(options.password.as_ref(), options.keyfile.as_ref())?;
    let db = Database::parse(data, key).map_err(|e| match e {
        keepass::db::DatabaseOpenError::Key(_) => Error::WrongCredentials,
        keepass::db::DatabaseOpenError::Cryptography(_) => Error::WrongCredentials,
        keepass::db::DatabaseOpenError::UnsupportedVersion => {
            Error::Unsupported("this KeePass database version cannot be read".into())
        }
        other => Error::invalid(FORMAT, other.to_string()),
    })?;

    let recycle_bin = db.recycle_bin().map(|g| g.id());
    let mut vault = Vault::default();
    walk_group(&db.root(), &[], recycle_bin, &mut vault, report);
    Ok(vault)
}

fn walk_group(
    group: &GroupRef<'_>,
    path: &[String],
    recycle_bin: Option<GroupId>,
    vault: &mut Vault,
    report: &mut Report,
) {
    for entry in group.entries() {
        let item = read_entry(&entry, path.to_vec(), report);
        vault.items.push(item);
    }
    let mut children: Vec<GroupRef<'_>> = group.groups().collect();
    children.sort_by(|a, b| a.name.cmp(&b.name));
    for child in children {
        if Some(child.id()) == recycle_bin {
            let skipped = count_entries(&child);
            if skipped > 0 {
                report.global(
                    Severity::Info,
                    format!("skipped {skipped} entr(y/ies) in the recycle bin"),
                );
            }
            continue;
        }
        let mut child_path = path.to_vec();
        child_path.push(child.name.clone());
        vault.folders.push(child_path.clone());
        walk_group(&child, &child_path, recycle_bin, vault, report);
    }
}

fn count_entries(group: &GroupRef<'_>) -> usize {
    group.entries().count() + group.groups().map(|g| count_entries(&g)).sum::<usize>()
}

fn to_utc(time: Option<NaiveDateTime>) -> Option<chrono::DateTime<chrono::Utc>> {
    time.map(|t| t.and_utc())
}

fn custom_data_str(entry: &Entry, key: &str) -> Option<String> {
    match entry.custom_data.get(key)?.value.as_ref()? {
        CustomDataValue::String(s) => Some(s.clone()),
        // keepass-rs decodes any value that happens to be valid base64
        // (such as "card" or "true") as binary, so undo that.
        CustomDataValue::Binary(b) => Some(crate::encoding::b64(b)),
    }
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value.filter(|v| !v.is_empty()).map(str::to_string)
}

fn non_empty_secret(value: Option<&str>) -> Option<SecretString> {
    value.filter(|v| !v.is_empty()).map(SecretString::from)
}

fn read_entry(entry: &EntryRef<'_>, folder: FolderPath, report: &mut Report) -> Item {
    let e: &Entry = entry;
    let get = |key: &str| e.get(key);
    let mut consumed: HashSet<String> =
        fields::KNOWN_FIELDS.iter().map(|s| s.to_string()).collect();

    let mut item = Item {
        id: e.id().uuid().to_string(),
        title: get(fields::TITLE).unwrap_or_default().to_string(),
        folder,
        username: non_empty(get(fields::USERNAME)),
        password: non_empty_secret(get(fields::PASSWORD)),
        notes: non_empty_secret(get(fields::NOTES)),
        created: to_utc(e.times.creation),
        modified: to_utc(e.times.last_modification),
        tags: e.tags.clone(),
        ..Item::default()
    };

    if let Some(url) = non_empty(get(fields::URL)) {
        item.urls.push(Url::new(url));
    }
    let mut extra_urls: Vec<(&String, &Value<String>)> = e
        .fields
        .iter()
        .filter(|(k, _)| k.starts_with(EXTRA_URL_PREFIX))
        .collect();
    extra_urls.sort_by_key(|(name, _)| natural_key(name));
    for (key, value) in extra_urls {
        consumed.insert(key.clone());
        if !value.get().is_empty() {
            item.urls.push(Url::new(value.get().clone()));
        }
    }

    read_totp(e, &mut item, &mut consumed, report);
    let has_passkey = read_passkey(e, &mut item, &mut consumed, report);
    if has_passkey {
        item.tags.retain(|t| t != kpex::TAG);
    }

    item.favorite = custom_data_str(e, MARKER_FAVORITE).as_deref() == Some("true");
    if let Some(kind) = custom_data_str(e, MARKER_KIND)
        .as_deref()
        .and_then(ItemKind::parse)
    {
        item.kind = kind;
        match kind {
            ItemKind::Card => item.card = Some(read_card(e, &mut consumed)),
            ItemKind::Identity => item.identity = Some(read_identity(e, &mut consumed)),
            ItemKind::SshKey => item.ssh_key = read_ssh(e, &mut consumed),
            ItemKind::Login | ItemKind::Note => {}
        }
    }

    let mut rest: Vec<(&String, &Value<String>)> = e
        .fields
        .iter()
        .filter(|(k, _)| !consumed.contains(k.as_str()))
        .collect();
    rest.sort_by(|a, b| a.0.cmp(b.0));
    for (name, value) in rest {
        let kind = if value.is_protected() {
            FieldKind::Hidden
        } else {
            FieldKind::Text
        };
        item.fields
            .push(CustomField::new(name.clone(), value.get().as_str(), kind));
    }

    for (name, attachment) in entry.attachments_named() {
        item.attachments.push(Attachment {
            name: name.to_string(),
            data: SecretBytes::new(attachment.data.get().clone()),
        });
    }

    if let Some(history) = &e.history {
        let mut seen: HashSet<&str> = HashSet::new();
        if let Some(current) = get(fields::PASSWORD) {
            seen.insert(current);
        }
        for old in history.get_entries() {
            let Some(password) = old.get(fields::PASSWORD).filter(|p| !p.is_empty()) else {
                continue;
            };
            if seen.insert(password) {
                item.password_history.push(PasswordHistoryEntry {
                    password: SecretString::from(password),
                    last_used: to_utc(old.times.last_modification),
                });
            }
        }
    }

    item
}

fn natural_key(name: &str) -> (usize, String) {
    let digits: String = name
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let number = digits
        .chars()
        .rev()
        .collect::<String>()
        .parse()
        .unwrap_or(0);
    (number, name.to_string())
}

fn read_totp(e: &Entry, item: &mut Item, consumed: &mut HashSet<String>, report: &mut Report) {
    let get = |key: &str| e.get(key);
    let push = |item: &mut Item, totp: Totp| {
        if !item.totp.iter().any(|t| t.secret == totp.secret) {
            item.totp.push(totp);
        }
    };

    if let Some(uri) = get(otp::URI).filter(|v| !v.is_empty()) {
        match Totp::parse(uri) {
            Ok(totp) => {
                consumed.insert(otp::URI.into());
                push(item, totp);
            }
            Err(err) => report.changed(
                item,
                format!("'otp' attribute could not be parsed ({err}); kept as a custom field"),
            ),
        }
    } else if let Some(seed) = get(otp::LEGACY_SEED).filter(|v| !v.is_empty()) {
        match Totp::from_legacy_keepassxc(seed, get(otp::LEGACY_SETTINGS)) {
            Ok(totp) => {
                consumed.insert(otp::LEGACY_SEED.into());
                consumed.insert(otp::LEGACY_SETTINGS.into());
                push(item, totp);
            }
            Err(err) => report.changed(
                item,
                format!("legacy 'TOTP Seed' could not be parsed ({err}); kept as a custom field"),
            ),
        }
    }

    if let Some(result) = Totp::from_keepass2(get) {
        match result {
            Ok(totp) => {
                for key in e.fields.keys().filter(|k| k.starts_with(otp::KP2_PREFIX)) {
                    consumed.insert(key.clone());
                }
                push(item, totp);
            }
            Err(err) => report.changed(
                item,
                format!(
                    "KeePass 2 TimeOtp fields could not be parsed ({err}); kept as custom fields"
                ),
            ),
        }
    }

    let mut spilled: Vec<(&String, &Value<String>)> = e
        .fields
        .iter()
        .filter(|(k, _)| Totp::is_spill_field_name(k))
        .collect();
    spilled.sort_by_key(|(name, _)| natural_key(name));
    for (key, value) in spilled {
        if let Ok(totp) = Totp::parse(value.get()) {
            consumed.insert(key.clone());
            push(item, totp);
        }
    }
}

fn read_passkey(
    e: &Entry,
    item: &mut Item,
    consumed: &mut HashSet<String>,
    report: &mut Report,
) -> bool {
    let get = |key: &str| e.get(key).filter(|v| !v.is_empty());
    let Some(pem) = get(kpex::PRIVATE_KEY_PEM) else {
        return false;
    };
    let rp_id = get(kpex::RELYING_PARTY).map(str::to_string);
    let credential_id = get(kpex::CREDENTIAL_ID).and_then(b64_decode_lenient);
    let private_key = pem_to_der(pem);

    let (Some(rp_id), Some(credential_id), Some(private_key)) = (rp_id, credential_id, private_key)
    else {
        report.changed(
            item,
            "passkey attributes are incomplete or malformed; kept as custom fields",
        );
        return false;
    };

    let user_handle = get(kpex::USER_HANDLE)
        .or_else(|| get(kpex::GENERATED_USER_ID))
        .and_then(b64_decode_lenient);
    let user_name = get(kpex::USERNAME)
        .or_else(|| get(kpex::STRONGBOX_USERNAME))
        .map(str::to_string)
        .or_else(|| item.username.clone());

    item.passkeys.push(Passkey {
        credential_id,
        rp_id,
        rp_name: None,
        user_name,
        user_display_name: None,
        user_handle,
        private_key,
        counter: 0,
        discoverable: true,
        created: item.created,
        fido2_extensions: None,
    });
    for key in e.fields.keys() {
        if key.starts_with(kpex::PREFIX) || key.starts_with(kpex::STRONGBOX_PREFIX) {
            consumed.insert(key.clone());
        }
    }
    true
}

fn take(e: &Entry, consumed: &mut HashSet<String>, key: &str) -> Option<String> {
    let value = e.get(key).filter(|v| !v.is_empty())?.to_string();
    consumed.insert(key.to_string());
    Some(value)
}

fn take_secret(e: &Entry, consumed: &mut HashSet<String>, key: &str) -> Option<SecretString> {
    take(e, consumed, key).map(SecretString::from)
}

fn read_card(e: &Entry, consumed: &mut HashSet<String>) -> Card {
    let [holder, brand, number, month, year, code, pin] = CARD_FIELDS;
    Card {
        cardholder_name: take(e, consumed, holder),
        brand: take(e, consumed, brand),
        number: take_secret(e, consumed, number),
        exp_month: take(e, consumed, month),
        exp_year: take(e, consumed, year),
        code: take_secret(e, consumed, code),
        pin: take_secret(e, consumed, pin),
    }
}

fn read_identity(e: &Entry, consumed: &mut HashSet<String>) -> Identity {
    let f = IDENTITY_FIELDS;
    let mut t = |i: usize| take(e, consumed, f[i]);
    let mut identity = Identity {
        title: t(0),
        first_name: t(1),
        middle_name: t(2),
        last_name: t(3),
        address1: t(4),
        address2: t(5),
        address3: t(6),
        city: t(7),
        state: t(8),
        postal_code: t(9),
        country: t(10),
        company: t(11),
        email: t(12),
        phone: t(13),
        ..Identity::default()
    };
    identity.ssn = take_secret(e, consumed, f[14]);
    identity.username = take(e, consumed, f[15]);
    identity.passport_number = take_secret(e, consumed, f[16]);
    identity.license_number = take_secret(e, consumed, f[17]);
    identity
}

fn read_ssh(e: &Entry, consumed: &mut HashSet<String>) -> Option<SshKey> {
    Some(SshKey {
        private_key: take_secret(e, consumed, SSH_PRIVATE)?,
        public_key: take(e, consumed, SSH_PUBLIC),
        fingerprint: take(e, consumed, SSH_FINGERPRINT),
    })
}

fn kdf_config(strength: KdfStrength) -> KdfConfig {
    match strength {
        KdfStrength::Default => KdfConfig::Argon2id {
            iterations: 10,
            memory: 64 * 1024 * 1024,
            parallelism: 4,
            version: argon2::Version::Version13,
        },
        KdfStrength::Insecure => KdfConfig::Argon2id {
            iterations: 1,
            memory: 64 * 1024,
            parallelism: 1,
            version: argon2::Version::Version13,
        },
    }
}

pub fn write(
    vault: &Vault,
    flavor: Flavor,
    options: &WriteOptions,
    report: &mut Report,
) -> Result<Zeroizing<Vec<u8>>> {
    require_password(options, FORMAT)?;
    let mut db = Database::new();
    db.config.kdf_config = kdf_config(options.kdf);
    db.meta.database_name = Some("Imported".into());
    db.root_mut().name = "Root".into();

    let root = db.root().id();
    let mut groups: HashMap<FolderPath, GroupId> = HashMap::new();
    groups.insert(Vec::new(), root);
    for path in vault.all_folders() {
        let parent = groups.get(&path[..path.len() - 1]).copied().unwrap_or(root);
        let Some(mut parent) = db.group_mut(parent) else {
            continue;
        };
        let mut group = parent.add_group();
        group.name = path.last().cloned().unwrap_or_default();
        let id = group.id();
        groups.insert(path, id);
    }

    let mut written = 0;
    for item in &vault.items {
        let group = groups.get(&item.folder).copied().unwrap_or(root);
        let passkeys: Vec<Option<&Passkey>> = if item.passkeys.is_empty() {
            vec![None]
        } else {
            item.passkeys.iter().map(Some).collect()
        };
        for (index, passkey) in passkeys.into_iter().enumerate() {
            let Some(mut parent) = db.group_mut(group) else {
                continue;
            };
            let mut entry = parent.add_entry();
            if index == 0 {
                fill_entry(&mut entry, item, flavor, report);
            } else {
                fill_extra_passkey_entry(&mut entry, item, index);
                report.changed(
                    item,
                    format!(
                        "KeePass holds one passkey per entry; passkey #{} written as a separate entry",
                        index + 1
                    ),
                );
            }
            if let Some(passkey) = passkey {
                write_passkey(&mut entry, item, passkey, flavor, report);
            }
            written += 1;
        }
    }
    report.items_written = written;

    let key = database_key(options.password.as_ref(), options.keyfile.as_ref())?;
    let mut out = Zeroizing::new(Vec::new());
    db.save(&mut *out, key)
        .map_err(|e| Error::output(FORMAT, e.to_string()))?;
    Ok(out)
}

fn is_reserved(name: &str) -> bool {
    fields::KNOWN_FIELDS.contains(&name)
        || name == otp::URI
        || name == otp::LEGACY_SEED
        || name == otp::LEGACY_SETTINGS
        || name.starts_with(otp::KP2_PREFIX)
        || name.starts_with(kpex::PREFIX)
        || name.starts_with(kpex::STRONGBOX_PREFIX)
        || name.starts_with(EXTRA_URL_PREFIX)
}

fn unique_name(entry: &Entry, wanted: &str) -> String {
    let wanted = if wanted.trim().is_empty() {
        "Field"
    } else {
        wanted
    };
    if !is_reserved(wanted) && entry.get(wanted).is_none() {
        return wanted.to_string();
    }
    (2..)
        .map(|n| format!("{wanted} ({n})"))
        .find(|candidate| entry.get(candidate).is_none())
        .unwrap_or_else(|| wanted.to_string())
}

fn set_marker(entry: &mut Entry, key: &str, value: &str) {
    entry.custom_data.insert(
        key.to_string(),
        CustomDataItem {
            value: Some(CustomDataValue::String(value.to_string())),
            last_modification_time: None,
        },
    );
}

fn set_opt(entry: &mut Entry, key: &str, value: Option<&str>, protected: bool) {
    if let Some(value) = value.filter(|v| !v.is_empty()) {
        if protected {
            entry.set_protected(key, value);
        } else {
            entry.set_unprotected(key, value);
        }
    }
}

fn fill_entry(entry: &mut EntryMut<'_>, item: &Item, flavor: Flavor, report: &mut Report) {
    entry.set_unprotected(fields::TITLE, item.title.as_str());
    set_opt(entry, fields::USERNAME, item.username.as_deref(), false);
    set_opt(
        entry,
        fields::PASSWORD,
        item.password.as_ref().map(SecretString::expose),
        true,
    );
    set_opt(
        entry,
        fields::NOTES,
        item.notes.as_ref().map(SecretString::expose),
        false,
    );
    entry.tags = item.tags.clone();
    if let Some(created) = item.created {
        entry.times.creation = Some(created.naive_utc());
    }
    if let Some(modified) = item.modified {
        entry.times.last_modification = Some(modified.naive_utc());
    }

    write_urls(entry, item, report);
    write_totp(entry, item, flavor, report);

    if item.favorite {
        set_marker(entry, MARKER_FAVORITE, "true");
        report.info(
            item,
            "KeePass has no favourites; the flag is kept in hidden entry data for round trips",
        );
    }
    if item.kind != ItemKind::Login {
        set_marker(entry, MARKER_KIND, item.kind.as_str());
    }
    write_typed_fields(entry, item, report);

    for field in &item.fields {
        let name = unique_name(entry, &field.name);
        if name != field.name {
            report.changed(
                item,
                format!(
                    "custom field '{}' renamed to '{name}' to avoid a clash",
                    field.name
                ),
            );
        }
        match field.kind {
            FieldKind::Hidden => entry.set_protected(name, field.value.expose()),
            FieldKind::Text => entry.set_unprotected(name, field.value.expose()),
            FieldKind::Boolean => {
                entry.set_unprotected(name, field.value.expose());
                report.info(
                    item,
                    format!("checkbox field '{}' stored as text", field.name),
                );
            }
        }
    }

    // History must be built before attachments are added, so the history
    // snapshots do not reference attachments.
    for old in item.password_history.iter().rev() {
        let mut snapshot: Entry = (**entry).clone();
        snapshot.history = None;
        snapshot.set_protected(fields::PASSWORD, old.password.expose());
        if let Some(when) = old.last_used {
            snapshot.times.last_modification = Some(when.naive_utc());
        }
        entry
            .history
            .get_or_insert_with(Default::default)
            .add_entry(snapshot);
    }

    let mut used: HashSet<String> = HashSet::new();
    for attachment in &item.attachments {
        let mut name = attachment.name.clone();
        if name.is_empty() {
            name = "attachment".into();
        }
        let base = name.clone();
        let mut n = 2;
        while !used.insert(name.clone()) {
            name = format!("{base} ({n})");
            n += 1;
        }
        if name != attachment.name {
            report.changed(
                item,
                format!("attachment '{}' renamed to '{name}'", attachment.name),
            );
        }
        entry.add_attachment(name, Value::protected(attachment.data.expose().to_vec()));
    }
}

fn write_urls(entry: &mut Entry, item: &Item, report: &mut Report) {
    for (index, url) in item.urls.iter().enumerate() {
        let key = match index {
            0 => fields::URL.to_string(),
            1 => EXTRA_URL_PREFIX.to_string(),
            n => format!("{EXTRA_URL_PREFIX}_{}", n - 1),
        };
        entry.set_unprotected(key, url.url.as_str());
    }
    if item.urls.iter().any(|u| u.match_rule.is_some()) {
        report.lost(
            item,
            "URI match rules (a Bitwarden feature) are not supported by KeePass",
        );
    }
}

fn write_totp(entry: &mut Entry, item: &Item, flavor: Flavor, report: &mut Report) {
    let Some((first, rest)) = item.totp.split_first() else {
        return;
    };
    match flavor {
        Flavor::KeePassXc => entry.set_protected(otp::URI, first.to_otpauth()),
        Flavor::KeePass2 if first.kind == OtpKind::Steam => {
            entry.set_protected(otp::URI, first.to_otpauth());
            report.changed(
                item,
                "KeePass 2 has no Steam Guard support; the code is stored as an 'otp' URI for plugins and KeePassXC",
            );
        }
        Flavor::KeePass2 => {
            if first.issuer.is_some() || first.account.is_some() {
                report.info(item, "KeePass 2 TOTP fields have no issuer/account label");
            }
            entry.set_protected(otp::KP2_SECRET_BASE32, first.secret_base32());
            entry.set_unprotected(otp::KP2_LENGTH, first.digits.to_string());
            entry.set_unprotected(otp::KP2_PERIOD, first.period.to_string());
            entry.set_unprotected(otp::KP2_ALGORITHM, first.algorithm.keepass2_name());
        }
    }
    for (index, extra) in rest.iter().enumerate() {
        let name = unique_name(entry, &format!("TOTP {}", index + 2));
        entry.set_protected(name.as_str(), extra.to_otpauth());
        report.changed(
            item,
            format!("KeePass shows one TOTP per entry; an extra code was stored in field '{name}'"),
        );
    }
}

fn write_typed_fields(entry: &mut Entry, item: &Item, report: &mut Report) {
    if let Some(card) = &item.card {
        let [holder, brand, number, month, year, code, pin] = CARD_FIELDS;
        set_opt(entry, holder, card.cardholder_name.as_deref(), false);
        set_opt(entry, brand, card.brand.as_deref(), false);
        set_opt(
            entry,
            number,
            card.number.as_ref().map(SecretString::expose),
            true,
        );
        set_opt(entry, month, card.exp_month.as_deref(), false);
        set_opt(entry, year, card.exp_year.as_deref(), false);
        set_opt(
            entry,
            code,
            card.code.as_ref().map(SecretString::expose),
            true,
        );
        set_opt(
            entry,
            pin,
            card.pin.as_ref().map(SecretString::expose),
            true,
        );
        report.changed(
            item,
            "card details stored as entry fields (KeePass has no card type)",
        );
    }
    if let Some(id) = &item.identity {
        let f = IDENTITY_FIELDS;
        let plain = [
            &id.title,
            &id.first_name,
            &id.middle_name,
            &id.last_name,
            &id.address1,
            &id.address2,
            &id.address3,
            &id.city,
            &id.state,
            &id.postal_code,
            &id.country,
            &id.company,
            &id.email,
            &id.phone,
        ];
        for (name, value) in f.iter().zip(plain) {
            set_opt(entry, name, value.as_deref(), false);
        }
        set_opt(
            entry,
            f[14],
            id.ssn.as_ref().map(SecretString::expose),
            true,
        );
        set_opt(entry, f[15], id.username.as_deref(), false);
        set_opt(
            entry,
            f[16],
            id.passport_number.as_ref().map(SecretString::expose),
            true,
        );
        set_opt(
            entry,
            f[17],
            id.license_number.as_ref().map(SecretString::expose),
            true,
        );
        report.changed(
            item,
            "identity details stored as entry fields (KeePass has no identity type)",
        );
    }
    if let Some(ssh) = &item.ssh_key {
        entry.set_protected(SSH_PRIVATE, ssh.private_key.expose());
        set_opt(entry, SSH_PUBLIC, ssh.public_key.as_deref(), false);
        set_opt(entry, SSH_FINGERPRINT, ssh.fingerprint.as_deref(), false);
        report.changed(
            item,
            "SSH key stored as entry fields; configure KeeAgent / the SSH agent integration manually",
        );
    }
}

fn fill_extra_passkey_entry(entry: &mut Entry, item: &Item, index: usize) {
    entry.set_unprotected(
        fields::TITLE,
        format!("{} (Passkey {})", item.label(), index + 1),
    );
    set_opt(entry, fields::USERNAME, item.username.as_deref(), false);
    if let Some(url) = item.urls.first() {
        entry.set_unprotected(fields::URL, url.url.as_str());
    }
}

fn write_passkey(
    entry: &mut Entry,
    item: &Item,
    passkey: &Passkey,
    flavor: Flavor,
    report: &mut Report,
) {
    let user_name = passkey
        .user_name
        .clone()
        .or_else(|| item.username.clone())
        .unwrap_or_default();
    entry.set_unprotected(kpex::USERNAME, user_name);
    entry.set_protected(kpex::CREDENTIAL_ID, b64url(&passkey.credential_id));
    entry.set_protected(
        kpex::PRIVATE_KEY_PEM,
        der_to_pem(passkey.private_key.expose()).expose(),
    );
    entry.set_unprotected(kpex::RELYING_PARTY, passkey.rp_id.as_str());
    match &passkey.user_handle {
        Some(handle) => entry.set_protected(kpex::USER_HANDLE, b64url(handle)),
        None => report.changed(
            item,
            "passkey has no user handle; KeePassXC will not offer it for usernameless sign-in",
        ),
    }
    entry.set_unprotected(kpex::FLAG_BE, "1");
    entry.set_unprotected(kpex::FLAG_BS, "1");
    if !entry.tags.iter().any(|t| t == kpex::TAG) {
        entry.tags.push(kpex::TAG.to_string());
    }
    if passkey.counter != 0 {
        report.changed(
            item,
            "KeePassXC does not store passkey signature counters; the counter restarts at 0",
        );
    }
    passkey.report_dropped_extensions(item, report, "KeePass");
    if !passkey.discoverable {
        report.changed(
            item,
            "KeePassXC treats every passkey as discoverable; the non-discoverable flag was dropped",
        );
    }
    if passkey.rp_name.is_some() || passkey.user_display_name.is_some() {
        report.info(
            item,
            "passkey display names (relying party / user) are not stored by KeePass",
        );
    }
    if flavor == Flavor::KeePass2 {
        report.info(
            item,
            "KeePass 2 needs a passkey plugin that reads KeePassXC's KPEX_PASSKEY_* attributes",
        );
    }
}
