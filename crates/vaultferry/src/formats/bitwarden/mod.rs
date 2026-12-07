//! Account-restricted encrypted exports use the account key and can only be
//! opened by Bitwarden. Plain JSON exports carry no attachments; the ZIP
//! export does (see `archive`).

pub(super) mod archive;
mod crypto;

use std::collections::HashMap;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::encoding::{b64_decode_lenient, b64url};
use crate::error::{Error, Result};
use crate::model::{
    Card, CustomField, FieldKind, FolderPath, Identity, Item, ItemKind, PasswordHistoryEntry,
    SshKey, Url, Vault,
};
use crate::passkey::{
    bitwarden_credential_id_decode, bitwarden_credential_id_encode, KeyAlgorithm, Passkey,
};
use crate::report::{Report, Severity};
use crate::secret::{SecretBytes, SecretString};
use crate::totp::Totp;

use super::{KdfStrength, ReadOptions, WriteOptions};

pub(super) const FORMAT: &str = "Bitwarden JSON";

const TYPE_LOGIN: u8 = 1;
const TYPE_NOTE: u8 = 2;
const TYPE_CARD: u8 = 3;
const TYPE_IDENTITY: u8 = 4;
const TYPE_SSH_KEY: u8 = 5;

const FIELD_TEXT: u8 = 0;
const FIELD_HIDDEN: u8 = 1;
const FIELD_BOOLEAN: u8 = 2;
const FIELD_LINKED: u8 = 3;

#[derive(Deserialize, Serialize, Default, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    #[serde(default)]
    encrypted: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    password_protected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_type: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_iterations: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_memory: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_parallelism: Option<u32>,
    #[serde(
        rename = "encKeyValidation_DO_NOT_EDIT",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    enc_key_validation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data: Option<String>,
}

#[derive(Deserialize, Serialize, Default, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct Export {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Vec<BwFolder>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    collections: Vec<BwFolder>,
    #[serde(default)]
    items: Vec<BwItem>,
}

#[derive(Deserialize, Serialize, Default, Zeroize)]
#[serde(rename_all = "camelCase")]
struct BwFolder {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize, Serialize, Default, Zeroize)]
#[serde(rename_all = "camelCase")]
struct BwItem {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    organization_id: Option<String>,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    collection_ids: Option<Vec<String>>,
    #[serde(rename = "type")]
    kind: u8,
    #[serde(default)]
    reprompt: u8,
    #[serde(default)]
    name: String,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fields: Option<Vec<BwField>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    login: Option<BwLogin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secure_note: Option<BwSecureNote>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    card: Option<BwCard>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<BwIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ssh_key: Option<BwSshKey>,
    #[serde(default)]
    password_history: Option<Vec<BwPasswordHistory>>,
    #[serde(default)]
    revision_date: Option<String>,
    #[serde(default)]
    creation_date: Option<String>,
    #[serde(default)]
    deleted_date: Option<String>,
}

#[derive(Deserialize, Serialize, Default, Zeroize)]
#[serde(rename_all = "camelCase")]
struct BwField {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(rename = "type", default)]
    kind: u8,
    #[serde(default)]
    linked_id: Option<u32>,
}

#[derive(Deserialize, Serialize, Default, Zeroize)]
#[serde(rename_all = "camelCase")]
struct BwLogin {
    #[serde(default)]
    uris: Option<Vec<BwUri>>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fido2_credentials: Option<Vec<BwFido2>>,
}

#[derive(Deserialize, Serialize, Default, Zeroize)]
#[serde(rename_all = "camelCase")]
struct BwUri {
    #[serde(rename = "match", default)]
    match_rule: Option<u8>,
    #[serde(default)]
    uri: Option<String>,
}

#[derive(Deserialize, Serialize, Default, Zeroize)]
#[serde(rename_all = "camelCase")]
struct BwFido2 {
    #[serde(default)]
    credential_id: String,
    #[serde(default)]
    key_type: String,
    #[serde(default)]
    key_algorithm: String,
    #[serde(default)]
    key_curve: String,
    #[serde(default)]
    key_value: String,
    #[serde(default)]
    rp_id: String,
    #[serde(default)]
    user_handle: Option<String>,
    #[serde(default)]
    user_name: Option<String>,
    #[serde(default)]
    counter: String,
    #[serde(default)]
    rp_name: Option<String>,
    #[serde(default)]
    user_display_name: Option<String>,
    #[serde(default)]
    discoverable: String,
    #[serde(default)]
    creation_date: Option<String>,
}

#[derive(Deserialize, Serialize, Default, Zeroize)]
#[serde(rename_all = "camelCase")]
struct BwSecureNote {
    #[serde(rename = "type", default)]
    kind: u8,
}

#[derive(Deserialize, Serialize, Default, Zeroize)]
#[serde(rename_all = "camelCase")]
struct BwCard {
    #[serde(default)]
    cardholder_name: Option<String>,
    #[serde(default)]
    brand: Option<String>,
    #[serde(default)]
    number: Option<String>,
    #[serde(default)]
    exp_month: Option<String>,
    #[serde(default)]
    exp_year: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Deserialize, Serialize, Default, Zeroize)]
#[serde(rename_all = "camelCase")]
struct BwIdentity {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    first_name: Option<String>,
    #[serde(default)]
    middle_name: Option<String>,
    #[serde(default)]
    last_name: Option<String>,
    #[serde(default)]
    address1: Option<String>,
    #[serde(default)]
    address2: Option<String>,
    #[serde(default)]
    address3: Option<String>,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    postal_code: Option<String>,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    company: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    phone: Option<String>,
    #[serde(default)]
    ssn: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    passport_number: Option<String>,
    #[serde(default)]
    license_number: Option<String>,
}

#[derive(Deserialize, Serialize, Default, Zeroize)]
#[serde(rename_all = "camelCase")]
struct BwSshKey {
    #[serde(default)]
    private_key: String,
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    key_fingerprint: String,
}

#[derive(Deserialize, Serialize, Default, Zeroize)]
#[serde(rename_all = "camelCase")]
struct BwPasswordHistory {
    #[serde(default)]
    last_used_date: Option<String>,
    #[serde(default)]
    password: String,
}

fn json_error(e: serde_json::Error) -> Error {
    Error::invalid(FORMAT, e.to_string())
}

pub fn read(data: &[u8], options: &ReadOptions, report: &mut Report) -> Result<Vault> {
    if super::tabular::is_zip(data) {
        return archive::read(
            data,
            |json, report| read_json(json, options, report),
            report,
        );
    }
    read_json(data, options, report)
}

fn read_json(data: &[u8], options: &ReadOptions, report: &mut Report) -> Result<Vault> {
    let envelope: Envelope = serde_json::from_slice(data).map_err(json_error)?;
    if !envelope.encrypted {
        return parse_plain(data, report);
    }
    if !envelope.password_protected {
        return Err(Error::Unsupported(
            "this is an account-restricted Bitwarden export, which only Bitwarden can decrypt; \
             export again choosing 'Password protected' or an unencrypted format"
                .into(),
        ));
    }
    let password = options.password.as_ref().ok_or(Error::PasswordRequired)?;
    let plain = crypto::decrypt_export(&envelope, password)?;
    parse_plain(&plain, report)
}

fn parse_date(value: Option<&String>) -> Option<DateTime<Utc>> {
    value
        .and_then(|v| DateTime::parse_from_rfc3339(v).ok())
        .map(|d| d.with_timezone(&Utc))
}

fn split_path(name: &str) -> FolderPath {
    name.split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn opt(value: &Option<String>) -> Option<String> {
    value.as_ref().filter(|v| !v.is_empty()).cloned()
}

fn opt_secret(value: &Option<String>) -> Option<SecretString> {
    value
        .as_ref()
        .filter(|v| !v.is_empty())
        .map(|v| SecretString::from(v.as_str()))
}

fn parse_plain(data: &[u8], report: &mut Report) -> Result<Vault> {
    let export: Export = serde_json::from_slice(data).map_err(json_error)?;
    if export.encrypted {
        return Err(Error::invalid(FORMAT, "nested encrypted export"));
    }

    let folder_paths: HashMap<&str, FolderPath> = export
        .folders
        .iter()
        .chain(export.collections.iter())
        .filter_map(|f| Some((f.id.as_deref()?, split_path(&f.name))))
        .collect();

    let mut vault = Vault {
        folders: export
            .folders
            .iter()
            .chain(export.collections.iter())
            .map(|f| split_path(&f.name))
            .collect(),
        items: Vec::with_capacity(export.items.len()),
    };
    let mut trashed = 0;
    for bw in &export.items {
        if bw.deleted_date.is_some() {
            trashed += 1;
            continue;
        }
        if let Some(item) = read_item(bw, &folder_paths, report) {
            vault.items.push(item);
        }
    }
    if trashed > 0 {
        report.global(
            Severity::Info,
            format!("skipped {trashed} item(s) in the Bitwarden trash"),
        );
    }
    Ok(vault)
}

fn read_item(
    bw: &BwItem,
    folders: &HashMap<&str, FolderPath>,
    report: &mut Report,
) -> Option<Item> {
    let mut item = Item {
        id: bw.id.clone().unwrap_or_default(),
        title: bw.name.clone(),
        favorite: bw.favorite,
        notes: opt_secret(&bw.notes),
        created: parse_date(bw.creation_date.as_ref()),
        modified: parse_date(bw.revision_date.as_ref()),
        ..Item::default()
    };

    item.kind = match bw.kind {
        TYPE_LOGIN => ItemKind::Login,
        TYPE_NOTE => ItemKind::Note,
        TYPE_CARD => ItemKind::Card,
        TYPE_IDENTITY => ItemKind::Identity,
        TYPE_SSH_KEY => ItemKind::SshKey,
        other => {
            report.lost(
                &item,
                format!("unsupported Bitwarden item type {other}; item skipped"),
            );
            return None;
        }
    };

    let collections = bw.collection_ids.as_deref().unwrap_or_default();
    if let Some(path) = bw.folder_id.as_deref().and_then(|id| folders.get(id)) {
        item.folder = path.clone();
        if !collections.is_empty() {
            report.changed(
                &item,
                "item is in a folder and in collections; only the folder was kept",
            );
        }
    } else if let Some(ids) = &bw.collection_ids {
        if let Some(path) = ids.iter().find_map(|id| folders.get(id.as_str())) {
            item.folder = path.clone();
        }
        if ids.len() > 1 {
            report.changed(
                &item,
                format!(
                    "item belongs to {} collections; placed in the first one",
                    ids.len()
                ),
            );
        }
    }

    if bw.reprompt != 0 {
        report.info(
            &item,
            "Bitwarden 'master password re-prompt' setting is not carried over",
        );
    }

    if let Some(login) = &bw.login {
        read_login(login, &mut item, report);
    }
    if let Some(card) = &bw.card {
        item.card = Some(Card {
            cardholder_name: opt(&card.cardholder_name),
            brand: opt(&card.brand),
            number: opt_secret(&card.number),
            exp_month: opt(&card.exp_month),
            exp_year: opt(&card.exp_year),
            code: opt_secret(&card.code),
            pin: None,
        });
    }
    if let Some(id) = &bw.identity {
        item.identity = Some(Identity {
            title: opt(&id.title),
            first_name: opt(&id.first_name),
            middle_name: opt(&id.middle_name),
            last_name: opt(&id.last_name),
            address1: opt(&id.address1),
            address2: opt(&id.address2),
            address3: opt(&id.address3),
            city: opt(&id.city),
            state: opt(&id.state),
            postal_code: opt(&id.postal_code),
            country: opt(&id.country),
            company: opt(&id.company),
            email: opt(&id.email),
            phone: opt(&id.phone),
            ssn: opt_secret(&id.ssn),
            username: opt(&id.username),
            passport_number: opt_secret(&id.passport_number),
            license_number: opt_secret(&id.license_number),
        });
    }
    if let Some(ssh) = &bw.ssh_key {
        item.ssh_key = Some(SshKey {
            private_key: SecretString::from(ssh.private_key.as_str()),
            public_key: Some(ssh.public_key.clone()).filter(|s| !s.is_empty()),
            fingerprint: Some(ssh.key_fingerprint.clone()).filter(|s| !s.is_empty()),
        });
    }

    for field in bw.fields.iter().flatten() {
        let name = field.name.clone().unwrap_or_default();
        let kind = match field.kind {
            FIELD_TEXT => FieldKind::Text,
            FIELD_HIDDEN => FieldKind::Hidden,
            FIELD_BOOLEAN => FieldKind::Boolean,
            FIELD_LINKED => {
                report.lost(
                    &item,
                    format!("linked field '{name}' has no equivalent outside Bitwarden"),
                );
                continue;
            }
            other => {
                report.changed(
                    &item,
                    format!("field '{name}' has unknown type {other}; kept as text"),
                );
                FieldKind::Text
            }
        };
        let value = field.value.as_deref().unwrap_or_default();
        if kind == FieldKind::Hidden && Totp::is_spill_field_name(&name) {
            if let Ok(totp) = Totp::parse(value) {
                item.totp.push(totp);
                continue;
            }
        }
        item.fields.push(CustomField::new(name, value, kind));
    }

    for old in bw.password_history.iter().flatten() {
        if old.password.is_empty() {
            continue;
        }
        item.password_history.push(PasswordHistoryEntry {
            password: SecretString::from(old.password.as_str()),
            last_used: parse_date(old.last_used_date.as_ref()),
        });
    }

    Some(item)
}

fn read_login(login: &BwLogin, item: &mut Item, report: &mut Report) {
    item.username = opt(&login.username);
    item.password = opt_secret(&login.password);
    for uri in login.uris.iter().flatten() {
        if let Some(url) = uri.uri.as_ref().filter(|u| !u.is_empty()) {
            item.urls.push(Url {
                url: url.clone(),
                match_rule: uri.match_rule,
            });
        }
    }
    if let Some(totp) = login.totp.as_ref().filter(|t| !t.is_empty()) {
        match Totp::parse(totp) {
            Ok(totp) => item.totp.push(totp),
            Err(err) => {
                item.fields
                    .push(CustomField::new("TOTP", totp.as_str(), FieldKind::Hidden));
                report.changed(
                    item,
                    format!("TOTP value could not be parsed ({err}); kept as a hidden field"),
                );
            }
        }
    }
    for cred in login.fido2_credentials.iter().flatten() {
        match read_fido2(cred) {
            Some(passkey) => item.passkeys.push(passkey),
            None => report.lost(
                item,
                format!("passkey for '{}' is malformed and was skipped", cred.rp_id),
            ),
        }
    }
}

fn read_fido2(cred: &BwFido2) -> Option<Passkey> {
    Some(Passkey {
        credential_id: bitwarden_credential_id_decode(&cred.credential_id)?,
        rp_id: Some(cred.rp_id.clone()).filter(|s| !s.is_empty())?,
        rp_name: cred.rp_name.clone().filter(|s| !s.is_empty()),
        user_name: cred.user_name.clone().filter(|s| !s.is_empty()),
        user_display_name: cred.user_display_name.clone().filter(|s| !s.is_empty()),
        user_handle: cred.user_handle.as_deref().and_then(b64_decode_lenient),
        private_key: SecretBytes::new(b64_decode_lenient(&cred.key_value)?),
        counter: cred.counter.trim().parse().unwrap_or(0),
        discoverable: cred.discoverable.trim() != "false",
        created: parse_date(cred.creation_date.as_ref()),
        fido2_extensions: None,
    })
}

fn format_date(date: DateTime<Utc>) -> String {
    date.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn some_if(value: &Option<String>) -> Option<String> {
    value.clone().filter(|v| !v.is_empty())
}

fn some_secret(value: &Option<SecretString>) -> Option<String> {
    value
        .as_ref()
        .filter(|v| !v.is_empty())
        .map(|v| v.expose().to_string())
}

fn item_id(source: &str) -> String {
    uuid::Uuid::parse_str(source)
        .map(|u| u.to_string())
        .unwrap_or_else(|_| uuid::Uuid::new_v4().to_string())
}

pub fn write(
    vault: &Vault,
    options: &WriteOptions,
    report: &mut Report,
) -> Result<Zeroizing<Vec<u8>>> {
    if options.keyfile.is_some() {
        report.global(
            Severity::Info,
            "key files are not used by Bitwarden exports and were ignored",
        );
    }

    let mut export = Export::default();
    let mut folder_ids: HashMap<FolderPath, String> = HashMap::new();
    for path in vault.all_folders() {
        let id = uuid::Uuid::new_v4().to_string();
        // Bitwarden nests folders by '/', so a slash inside one name would
        // create a level that never existed.
        let segments: Vec<String> = path.iter().map(|s| s.replace('/', "\u{2215}")).collect();
        if segments != path {
            report.global(
                Severity::Changed,
                format!(
                    "folder '{}' contains '/', which Bitwarden reads as nesting; replaced with '\u{2215}'",
                    path.join(" > ")
                ),
            );
        }
        export.folders.push(BwFolder {
            id: Some(id.clone()),
            name: segments.join("/"),
        });
        folder_ids.insert(path, id);
    }

    let now = Utc::now();
    for item in &vault.items {
        let folder_id = folder_ids.get(&item.folder).cloned();
        for bw in write_item(item, folder_id, now, report) {
            export.items.push(bw);
        }
    }
    report.items_written = export.items.len();

    let plain = Zeroizing::new(
        serde_json::to_vec_pretty(&export).map_err(|e| Error::output(FORMAT, e.to_string()))?,
    );
    let Some(password) = &options.password else {
        return Ok(plain);
    };
    let kdf = match options.kdf {
        KdfStrength::Default => crypto::Kdf::Pbkdf2 {
            iterations: 600_000,
        },
        KdfStrength::Insecure => crypto::Kdf::Pbkdf2 { iterations: 5_000 },
    };
    let envelope = crypto::encrypt_export(&plain, password, kdf)?;
    let out =
        serde_json::to_vec_pretty(&envelope).map_err(|e| Error::output(FORMAT, e.to_string()))?;
    Ok(Zeroizing::new(out))
}

fn write_item(
    item: &Item,
    folder_id: Option<String>,
    now: DateTime<Utc>,
    report: &mut Report,
) -> Vec<BwItem> {
    let mut bw = BwItem {
        id: Some(item_id(&item.id)),
        folder_id,
        name: if item.title.is_empty() {
            item.label()
        } else {
            item.title.clone()
        },
        notes: some_secret(&item.notes),
        favorite: item.favorite,
        creation_date: Some(format_date(item.created.unwrap_or(now))),
        revision_date: Some(format_date(item.modified.or(item.created).unwrap_or(now))),
        ..BwItem::default()
    };
    let mut fields: Vec<BwField> = item.fields.iter().map(write_field).collect();

    bw.kind = match item.kind {
        ItemKind::Login => TYPE_LOGIN,
        ItemKind::Note => TYPE_NOTE,
        ItemKind::Card => TYPE_CARD,
        ItemKind::Identity => TYPE_IDENTITY,
        ItemKind::SshKey => TYPE_SSH_KEY,
    };

    let mut extra_items = Vec::new();
    if item.kind == ItemKind::Login {
        let mut login = BwLogin {
            username: some_if(&item.username),
            password: some_secret(&item.password),
            uris: Some(
                item.urls
                    .iter()
                    .map(|u| BwUri {
                        uri: Some(u.url.clone()),
                        match_rule: u.match_rule,
                    })
                    .collect(),
            ),
            ..BwLogin::default()
        };
        if let Some((first, rest)) = item.totp.split_first() {
            login.totp = Some(first.to_bitwarden());
            for (i, extra) in rest.iter().enumerate() {
                let name = format!("TOTP {}", i + 2);
                report.changed(item, format!("Bitwarden holds one TOTP per item; an extra code was stored in hidden field '{name}'"));
                fields.push(BwField {
                    name: Some(name),
                    value: Some(extra.to_bitwarden()),
                    kind: FIELD_HIDDEN,
                    linked_id: None,
                });
            }
        }
        let usable: Vec<&Passkey> = item
            .passkeys
            .iter()
            .filter(|p| {
                let alg = p.algorithm();
                let ok = alg == KeyAlgorithm::EcdsaP256;
                if !ok {
                    report.lost(
                        item,
                        format!(
                            "passkey for '{}' uses {}; Bitwarden only supports ECDSA P-256",
                            p.rp_id,
                            alg.name()
                        ),
                    );
                }
                ok
            })
            .collect();
        for passkey in &usable {
            passkey.report_dropped_extensions(item, report, "Bitwarden");
        }
        if let Some((first, rest)) = usable.split_first() {
            login.fido2_credentials = Some(vec![write_fido2(first, item, now)]);
            for (i, extra) in rest.iter().enumerate() {
                report.changed(
                    item,
                    format!("Bitwarden holds one passkey per login; passkey #{} written as a separate login", i + 2),
                );
                let mut copy = BwItem {
                    id: Some(uuid::Uuid::new_v4().to_string()),
                    folder_id: bw.folder_id.clone(),
                    kind: TYPE_LOGIN,
                    name: format!("{} (Passkey {})", bw.name, i + 2),
                    creation_date: bw.creation_date.clone(),
                    revision_date: bw.revision_date.clone(),
                    ..BwItem::default()
                };
                copy.login = Some(BwLogin {
                    username: login.username.clone(),
                    uris: Some(
                        item.urls
                            .iter()
                            .map(|u| BwUri {
                                uri: Some(u.url.clone()),
                                match_rule: u.match_rule,
                            })
                            .collect(),
                    ),
                    fido2_credentials: Some(vec![write_fido2(extra, item, now)]),
                    ..BwLogin::default()
                });
                extra_items.push(copy);
            }
        }
        bw.login = Some(login);
    } else {
        move_login_data_to_fields(item, &mut fields, report);
    }

    match item.kind {
        ItemKind::Note => bw.secure_note = Some(BwSecureNote { kind: 0 }),
        ItemKind::Card => {
            let card = item.card.clone().unwrap_or_default();
            if let Some(pin) = some_secret(&card.pin) {
                fields.push(BwField {
                    name: Some("PIN".into()),
                    value: Some(pin),
                    kind: FIELD_HIDDEN,
                    linked_id: None,
                });
                report.changed(
                    item,
                    "card PIN stored as a hidden field (Bitwarden cards have no PIN)",
                );
            }
            bw.card = Some(BwCard {
                cardholder_name: some_if(&card.cardholder_name),
                brand: some_if(&card.brand),
                number: some_secret(&card.number),
                exp_month: some_if(&card.exp_month),
                exp_year: some_if(&card.exp_year),
                code: some_secret(&card.code),
            });
        }
        ItemKind::Identity => {
            let id = item.identity.clone().unwrap_or_default();
            bw.identity = Some(BwIdentity {
                title: some_if(&id.title),
                first_name: some_if(&id.first_name),
                middle_name: some_if(&id.middle_name),
                last_name: some_if(&id.last_name),
                address1: some_if(&id.address1),
                address2: some_if(&id.address2),
                address3: some_if(&id.address3),
                city: some_if(&id.city),
                state: some_if(&id.state),
                postal_code: some_if(&id.postal_code),
                country: some_if(&id.country),
                company: some_if(&id.company),
                email: some_if(&id.email),
                phone: some_if(&id.phone),
                ssn: some_secret(&id.ssn),
                username: some_if(&id.username),
                passport_number: some_secret(&id.passport_number),
                license_number: some_secret(&id.license_number),
            });
        }
        ItemKind::SshKey => {
            let key = item.ssh_key.clone().unwrap_or_default();
            bw.ssh_key = Some(BwSshKey {
                private_key: key.private_key.expose().to_string(),
                public_key: key.public_key.unwrap_or_default(),
                key_fingerprint: key.fingerprint.unwrap_or_default(),
            });
        }
        ItemKind::Login => {}
    }

    if !item.tags.is_empty() {
        report.lost(
            item,
            format!("Bitwarden has no tags; dropped: {}", item.tags.join(", ")),
        );
    }
    for attachment in &item.attachments {
        report.lost(
            item,
            format!(
                "attachment '{}' ({} bytes) is not included in Bitwarden exports; re-upload it or use --attachments-dir",
                attachment.name,
                attachment.data.len()
            ),
        );
    }

    if !fields.is_empty() {
        bw.fields = Some(fields);
    }
    if !item.password_history.is_empty() {
        bw.password_history = Some(
            item.password_history
                .iter()
                .map(|h| BwPasswordHistory {
                    password: h.password.expose().to_string(),
                    last_used_date: Some(format_date(h.last_used.unwrap_or(now))),
                })
                .collect(),
        );
    }

    let mut out = vec![bw];
    out.extend(extra_items);
    out
}

fn write_field(field: &CustomField) -> BwField {
    BwField {
        name: Some(field.name.clone()),
        value: Some(field.value.expose().to_string()),
        kind: match field.kind {
            FieldKind::Text => FIELD_TEXT,
            FieldKind::Hidden => FIELD_HIDDEN,
            FieldKind::Boolean => FIELD_BOOLEAN,
        },
        linked_id: None,
    }
}

fn move_login_data_to_fields(item: &Item, fields: &mut Vec<BwField>, report: &mut Report) {
    let mut push = |name: &str, value: String, kind: u8| {
        fields.push(BwField {
            name: Some(name.into()),
            value: Some(value),
            kind,
            linked_id: None,
        });
    };
    let mut moved = false;
    if let Some(u) = &item.username {
        push("Username", u.clone(), FIELD_TEXT);
        moved = true;
    }
    if let Some(p) = &item.password {
        push("Password", p.expose().to_string(), FIELD_HIDDEN);
        moved = true;
    }
    for url in &item.urls {
        push("URL", url.url.clone(), FIELD_TEXT);
        moved = true;
    }
    for totp in &item.totp {
        push("TOTP", totp.to_bitwarden(), FIELD_HIDDEN);
        moved = true;
    }
    if moved {
        report.changed(
            item,
            format!(
                "Bitwarden {} items cannot hold login data; it was stored as custom fields",
                item.kind.as_str()
            ),
        );
    }
    if !item.passkeys.is_empty() {
        report.lost(item, "Bitwarden only stores passkeys on login items");
    }
}

fn write_fido2(passkey: &Passkey, item: &Item, now: DateTime<Utc>) -> BwFido2 {
    BwFido2 {
        credential_id: bitwarden_credential_id_encode(&passkey.credential_id),
        key_type: "public-key".into(),
        key_algorithm: "ECDSA".into(),
        key_curve: "P-256".into(),
        key_value: b64url(passkey.private_key.expose()),
        rp_id: passkey.rp_id.clone(),
        user_handle: passkey.user_handle.as_deref().map(b64url),
        user_name: passkey.user_name.clone().or_else(|| item.username.clone()),
        counter: passkey.counter.to_string(),
        rp_name: Some(
            passkey
                .rp_name
                .clone()
                .unwrap_or_else(|| passkey.rp_id.clone()),
        ),
        user_display_name: passkey
            .user_display_name
            .clone()
            .or_else(|| passkey.user_name.clone()),
        discoverable: passkey.discoverable.to_string(),
        creation_date: Some(format_date(passkey.created.unwrap_or(now))),
    }
}
