//! Steam Guard codes use the `steam` algorithm value, as Bitwarden does.
//! `file` credentials point at files outside the JSON document. CXP ships
//! them in a ZIP next to the (encrypted) index; the `cxf-zip` format uses the
//! same layout unencrypted: `index.json` plus `documents/<base64url id>`.

use std::collections::HashMap;
use std::io::{Cursor, Write};

use chrono::{DateTime, Datelike, Utc};
use credential_exchange_format as cxf;
use cxf::{
    Account, AddressCredential, B64Url, BasicAuthCredential, Collection, Credential,
    CredentialScope, CreditCardCredential, CustomFieldsCredential, DriversLicenseCredential,
    EditableField, EditableFieldBoolean, EditableFieldConcealedString, EditableFieldString,
    EditableFieldValue, EditableFieldYearMonth, FileCredential, GeneratedPasswordCredential,
    Header, Item as CxfItem, LinkedItem, NoteCredential, OTPHashAlgorithm, PasskeyCredential,
    PassportCredential, PersonNameCredential, TotpCredential, Version, B32,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::tabular::{self, Archive};
use crate::encoding::b64url;
use crate::error::{Error, Result};
use crate::model::{
    Attachment, Card, CustomField, FieldKind, FolderPath, Identity, Item, ItemKind,
    PasswordHistoryEntry, SshKey, Url, Vault,
};
use crate::passkey::Passkey;
use crate::report::{Report, Severity};
use crate::secret::{SecretBytes, SecretString};
use crate::totp::{OtpAlgorithm, OtpKind, Totp};

const FORMAT: &str = "CXF";
const EXPORTER: &str = "vaultferry";

const INDEX: &str = "index.json";
const DOCUMENTS: &str = "documents/";

type Documents = HashMap<String, Zeroizing<Vec<u8>>>;

pub fn detect_archive(names: &[String]) -> bool {
    names.iter().any(|n| n == INDEX)
}

pub fn read(data: &[u8], report: &mut Report) -> Result<Vault> {
    if !tabular::is_zip(data) {
        return read_document(data, None, report);
    }
    let mut archive = Archive::open(data, FORMAT)?;
    let index = archive.read(INDEX)?;
    let mut documents = Documents::new();
    for name in archive.names() {
        if let Some(id) = name.strip_prefix(DOCUMENTS).filter(|id| !id.is_empty()) {
            documents.insert(id.to_string(), archive.read(&name)?);
        }
    }
    read_document(&index, Some(&documents), report)
}

fn read_document(data: &[u8], documents: Option<&Documents>, report: &mut Report) -> Result<Vault> {
    let header: Header =
        serde_json::from_slice(data).map_err(|e| Error::invalid(FORMAT, e.to_string()))?;
    if header.version.major != 1 {
        return Err(Error::Unsupported(format!(
            "CXF version {}.{}",
            header.version.major, header.version.minor
        )));
    }
    let mut vault = Vault::default();
    let multiple = header.accounts.len() > 1;
    for account in &header.accounts {
        let prefix: FolderPath = if multiple {
            vec![account_name(account)]
        } else {
            Vec::new()
        };
        let mut item_folders: HashMap<Vec<u8>, FolderPath> = HashMap::new();
        for collection in &account.collections {
            collect_folders(collection, &prefix, &mut vault.folders, &mut item_folders);
        }
        for cxf_item in &account.items {
            let mut item = read_item(cxf_item, documents, report);
            item.folder = item_folders
                .get(cxf_item.id.as_ref())
                .cloned()
                .unwrap_or_else(|| prefix.clone());
            vault.items.push(item);
        }
    }
    if multiple {
        report.global(
            Severity::Info,
            "the file holds several accounts; each became a top-level folder",
        );
    }
    Ok(vault)
}

fn account_name(account: &Account) -> String {
    [&account.username, &account.email]
        .into_iter()
        .find(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| account.id.to_string())
}

fn collect_folders(
    collection: &Collection,
    parent: &FolderPath,
    folders: &mut Vec<FolderPath>,
    item_folders: &mut HashMap<Vec<u8>, FolderPath>,
) {
    let mut path = parent.clone();
    path.push(collection.title.clone());
    folders.push(path.clone());
    for linked in &collection.items {
        item_folders
            .entry(linked.item.as_ref().to_vec())
            .or_insert_with(|| path.clone());
    }
    for child in collection.sub_collections.iter().flatten() {
        collect_folders(child, &path, folders, item_folders);
    }
}

fn time(seconds: Option<u64>) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(i64::try_from(seconds?).ok()?, 0)
}

fn text<T>(field: &Option<EditableField<T>>) -> Option<String>
where
    T: Clone + Into<String>,
{
    field
        .as_ref()
        .map(|f| String::from(f.value.clone()))
        .filter(|s| !s.is_empty())
}

fn secret<T>(field: &Option<EditableField<T>>) -> Option<SecretString>
where
    T: Clone + Into<String>,
{
    text(field).map(SecretString::from)
}

fn read_item(src: &CxfItem, documents: Option<&Documents>, report: &mut Report) -> Item {
    let mut item = Item {
        id: src.id.to_string(),
        title: src.title.clone(),
        favorite: src.favorite.unwrap_or(false),
        tags: src.tags.clone().unwrap_or_default(),
        created: time(src.creation_at),
        modified: time(src.modified_at),
        ..Item::default()
    };
    if let Some(scope) = &src.scope {
        item.urls = scope.urls.iter().map(Url::new).collect();
        if !scope.android_apps.is_empty() {
            report.lost(&item, "Android app associations are not supported");
        }
    }

    let mut notes: Vec<String> = Vec::new();
    for credential in &src.credentials {
        match credential {
            Credential::BasicAuth(c) => {
                item.username = item.username.take().or_else(|| text(&c.username));
                item.password = item.password.take().or_else(|| secret(&c.password));
            }
            Credential::Passkey(c) => item.passkeys.push(Passkey {
                credential_id: c.credential_id.as_ref().to_vec(),
                rp_id: c.rp_id.clone(),
                rp_name: None,
                user_name: Some(c.username.clone()).filter(|s| !s.is_empty()),
                user_display_name: Some(c.user_display_name.clone()).filter(|s| !s.is_empty()),
                user_handle: Some(c.user_handle.as_ref().to_vec()).filter(|h| !h.is_empty()),
                private_key: SecretBytes::new(c.key.as_ref().to_vec()),
                counter: 0,
                discoverable: true,
                created: item.created,
                fido2_extensions: c
                    .fido2_extensions
                    .as_ref()
                    .and_then(|e| serde_json::to_string(e).ok())
                    .map(SecretString::from),
            }),
            Credential::Totp(c) => read_totp(c, &mut item, report),
            Credential::Note(c) => notes.push(String::from(c.content.value.clone())),
            Credential::CreditCard(_) if item.card.is_some() => {
                report.lost(
                    &item,
                    "item holds more than one card; only the first was kept",
                );
            }
            Credential::CreditCard(c) => {
                item.kind = ItemKind::Card;
                let expiry = c
                    .expiry_date
                    .as_ref()
                    .and_then(|f| f.value.as_expected().ok());
                item.card = Some(Card {
                    cardholder_name: text(&c.full_name),
                    brand: text(&c.card_type),
                    number: secret(&c.number),
                    exp_month: expiry.map(|e| e.month.number_from_month().to_string()),
                    exp_year: expiry.map(|e| e.year.to_string()),
                    code: secret(&c.verification_number),
                    pin: secret(&c.pin),
                });
            }
            Credential::PersonName(c) => {
                let id = identity(&mut item);
                id.title = text(&c.title);
                id.first_name = text(&c.given);
                id.middle_name = text(&c.given2);
                id.last_name = text(&c.surname);
            }
            Credential::Address(c) => {
                let id = identity(&mut item);
                if let Some(street) = text(&c.street_address) {
                    let mut lines = street.lines().map(str::to_string);
                    id.address1 = lines.next();
                    id.address2 = lines.next();
                    let rest: Vec<String> = lines.collect();
                    id.address3 = Some(rest.join(", ")).filter(|s| !s.is_empty());
                }
                id.postal_code = text(&c.postal_code);
                id.city = text(&c.city);
                id.state = text(&c.territory);
                id.country = text(&c.country);
                id.phone = text(&c.tel);
            }
            Credential::Passport(c) => {
                identity(&mut item).passport_number = secret(&c.passport_number);
            }
            Credential::DriversLicense(c) => {
                identity(&mut item).license_number = secret(&c.license_number);
            }
            Credential::SshKey(_) if item.ssh_key.is_some() => {
                report.lost(
                    &item,
                    "item holds more than one SSH key; only the first was kept",
                );
            }
            Credential::SshKey(c) => {
                item.kind = ItemKind::SshKey;
                item.ssh_key = Some(SshKey {
                    private_key: SecretString::new(
                        crate::passkey::der_to_pem(c.private_key.as_ref()).expose(),
                    ),
                    public_key: None,
                    fingerprint: None,
                });
                report.changed(
                    &item,
                    "SSH key converted from PKCS#8 DER to PEM; public key not included in CXF",
                );
            }
            Credential::CustomFields(c) => read_custom_fields(c, &mut item, report),
            Credential::GeneratedPassword(c) => item.password_history.push(PasswordHistoryEntry {
                password: SecretString::from(c.password.as_str()),
                last_used: None,
            }),
            Credential::ApiKey(c) => {
                item.fields.extend(
                    [
                        ("API key", secret(&c.key), FieldKind::Hidden),
                        ("API username", secret(&c.username), FieldKind::Text),
                        ("API key type", secret(&c.key_type), FieldKind::Text),
                        ("API URL", secret(&c.url), FieldKind::Text),
                    ]
                    .into_iter()
                    .filter_map(|(n, v, k)| Some(CustomField::new(n, v?, k))),
                );
                report.changed(&item, "API key stored as custom fields");
            }
            Credential::Wifi(c) => {
                item.fields.extend(
                    [
                        ("Wi-Fi SSID", secret(&c.ssid), FieldKind::Text),
                        ("Wi-Fi passphrase", secret(&c.passphrase), FieldKind::Hidden),
                    ]
                    .into_iter()
                    .filter_map(|(n, v, k)| Some(CustomField::new(n, v?, k))),
                );
                report.changed(&item, "Wi-Fi credential stored as custom fields");
            }
            Credential::File(c) => read_file(c, documents, &mut item, report),
            Credential::Unknown { ty, .. } => {
                report.lost(&item, format!("unsupported CXF credential type '{ty}'"))
            }
            _ => report.lost(&item, "unsupported CXF credential"),
        }
    }
    if !notes.is_empty() {
        item.notes = Some(SecretString::new(notes.join("\n\n")));
    }
    if item.kind == ItemKind::Login
        && item.username.is_none()
        && item.password.is_none()
        && item.passkeys.is_empty()
        && item.totp.is_empty()
        && item.urls.is_empty()
        && item.notes.is_some()
    {
        item.kind = ItemKind::Note;
    }
    item
}

fn identity(item: &mut Item) -> &mut Identity {
    item.kind = ItemKind::Identity;
    item.identity.get_or_insert_with(Identity::default)
}

fn read_totp(c: &TotpCredential, item: &mut Item, report: &mut Report) {
    let (algorithm, kind) = match &c.algorithm {
        OTPHashAlgorithm::Sha1 => (OtpAlgorithm::Sha1, OtpKind::Totp),
        OTPHashAlgorithm::Sha256 => (OtpAlgorithm::Sha256, OtpKind::Totp),
        OTPHashAlgorithm::Sha512 => (OtpAlgorithm::Sha512, OtpKind::Totp),
        OTPHashAlgorithm::Unknown(a) if a.eq_ignore_ascii_case("steam") => {
            (OtpAlgorithm::Sha1, OtpKind::Steam)
        }
        OTPHashAlgorithm::Unknown(a) => {
            report.lost(item, format!("TOTP with unknown algorithm '{a}' skipped"));
            return;
        }
        _ => {
            report.lost(item, "TOTP with unsupported algorithm skipped");
            return;
        }
    };
    item.totp.push(Totp {
        secret: SecretBytes::new(c.secret.as_ref().to_vec()),
        algorithm,
        digits: c.digits,
        period: u32::from(c.period),
        kind,
        issuer: c.issuer.clone(),
        account: c.username.clone(),
    });
}

fn read_custom_fields(c: &CustomFieldsCredential, item: &mut Item, report: &mut Report) {
    for field in &c.fields {
        let (label, value, kind) = match field {
            EditableFieldValue::String(f) => (
                f.label.clone(),
                String::from(f.value.clone()),
                FieldKind::Text,
            ),
            EditableFieldValue::ConcealedString(f) => (
                f.label.clone(),
                String::from(f.value.clone()),
                FieldKind::Hidden,
            ),
            EditableFieldValue::Boolean(f) => (
                f.label.clone(),
                String::from(f.value.clone()),
                FieldKind::Boolean,
            ),
            EditableFieldValue::Email(f) => (
                f.label.clone(),
                String::from(f.value.clone()),
                FieldKind::Text,
            ),
            EditableFieldValue::Number(f) => (
                f.label.clone(),
                String::from(f.value.clone()),
                FieldKind::Text,
            ),
            EditableFieldValue::Date(f) => (
                f.label.clone(),
                String::from(f.value.clone()),
                FieldKind::Text,
            ),
            EditableFieldValue::YearMonth(f) => (
                f.label.clone(),
                String::from(f.value.clone()),
                FieldKind::Text,
            ),
            EditableFieldValue::SubdivisionCode(f) => (
                f.label.clone(),
                String::from(f.value.clone()),
                FieldKind::Text,
            ),
            EditableFieldValue::CountryCode(f) => (
                f.label.clone(),
                String::from(f.value.clone()),
                FieldKind::Text,
            ),
            EditableFieldValue::WifiNetworkSecurityType(f) => (
                f.label.clone(),
                String::from(f.value.clone()),
                FieldKind::Text,
            ),
            _ => {
                report.lost(item, "custom field of an unsupported type skipped");
                continue;
            }
        };
        let name = label.or_else(|| c.label.clone()).unwrap_or_default();
        item.fields.push(CustomField::new(name, value, kind));
    }
}

fn read_file(
    file: &FileCredential,
    documents: Option<&Documents>,
    item: &mut Item,
    report: &mut Report,
) {
    let Some(data) = documents.and_then(|d| d.get(&b64url(file.id.as_ref()))) else {
        report.lost(
            item,
            format!(
                "attachment '{}' lives outside the CXF document and was not found",
                file.name
            ),
        );
        return;
    };
    if Sha256::digest(data.as_slice()).as_slice() != file.integrity_hash.as_ref() {
        report.lost(
            item,
            format!(
                "attachment '{}' does not match its integrity hash",
                file.name
            ),
        );
        return;
    }
    item.attachments.push(Attachment {
        name: file.name.clone(),
        data: SecretBytes::new(data.to_vec()),
    });
}

pub fn write(vault: &Vault, report: &mut Report) -> Result<Zeroizing<Vec<u8>>> {
    let header = build(vault, None, report)?;
    let out =
        serde_json::to_vec_pretty(&header).map_err(|e| Error::output(FORMAT, e.to_string()))?;
    Ok(Zeroizing::new(out))
}

pub fn write_archive(vault: &Vault, report: &mut Report) -> Result<Zeroizing<Vec<u8>>> {
    let mut documents = Vec::new();
    let header = build(vault, Some(&mut documents), report)?;
    let index = Zeroizing::new(
        serde_json::to_vec_pretty(&header).map_err(|e| Error::output(FORMAT, e.to_string()))?,
    );
    let zip_error = |e: zip::result::ZipError| Error::output(FORMAT, e.to_string());
    let mut out = Zeroizing::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(Cursor::new(&mut *out));
        let options = zip::write::SimpleFileOptions::default();
        writer.start_file(INDEX, options).map_err(zip_error)?;
        writer.write_all(&index)?;
        for (id, data) in &documents {
            writer
                .start_file(format!("{DOCUMENTS}{id}"), options)
                .map_err(zip_error)?;
            writer.write_all(data)?;
        }
        writer.finish().map_err(zip_error)?;
    }
    Ok(out)
}

type Files = Vec<(String, Zeroizing<Vec<u8>>)>;

fn build(vault: &Vault, mut files: Option<&mut Files>, report: &mut Report) -> Result<Header> {
    let mut items = Vec::with_capacity(vault.items.len());
    let mut members: HashMap<FolderPath, Vec<B64Url>> = HashMap::new();
    for item in &vault.items {
        let id = item_id(&item.id);
        members
            .entry(item.folder.clone())
            .or_default()
            .push(id.clone());
        items.push(write_item(item, id, files.as_deref_mut(), report)?);
    }
    report.items_written = items.len();

    let folders = vault.all_folders();
    let collections = folders
        .iter()
        .filter(|p| p.len() == 1)
        .map(|p| build_collection(p, &folders, &members))
        .collect();
    if members.contains_key(&Vec::new()) && !folders.is_empty() {
        report.global(
            Severity::Info,
            "top-level items are not part of any CXF collection",
        );
    }

    let header = Header {
        version: Version { major: 1, minor: 0 },
        exporter_rp_id: EXPORTER.into(),
        exporter_display_name: EXPORTER.into(),
        timestamp: u64::try_from(Utc::now().timestamp()).unwrap_or(0),
        accounts: vec![Account {
            id: random_id()?,
            username: String::new(),
            email: String::new(),
            full_name: None,
            collections,
            items,
            extensions: None,
        }],
    };
    Ok(header)
}

fn random_id() -> Result<B64Url> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|e| Error::output(FORMAT, e.to_string()))?;
    Ok(B64Url::from(&id[..]))
}

fn item_id(source: &str) -> B64Url {
    match uuid::Uuid::parse_str(source) {
        Ok(u) => B64Url::from(&u.as_bytes()[..]),
        Err(_) => B64Url::try_from(source)
            .ok()
            .filter(|b| !b.as_ref().is_empty() && !source.is_empty())
            .unwrap_or_else(|| B64Url::from(&uuid::Uuid::new_v4().as_bytes()[..])),
    }
}

fn build_collection(
    path: &FolderPath,
    folders: &[FolderPath],
    members: &HashMap<FolderPath, Vec<B64Url>>,
) -> Collection {
    let children: Vec<Collection> = folders
        .iter()
        .filter(|p| p.len() == path.len() + 1 && p.starts_with(path))
        .map(|p| build_collection(p, folders, members))
        .collect();
    let mut hasher = Sha256::new();
    for segment in path {
        hasher.update(segment.as_bytes());
        hasher.update([0]);
    }
    Collection {
        id: B64Url::from(hasher.finalize().to_vec()),
        creation_at: None,
        modified_at: None,
        title: path.last().cloned().unwrap_or_default(),
        subtitle: None,
        items: members
            .get(path)
            .into_iter()
            .flatten()
            .map(|id| LinkedItem {
                item: id.clone(),
                account: None,
            })
            .collect(),
        sub_collections: Some(children).filter(|c| !c.is_empty()),
        extensions: None,
    }
}

fn field<T: From<String>>(value: Option<&str>) -> Option<EditableField<T>> {
    value
        .filter(|v| !v.is_empty())
        .map(|v| EditableField::from(T::from(v.to_string())))
}

fn timestamp(time: Option<DateTime<Utc>>) -> Option<u64> {
    time.and_then(|t| u64::try_from(t.timestamp()).ok())
}

fn write_item(
    item: &Item,
    id: B64Url,
    mut files: Option<&mut Files>,
    report: &mut Report,
) -> Result<CxfItem> {
    let mut credentials: Vec<Credential> = Vec::new();

    if item.username.is_some() || item.password.is_some() {
        credentials.push(Credential::BasicAuth(Box::new(BasicAuthCredential {
            username: field::<EditableFieldString>(item.username.as_deref()),
            password: field::<EditableFieldConcealedString>(
                item.password.as_ref().map(SecretString::expose),
            ),
        })));
    }
    for passkey in &item.passkeys {
        if passkey.counter != 0 {
            report.changed(
                item,
                "CXF has no signature counter; the passkey counter restarts at 0",
            );
        }
        if passkey.user_handle.is_none() {
            report.changed(
                item,
                "passkey has no user handle; written with an empty one",
            );
        }
        credentials.push(Credential::Passkey(Box::new(PasskeyCredential {
            credential_id: B64Url::from(passkey.credential_id.clone()),
            rp_id: passkey.rp_id.clone(),
            username: passkey
                .user_name
                .clone()
                .or_else(|| item.username.clone())
                .unwrap_or_default(),
            user_display_name: passkey.user_display_name.clone().unwrap_or_default(),
            user_handle: B64Url::from(passkey.user_handle.clone().unwrap_or_default()),
            key: B64Url::from(passkey.private_key.expose()),
            fido2_extensions: passkey
                .fido2_extensions
                .as_ref()
                .and_then(|json| serde_json::from_str(json.expose()).ok()),
        })));
    }
    for totp in &item.totp {
        let Ok(period) = u8::try_from(totp.period) else {
            report.lost(
                item,
                format!(
                    "TOTP period of {}s does not fit CXF's 0-255 range",
                    totp.period
                ),
            );
            continue;
        };
        credentials.push(Credential::Totp(Box::new(TotpCredential {
            secret: B32::from(totp.secret.expose()),
            period,
            digits: totp.digits,
            username: totp.account.clone(),
            algorithm: match (totp.kind, totp.algorithm) {
                (OtpKind::Steam, _) => OTPHashAlgorithm::Unknown("steam".into()),
                (_, OtpAlgorithm::Sha1) => OTPHashAlgorithm::Sha1,
                (_, OtpAlgorithm::Sha256) => OTPHashAlgorithm::Sha256,
                (_, OtpAlgorithm::Sha512) => OTPHashAlgorithm::Sha512,
            },
            issuer: totp.issuer.clone(),
        })));
    }
    if let Some(card) = &item.card {
        credentials.push(Credential::CreditCard(Box::new(CreditCardCredential {
            number: field(card.number.as_ref().map(SecretString::expose)),
            full_name: field(card.cardholder_name.as_deref()),
            card_type: field(card.brand.as_deref()),
            verification_number: field(card.code.as_ref().map(SecretString::expose)),
            pin: field(card.pin.as_ref().map(SecretString::expose)),
            expiry_date: year_month(card, item, report).map(EditableField::from),
            valid_from: None,
        })));
    }
    let mut extra_fields: Vec<CustomField> = Vec::new();
    if let Some(id) = &item.identity {
        write_identity(id, &mut credentials, &mut extra_fields);
    }
    if let Some(ssh) = &item.ssh_key {
        extra_fields.push(CustomField::new(
            "SSH private key",
            ssh.private_key.clone(),
            FieldKind::Hidden,
        ));
        if let Some(public) = &ssh.public_key {
            extra_fields.push(CustomField::new(
                "SSH public key",
                public.as_str(),
                FieldKind::Text,
            ));
        }
        report.changed(
            item,
            "SSH key stored as custom fields (CXF expects PKCS#8, OpenSSH keys are not converted)",
        );
    }
    if let Some(notes) = &item.notes {
        credentials.push(Credential::Note(Box::new(NoteCredential {
            content: EditableField::from(EditableFieldString::from(notes.expose().to_string())),
        })));
    }
    let custom: Vec<EditableFieldValue> = item
        .fields
        .iter()
        .chain(extra_fields.iter())
        .map(write_custom_field)
        .collect();
    if !custom.is_empty() {
        credentials.push(Credential::CustomFields(Box::new(CustomFieldsCredential {
            id: None,
            label: None,
            fields: custom,
            extensions: Vec::new(),
        })));
    }
    for attachment in &item.attachments {
        let Some(files) = files.as_deref_mut() else {
            report.lost(
                item,
                format!(
                    "attachment '{}' cannot be stored in a CXF JSON document (use cxf-zip)",
                    attachment.name
                ),
            );
            continue;
        };
        let file_id = random_id()?;
        let data = attachment.data.expose();
        credentials.push(Credential::File(Box::new(FileCredential {
            id: file_id.clone(),
            name: attachment.name.clone(),
            decrypted_size: data.len() as u64,
            integrity_hash: B64Url::from(Sha256::digest(data).to_vec()),
        })));
        files.push((b64url(file_id.as_ref()), Zeroizing::new(data.to_vec())));
    }
    for old in &item.password_history {
        credentials.push(Credential::GeneratedPassword(Box::new(
            GeneratedPasswordCredential {
                password: old.password.expose().to_string(),
            },
        )));
    }
    if item.password_history.iter().any(|h| h.last_used.is_some()) {
        report.info(
            item,
            "old passwords stored as generated-password credentials, without their dates",
        );
    }
    if item.urls.iter().any(|u| u.match_rule.is_some()) {
        report.lost(item, "URI match rules are not supported by CXF");
    }

    Ok(CxfItem {
        id,
        creation_at: timestamp(item.created),
        modified_at: timestamp(item.modified),
        title: item.title.clone(),
        subtitle: None,
        favorite: Some(item.favorite),
        scope: Some(CredentialScope {
            urls: item.urls.iter().map(|u| u.url.clone()).collect(),
            android_apps: Vec::new(),
        })
        .filter(|s| !s.urls.is_empty()),
        credentials,
        tags: Some(item.tags.clone()).filter(|t| !t.is_empty()),
        extensions: None,
    })
}

fn year_month(card: &Card, item: &Item, report: &mut Report) -> Option<EditableFieldYearMonth> {
    let (month, year) = match (card.exp_month.as_deref(), card.exp_year.as_deref()) {
        (Some(month), Some(year)) => (month, year),
        (None, None) => return None,
        _ => {
            report.lost(item, "card expiry has only a month or only a year");
            return None;
        }
    };
    let (Ok(month), Ok(mut year)) = (month.trim().parse::<u32>(), year.trim().parse::<i32>())
    else {
        report.lost(item, "card expiry date is not a valid month/year");
        return None;
    };
    if year < 100 {
        year += 2000;
    }
    match chrono::NaiveDate::from_ymd_opt(year, month, 1) {
        Some(date) => Some(EditableFieldYearMonth {
            year: u16::try_from(date.year()).ok()?,
            month: chrono::Month::try_from(u8::try_from(date.month()).ok()?).ok()?,
        }),
        None => {
            report.lost(item, "card expiry date is not a valid month/year");
            None
        }
    }
}

fn write_identity(id: &Identity, credentials: &mut Vec<Credential>, extra: &mut Vec<CustomField>) {
    if id.title.is_some()
        || id.first_name.is_some()
        || id.middle_name.is_some()
        || id.last_name.is_some()
    {
        credentials.push(Credential::PersonName(Box::new(PersonNameCredential {
            title: field(id.title.as_deref()),
            given: field(id.first_name.as_deref()),
            given_informal: None,
            given2: field(id.middle_name.as_deref()),
            surname_prefix: None,
            surname: field(id.last_name.as_deref()),
            surname2: None,
            credentials: None,
            generation: None,
        })));
    }
    let street: Vec<&str> = [&id.address1, &id.address2, &id.address3]
        .into_iter()
        .filter_map(|l| l.as_deref())
        .collect();
    if !street.is_empty()
        || id.city.is_some()
        || id.postal_code.is_some()
        || id.country.is_some()
        || id.phone.is_some()
    {
        credentials.push(Credential::Address(Box::new(AddressCredential {
            street_address: field(Some(street.join("\n").as_str())),
            postal_code: field(id.postal_code.as_deref()),
            city: field(id.city.as_deref()),
            territory: field(id.state.as_deref()),
            country: field(id.country.as_deref()),
            tel: field(id.phone.as_deref()),
        })));
    }
    if let Some(number) = &id.passport_number {
        credentials.push(Credential::Passport(Box::new(PassportCredential {
            issuing_country: None,
            passport_type: None,
            passport_number: field(Some(number.expose())),
            national_identification_number: None,
            nationality: None,
            full_name: None,
            birth_date: None,
            birth_place: None,
            sex: None,
            issue_date: None,
            expiry_date: None,
            issuing_authority: None,
        })));
    }
    if let Some(number) = &id.license_number {
        credentials.push(Credential::DriversLicense(Box::new(
            DriversLicenseCredential {
                full_name: None,
                birth_date: None,
                issue_date: None,
                expiry_date: None,
                issuing_authority: None,
                territory: None,
                country: None,
                license_number: field(Some(number.expose())),
                license_class: None,
            },
        )));
    }
    for (name, value) in [
        ("Email", &id.email),
        ("Company", &id.company),
        ("Username", &id.username),
    ] {
        if let Some(value) = value {
            extra.push(CustomField::new(name, value.as_str(), FieldKind::Text));
        }
    }
    if let Some(ssn) = &id.ssn {
        extra.push(CustomField::new("SSN", ssn.clone(), FieldKind::Hidden));
    }
}

fn write_custom_field(f: &CustomField) -> EditableFieldValue {
    let label = Some(f.name.clone()).filter(|n| !n.is_empty());
    let value = f.value.expose().to_string();
    match f.kind {
        FieldKind::Text => EditableFieldValue::String(EditableField {
            label,
            ..EditableField::from(EditableFieldString::from(value))
        }),
        FieldKind::Hidden => EditableFieldValue::ConcealedString(EditableField {
            label,
            ..EditableField::from(EditableFieldConcealedString::from(value))
        }),
        FieldKind::Boolean => EditableFieldValue::Boolean(EditableField {
            label,
            ..EditableField::from(EditableFieldBoolean(value.eq_ignore_ascii_case("true")))
        }),
    }
}
