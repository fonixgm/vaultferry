//! 1Password `.1pux` export: a ZIP with `export.data` (JSON) and the attached
//! files under `files/<documentId>__<fileName>`.
//!
//! Items carry a `categoryUuid` (`001` login, `002` card, `003` note,
//! `004` identity, `005` password, `006` document, `114` SSH key; everything
//! else becomes a note with custom fields). Typed values live in
//! `details.sections[].fields[].value`, an object with a single key naming the
//! value type (`concealed`, `totp`, `monthYear`, `file`, `sshKey`, ...).

use chrono::DateTime;
use serde_json::Value;

use super::tabular::{self, Archive};
use crate::error::{Error, Result};
use crate::model::{
    Attachment, Card, FieldKind, Identity, Item, ItemKind, PasswordHistoryEntry, SshKey, Vault,
};
use crate::report::Report;
use crate::secret::{SecretBytes, SecretString};

pub const FORMAT: &str = "1Password 1PUX";

pub fn detect(names: &[String]) -> bool {
    names.iter().any(|n| n == "export.data")
}

pub fn read(data: &[u8], report: &mut Report) -> Result<Vault> {
    let mut archive = Archive::open(data, FORMAT)?;
    let export = archive.read("export.data")?;
    let root: Value =
        serde_json::from_slice(&export).map_err(|e| Error::invalid(FORMAT, e.to_string()))?;
    let accounts = root["accounts"]
        .as_array()
        .ok_or_else(|| Error::invalid(FORMAT, "no accounts in export.data"))?;

    let mut vault = Vault::default();
    let mut trashed = 0;
    let multiple_accounts = accounts.len() > 1;
    for account in accounts {
        let account_name = str_of(&account["attrs"]["accountName"]);
        for v in account["vaults"].as_array().into_iter().flatten() {
            let mut folder = Vec::new();
            if multiple_accounts {
                folder.extend(account_name.clone());
            }
            folder.extend(str_of(&v["attrs"]["name"]));
            vault.folders.push(folder.clone());
            for raw in v["items"].as_array().into_iter().flatten() {
                if raw["state"].as_str() == Some("trashed")
                    || raw["trashed"].as_bool() == Some(true)
                {
                    trashed += 1;
                    continue;
                }
                let mut item = read_item(raw, &mut archive, report);
                item.folder = folder.clone();
                vault.items.push(item);
            }
        }
    }
    tabular::report_trashed(trashed, FORMAT, report);
    Ok(vault)
}

fn str_of(value: &Value) -> Option<String> {
    value
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn read_item(raw: &Value, archive: &mut Archive<'_>, report: &mut Report) -> Item {
    let overview = &raw["overview"];
    let details = &raw["details"];
    let mut item = tabular::new_item(str_of(&overview["title"]));
    if let Some(id) = str_of(&raw["uuid"]) {
        item.id = id;
    }
    item.favorite = raw["favIndex"].as_i64().unwrap_or(0) > 0;
    item.created = raw["createdAt"]
        .as_i64()
        .and_then(|s| DateTime::from_timestamp(s, 0));
    item.modified = raw["updatedAt"]
        .as_i64()
        .and_then(|s| DateTime::from_timestamp(s, 0));
    item.tags = overview["tags"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(str_of)
        .collect();
    item.notes = str_of(&details["notesPlain"]).map(SecretString::from);
    if raw["state"].as_str() == Some("archived") {
        report.info(&item, "archived in 1Password; imported as a normal item");
    }

    tabular::add_url(&mut item, overview["url"].as_str());
    for url in overview["urls"].as_array().into_iter().flatten() {
        tabular::add_url(&mut item, url["url"].as_str());
    }

    let category = raw["categoryUuid"].as_str().unwrap_or("001");
    item.kind = match category {
        "001" | "005" => ItemKind::Login,
        "002" => ItemKind::Card,
        "004" => ItemKind::Identity,
        "114" => ItemKind::SshKey,
        _ => ItemKind::Note,
    };
    if !matches!(
        category,
        "001" | "002" | "003" | "004" | "005" | "006" | "114"
    ) {
        report.changed(
            &item,
            format!("1Password category {category} imported as a note with custom fields"),
        );
    }

    for field in details["loginFields"].as_array().into_iter().flatten() {
        let value = field["value"].as_str().unwrap_or_default();
        if value.is_empty() {
            continue;
        }
        match field["designation"].as_str() {
            Some("username") if item.username.is_none() => item.username = Some(value.into()),
            Some("password") if item.password.is_none() => item.password = Some(value.into()),
            _ => {
                let name = str_of(&field["name"]).unwrap_or_else(|| "Field".into());
                let kind = if field["fieldType"].as_str() == Some("P") {
                    FieldKind::Hidden
                } else {
                    FieldKind::Text
                };
                tabular::add_field(&mut item, &name, Some(value), kind);
            }
        }
    }
    if item.password.is_none() {
        item.password = details["password"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(SecretString::from);
    }

    for section in details["sections"].as_array().into_iter().flatten() {
        let section_title = str_of(&section["title"]);
        for field in section["fields"].as_array().into_iter().flatten() {
            read_field(&mut item, field, section_title.as_deref(), archive, report);
        }
    }

    for old in details["passwordHistory"].as_array().into_iter().flatten() {
        if let Some(password) = old["value"].as_str().filter(|s| !s.is_empty()) {
            item.password_history.push(PasswordHistoryEntry {
                password: password.into(),
                last_used: old["time"].as_i64().and_then(|t| {
                    if t > 100_000_000_000 {
                        DateTime::from_timestamp_millis(t)
                    } else {
                        DateTime::from_timestamp(t, 0)
                    }
                }),
            });
        }
    }

    let document = &details["documentAttributes"];
    if let (Some(id), Some(name)) = (
        str_of(&document["documentId"]),
        str_of(&document["fileName"]),
    ) {
        attach(&mut item, archive, &id, &name, report);
    }
    item
}

fn read_field(
    item: &mut Item,
    field: &Value,
    section: Option<&str>,
    archive: &mut Archive<'_>,
    report: &mut Report,
) {
    let id = field["id"].as_str().unwrap_or_default();
    let title = str_of(&field["title"])
        .or_else(|| section.map(str::to_string))
        .unwrap_or_else(|| id.to_string());
    let Some((kind, value)) = field["value"].as_object().and_then(|o| o.iter().next()) else {
        return;
    };
    let text = match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
    .filter(|s| !s.trim().is_empty());

    match kind.as_str() {
        "totp" => tabular::add_totp(item, text.as_deref(), report),
        "file" => {
            if let (Some(doc), Some(name)) =
                (str_of(&value["documentId"]), str_of(&value["fileName"]))
            {
                attach(item, archive, &doc, &name, report);
            }
        }
        "sshKey" => {
            if let Some(private) = str_of(&value["privateKey"]) {
                item.ssh_key = Some(SshKey {
                    private_key: private.into(),
                    public_key: str_of(&value["metadata"]["publicKey"]),
                    fingerprint: str_of(&value["metadata"]["fingerprint"]),
                });
            }
        }
        "passkey" => report.lost(
            item,
            "1Password does not include passkey private keys in its exports",
        ),
        "address" if item.kind != ItemKind::Identity => {
            let parts: Vec<String> = ["street", "city", "state", "zip", "country"]
                .iter()
                .filter_map(|k| str_of(&value[*k]))
                .collect();
            tabular::add_field(item, &title, Some(&parts.join(", ")), FieldKind::Text);
        }
        "address" => {
            let identity = item.identity.get_or_insert_with(Identity::default);
            identity.address1 = str_of(&value["street"]);
            identity.city = str_of(&value["city"]);
            identity.state = str_of(&value["state"]);
            identity.postal_code = str_of(&value["zip"]);
            identity.country = str_of(&value["country"]);
        }
        "email" => {
            let email = text.or_else(|| str_of(&value["email_address"]));
            if item.kind == ItemKind::Identity && id == "email" {
                item.identity.get_or_insert_with(Identity::default).email = email;
            } else {
                tabular::add_field(item, &title, email.as_deref(), FieldKind::Text);
            }
        }
        _ => {
            let Some(text) = text else {
                return;
            };
            if typed_slot(item, id, kind, &text) {
                return;
            }
            let field_kind = if kind == "concealed" || kind == "creditCardNumber" {
                FieldKind::Hidden
            } else {
                FieldKind::Text
            };
            let text = match kind.as_str() {
                "date" => text
                    .parse::<i64>()
                    .ok()
                    .and_then(|s| DateTime::from_timestamp(s, 0))
                    .map(|d| d.format("%Y-%m-%d").to_string())
                    .unwrap_or(text),
                _ => text,
            };
            tabular::add_field(item, &title, Some(&text), field_kind);
        }
    }
}

fn typed_slot(item: &mut Item, id: &str, kind: &str, text: &str) -> bool {
    match item.kind {
        ItemKind::Card => {
            let card = item.card.get_or_insert_with(Card::default);
            match id {
                "cardholder" => card.cardholder_name = Some(text.into()),
                "type" => card.brand = Some(text.into()),
                "ccnum" => card.number = Some(text.into()),
                "cvv" => card.code = Some(text.into()),
                "pin" => card.pin = Some(text.into()),
                "expiry" if kind == "monthYear" && text.len() == 6 => {
                    card.exp_year = Some(text[..4].into());
                    card.exp_month = Some(text[4..].trim_start_matches('0').into());
                }
                _ => return false,
            }
            true
        }
        ItemKind::Identity => {
            let identity = item.identity.get_or_insert_with(Identity::default);
            let slot = match id {
                "firstname" => &mut identity.first_name,
                "initial" => &mut identity.middle_name,
                "lastname" => &mut identity.last_name,
                "company" => &mut identity.company,
                "defphone" => &mut identity.phone,
                "username" => &mut identity.username,
                _ => return false,
            };
            *slot = Some(text.into());
            true
        }
        _ => false,
    }
}

fn attach(item: &mut Item, archive: &mut Archive<'_>, id: &str, name: &str, report: &mut Report) {
    let exact = format!("files/{id}__{name}");
    let prefix = format!("files/{id}__");
    let found = archive
        .find(|n| n == exact)
        .or_else(|| archive.find(|n| n.starts_with(&prefix)));
    match found.map(|path| archive.read(&path)) {
        Some(Ok(data)) => item.attachments.push(Attachment {
            name: name.to_string(),
            data: SecretBytes::new(data.to_vec()),
        }),
        _ => report.lost(
            item,
            format!("attachment '{name}' is missing from the archive"),
        ),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;

    use super::*;

    pub(crate) fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(&mut out);
        for (name, data) in files {
            writer
                .start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
        out.into_inner()
    }

    const EXPORT: &str = r#"{"accounts":[{"attrs":{"accountName":"Jane"},"vaults":[{"attrs":{"name":"Personal"},"items":[
      {"uuid":"a1","favIndex":1,"createdAt":1700000000,"updatedAt":1700000100,"state":"active","categoryUuid":"001",
       "details":{"loginFields":[{"value":"jane","designation":"username","fieldType":"T","name":"user"},
                                 {"value":"pw","designation":"password","fieldType":"P","name":"pass"}],
                  "notesPlain":"hello",
                  "sections":[{"title":"","fields":[
                      {"title":"one-time password","id":"TOTP_1","value":{"totp":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"}},
                      {"title":"recovery","id":"r","value":{"concealed":"r3c"}},
                      {"title":"scan","id":"f","value":{"file":{"fileName":"id.png","documentId":"doc1"}}}]}],
                  "passwordHistory":[{"value":"old","time":1690000000}]},
       "overview":{"title":"Mail","url":"https://mail.test","urls":[{"url":"https://mail.test"},{"url":"https://m.mail.test"}],"tags":["work"]}},
      {"uuid":"c1","categoryUuid":"002","state":"active","details":{"sections":[{"fields":[
          {"id":"cardholder","value":{"string":"Jane Doe"}},
          {"id":"ccnum","value":{"creditCardNumber":"4111111111111111"}},
          {"id":"cvv","value":{"concealed":"123"}},
          {"id":"expiry","value":{"monthYear":203004}}]}]},
       "overview":{"title":"Visa"}},
      {"uuid":"t1","categoryUuid":"001","state":"trashed","details":{},"overview":{"title":"gone"}}
    ]}]}]}"#;

    #[test]
    fn reads_logins_cards_and_files() {
        let data = zip(&[
            ("export.attributes", b"{}"),
            ("export.data", EXPORT.as_bytes()),
            ("files/doc10__other.png", b"WRONG"),
            ("files/doc1__id.png", b"PNGDATA"),
        ]);
        assert!(detect(&tabular::zip_names(&data)));
        let mut report = Report::new();
        let vault = read(&data, &mut report).unwrap();
        assert_eq!(vault.items.len(), 2);
        let login = &vault.items[0];
        assert_eq!(login.folder, ["Personal"]);
        assert!(login.favorite);
        assert_eq!(login.username.as_deref(), Some("jane"));
        assert_eq!(login.urls.len(), 2);
        assert_eq!(login.totp.len(), 1);
        assert_eq!(login.attachments[0].data.expose(), b"PNGDATA");
        assert_eq!(login.password_history.len(), 1);
        assert_eq!(login.fields[0].kind, FieldKind::Hidden);

        let card = vault.items[1].card.as_ref().unwrap();
        assert_eq!(card.exp_month.as_deref(), Some("4"));
        assert_eq!(card.exp_year.as_deref(), Some("2030"));
        assert_eq!(card.code.as_ref().unwrap().expose(), "123");
    }
}
