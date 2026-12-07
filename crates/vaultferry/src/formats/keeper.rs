//! Keeper JSON export: `{shared_folders: [...], records: [...]}`.
//!
//! Folder paths use backslashes; a record may sit in a personal folder
//! (`{"folder": ...}`) or a shared one (`{"shared_folder": ..., "folder": ...}`).
//! Typed custom fields are keyed `$type:label` (`$oneTimeCode`,
//! `$paymentCard`, `$name`, ...); older exports keep TOTP in `TFC:Keeper`.

use serde_json::Value;

use super::tabular;
use crate::error::{Error, Result};
use crate::model::{Card, FieldKind, Identity, Item, ItemKind, Vault};
use crate::report::Report;
use crate::secret::SecretString;

pub const FORMAT: &str = "Keeper JSON";

pub fn detect(text: &str) -> bool {
    text.contains("\"records\"")
        && (text.contains("\"login_url\"") || text.contains("\"shared_folders\""))
}

pub fn read(data: &[u8], report: &mut Report) -> Result<Vault> {
    let root: Value =
        serde_json::from_slice(data).map_err(|e| Error::invalid(FORMAT, e.to_string()))?;
    let mut vault = Vault::default();
    for shared in root["shared_folders"].as_array().into_iter().flatten() {
        if let Some(path) = shared["path"].as_str() {
            vault.folders.push(tabular::split_folder(path, '\\'));
        }
    }
    for raw in root["records"].as_array().into_iter().flatten() {
        let mut item = read_record(raw, report);
        let folders: Vec<Vec<String>> = raw["folders"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|f| {
                let mut path = f["shared_folder"]
                    .as_str()
                    .map(|s| tabular::split_folder(s, '\\'))
                    .unwrap_or_default();
                if let Some(folder) = f["folder"].as_str() {
                    path.extend(tabular::split_folder(folder, '\\'));
                }
                path
            })
            .collect();
        if let Some(first) = folders.first() {
            item.folder = first.clone();
        }
        if folders.len() > 1 {
            report.changed(
                &item,
                "record is linked from several folders; placed in the first one",
            );
        }
        vault.items.push(item);
    }
    Ok(vault)
}

fn text(value: &Value) -> Option<String> {
    value
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn read_record(raw: &Value, report: &mut Report) -> Item {
    let mut item = tabular::new_item(text(&raw["title"]));
    if let Some(uid) = text(&raw["uid"]) {
        item.id = uid;
    }
    item.username = text(&raw["login"]);
    item.password = raw["password"]
        .as_str()
        .filter(|p| !p.is_empty())
        .map(SecretString::from);
    item.notes = raw["notes"]
        .as_str()
        .filter(|n| !n.is_empty())
        .map(SecretString::from);
    tabular::add_url(&mut item, raw["login_url"].as_str());
    item.kind = match raw["$type"].as_str().unwrap_or("login") {
        "bankCard" => ItemKind::Card,
        "address" | "contact" => ItemKind::Identity,
        "encryptedNotes" => ItemKind::Note,
        _ => ItemKind::Login,
    };

    for (key, value) in raw["custom_fields"].as_object().into_iter().flatten() {
        let (field_type, label) = match key.strip_prefix('$') {
            Some(rest) => match rest.split_once(':') {
                Some((t, l)) => (t, l),
                None => (rest, rest),
            },
            None if key == "TFC:Keeper" => ("oneTimeCode", "TOTP"),
            None => ("text", key.as_str()),
        };
        match (field_type, value) {
            ("oneTimeCode", Value::String(uri)) => {
                tabular::add_totp(&mut item, Some(uri), report);
            }
            ("paymentCard", Value::Object(card)) => {
                let (exp_month, exp_year) = match card
                    .get("cardExpirationDate")
                    .and_then(Value::as_str)
                    .and_then(|d| d.split_once('/'))
                {
                    Some((m, y)) => (
                        Some(m.trim_start_matches('0').to_string()),
                        Some(y.to_string()),
                    ),
                    None => (None, None),
                };
                item.kind = ItemKind::Card;
                item.card = Some(Card {
                    number: card.get("cardNumber").and_then(text_secret),
                    code: card.get("cardSecurityCode").and_then(text_secret),
                    exp_month,
                    exp_year,
                    ..item.card.take().unwrap_or_default()
                });
            }
            ("text", Value::String(s))
                if label == "cardholderName" || label == "Cardholder Name" =>
            {
                item.card.get_or_insert_with(Card::default).cardholder_name = Some(s.clone());
            }
            ("pinCode", Value::String(s)) => {
                item.card.get_or_insert_with(Card::default).pin = Some(s.as_str().into());
            }
            ("name", Value::Object(name)) => {
                let identity = item.identity.get_or_insert_with(Identity::default);
                identity.first_name = name.get("first").and_then(text);
                identity.middle_name = name.get("middle").and_then(text);
                identity.last_name = name.get("last").and_then(text);
            }
            (_, Value::String(s)) => {
                let kind = if matches!(
                    field_type,
                    "secret" | "pinCode" | "password" | "securityQuestion"
                ) {
                    FieldKind::Hidden
                } else {
                    FieldKind::Text
                };
                let label = if label.is_empty() { field_type } else { label };
                tabular::add_field(&mut item, label, Some(s), kind);
            }
            (_, other) if !other.is_null() => {
                let label = if label.is_empty() { field_type } else { label };
                tabular::add_field(
                    &mut item,
                    label,
                    Some(&other.to_string()),
                    FieldKind::Hidden,
                );
                report.changed(&item, format!("Keeper field '{label}' kept as JSON text"));
            }
            _ => {}
        }
    }
    if raw["attachments"].as_array().is_some_and(|a| !a.is_empty()) {
        report.lost(
            &item,
            "Keeper JSON exports list attachments but do not contain them",
        );
    }
    item
}

fn text_secret(value: &Value) -> Option<SecretString> {
    value
        .as_str()
        .filter(|s| !s.is_empty())
        .map(SecretString::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = r#"{"shared_folders":[{"path":"Team\\Ops"}],"records":[
      {"uid":"r1","title":"Mail","login":"jane","password":"pw","login_url":"https://mail.test","notes":"n","$type":"login",
       "custom_fields":{"$oneTimeCode":"otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP","Recovery":"r3c","$secret:API":"k3y"},
       "folders":[{"folder":"Personal\\Web"}]},
      {"uid":"r2","title":"Visa","$type":"bankCard",
       "custom_fields":{"$paymentCard":{"cardNumber":"4111","cardExpirationDate":"04/2030","cardSecurityCode":"123"},"$pinCode":"0000"},
       "folders":[{"shared_folder":"Team\\Ops","folder":"Cards"}]}
    ]}"#;

    #[test]
    fn reads_records() {
        assert!(detect(DATA));
        let mut report = Report::new();
        let vault = read(DATA.as_bytes(), &mut report).unwrap();
        let login = &vault.items[0];
        assert_eq!(login.folder, ["Personal", "Web"]);
        assert_eq!(login.totp.len(), 1);
        assert!(login
            .fields
            .iter()
            .any(|f| f.name == "API" && f.kind == FieldKind::Hidden));
        let card = &vault.items[1];
        assert_eq!(card.folder, ["Team", "Ops", "Cards"]);
        let c = card.card.as_ref().unwrap();
        assert_eq!(c.exp_month.as_deref(), Some("4"));
        assert_eq!(c.pin.as_ref().unwrap().expose(), "0000");
    }
}
