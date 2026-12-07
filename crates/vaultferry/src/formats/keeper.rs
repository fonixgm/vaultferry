//! Keeper JSON export: `{shared_folders: [...], records: [...]}`.
//!
//! Folder paths use `\` as separator and `\\` for a literal backslash. A record
//! may sit in a personal folder (`{"folder": ...}`) or inside a shared one
//! (`{"shared_folder": ..., "folder": ...}`). Typed custom fields are keyed
//! `$type:label`, optionally with a `:N` / `::N` suffix, and may hold a string,
//! an array or an object (`$paymentCard`, `$name`, `$keyPair`, `$host`).
//! Older exports keep TOTP in `TFC:Keeper`.

use serde_json::Value;

use super::tabular;
use crate::error::{Error, Result};
use crate::model::{Card, FieldKind, Identity, Item, ItemKind, SshKey, Vault};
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
            vault.folders.push(split_path(path));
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
                    .map(split_path)
                    .unwrap_or_default();
                if let Some(folder) = f["folder"].as_str() {
                    path.extend(split_path(folder));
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

fn split_path(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            current.push(c);
        } else if chars.peek() == Some(&'\\') {
            chars.next();
            current.push('\\');
        } else {
            out.push(std::mem::take(&mut current));
        }
    }
    out.push(current);
    out.into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn text(value: &Value) -> Option<String> {
    value
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn secret(value: &Value) -> Option<SecretString> {
    value
        .as_str()
        .filter(|s| !s.is_empty())
        .map(SecretString::from)
}

fn split_key(key: &str) -> (&str, &str) {
    let key = key
        .rsplit_once(':')
        .filter(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .map_or(key, |(k, _)| k.strip_suffix(':').unwrap_or(k));
    match key.strip_prefix('$') {
        Some(rest) => rest.split_once(':').unwrap_or((rest, "")),
        None if key == "TFC:Keeper" => ("oneTimeCode", ""),
        None => ("text", key),
    }
}

fn read_record(raw: &Value, report: &mut Report) -> Item {
    let mut item = tabular::new_item(text(&raw["title"]));
    if let Some(uid) = text(&raw["uid"]) {
        item.id = uid;
    }
    item.username = text(&raw["login"]);
    item.password = secret(&raw["password"]);
    item.notes = secret(&raw["notes"]);
    tabular::add_url(&mut item, raw["login_url"].as_str());
    item.kind = match raw["$type"].as_str().unwrap_or("login") {
        "bankCard" => ItemKind::Card,
        "sshKeys" => ItemKind::SshKey,
        "encryptedNotes" => ItemKind::Note,
        "address" | "contact" => ItemKind::Identity,
        _ => ItemKind::Login,
    };

    for (key, value) in raw["custom_fields"].as_object().into_iter().flatten() {
        let (field_type, label) = split_key(key);
        let values: Vec<&Value> = match value {
            Value::Array(items) => items.iter().collect(),
            other => vec![other],
        };
        for value in values {
            read_custom_field(&mut item, field_type, label, value, report);
        }
    }

    if item.kind == ItemKind::SshKey && item.ssh_key.is_none() {
        item.kind = ItemKind::Note;
        report.changed(
            &item,
            "SSH key record without a private key imported as a note",
        );
    }
    if raw["attachments"].as_array().is_some_and(|a| !a.is_empty()) {
        report.lost(
            &item,
            "Keeper JSON exports list attachments but do not contain them",
        );
    }
    item
}

fn read_custom_field(
    item: &mut Item,
    field_type: &str,
    label: &str,
    value: &Value,
    report: &mut Report,
) {
    let name = if label.is_empty() { field_type } else { label };
    match (field_type, value) {
        ("oneTimeCode", Value::String(uri)) => tabular::add_totp(item, Some(uri), report),
        ("url", Value::String(url)) => tabular::add_url(item, Some(url)),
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
            let entry = item.card.get_or_insert_with(Card::default);
            entry.number = card.get("cardNumber").and_then(secret);
            entry.code = card.get("cardSecurityCode").and_then(secret);
            entry.exp_month = exp_month;
            entry.exp_year = exp_year;
            item.kind = ItemKind::Card;
        }
        ("text", Value::String(s)) if label == "cardholderName" => {
            item.card.get_or_insert_with(Card::default).cardholder_name = Some(s.clone());
        }
        ("pinCode", Value::String(s)) if item.kind == ItemKind::Card => {
            item.card.get_or_insert_with(Card::default).pin = Some(s.as_str().into());
        }
        ("name", Value::Object(parts)) => {
            let identity = item.identity.get_or_insert_with(Identity::default);
            identity.first_name = parts.get("first").and_then(text);
            identity.middle_name = parts.get("middle").and_then(text);
            identity.last_name = parts.get("last").and_then(text);
        }
        ("keyPair", Value::Object(pair)) => match pair.get("privateKey").and_then(secret) {
            Some(private_key) => {
                item.ssh_key = Some(SshKey {
                    private_key,
                    public_key: pair.get("publicKey").and_then(text),
                    fingerprint: None,
                });
            }
            None => tabular::add_field(
                item,
                "Public key",
                pair.get("publicKey").and_then(Value::as_str),
                FieldKind::Text,
            ),
        },
        ("host", Value::Object(host)) => {
            for (key, title) in [("hostName", "Hostname"), ("port", "Port")] {
                tabular::add_field(
                    item,
                    title,
                    host.get(key).and_then(Value::as_str),
                    FieldKind::Text,
                );
            }
        }
        (_, Value::String(s)) => {
            let kind = if matches!(
                field_type,
                "secret" | "pinCode" | "password" | "securityQuestion" | "oneTimeCode"
            ) {
                FieldKind::Hidden
            } else {
                FieldKind::Text
            };
            tabular::add_field(item, name, Some(s), kind);
        }
        (_, Value::Number(n)) => {
            tabular::add_field(item, name, Some(&n.to_string()), FieldKind::Text);
        }
        (_, Value::Null) => {}
        (_, other) => {
            tabular::add_field(item, name, Some(&other.to_string()), FieldKind::Hidden);
            report.changed(item, format!("Keeper field '{name}' kept as JSON text"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = r#"{"shared_folders":[{"path":"Team\\Ops"}],"records":[
      {"uid":"r1","title":"Mail","login":"jane","password":"pw","login_url":"https://mail.test","notes":"n","$type":"login",
       "custom_fields":{"$oneTimeCode::1":["otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP"],"Recovery":"r3c","$secret:API":"k3y",
                        "$url:Other":["https://m.mail.test"]},
       "folders":[{"folder":"Personal\\Web"}]},
      {"uid":"r2","title":"Visa","$type":"bankCard",
       "custom_fields":{"$paymentCard":{"cardNumber":"4111","cardExpirationDate":"04/2030","cardSecurityCode":"123"},"$pinCode":"0000",
                        "$text:cardholderName":"Jane Doe"},
       "folders":[{"shared_folder":"Team\\Ops","folder":"Cards"}]},
      {"uid":"r3","title":"Server","$type":"sshKeys","password":"phrase",
       "custom_fields":{"$keyPair":{"privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----","publicKey":"ssh-ed25519 AAAA"},
                        "$host":{"hostName":"srv.test","port":"22"}},
       "folders":[{"folder":"A\\\\B\\C"}]}
    ]}"#;

    #[test]
    fn reads_records() {
        assert!(detect(DATA));
        let mut report = Report::new();
        let vault = read(DATA.as_bytes(), &mut report).unwrap();
        let login = &vault.items[0];
        assert_eq!(login.folder, ["Personal", "Web"]);
        assert_eq!(login.totp.len(), 1);
        assert_eq!(login.urls.len(), 2);
        assert!(login
            .fields
            .iter()
            .any(|f| f.name == "API" && f.kind == FieldKind::Hidden));
        let card = &vault.items[1];
        assert_eq!(card.folder, ["Team", "Ops", "Cards"]);
        let c = card.card.as_ref().unwrap();
        assert_eq!(c.exp_month.as_deref(), Some("4"));
        assert_eq!(c.pin.as_ref().unwrap().expose(), "0000");
        assert_eq!(c.cardholder_name.as_deref(), Some("Jane Doe"));
        let ssh = &vault.items[2];
        assert_eq!(ssh.kind, ItemKind::SshKey);
        assert_eq!(ssh.folder, ["A\\B", "C"]);
        assert!(ssh.ssh_key.is_some());
        assert_eq!(ssh.fields.len(), 2);
        assert!(report.findings.is_empty());
    }
}
