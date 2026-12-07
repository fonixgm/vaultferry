//! Enpass JSON export: `{folders: [{uuid, title, parent_uuid}], items: [...]}`.
//! The item type is the prefix of `template_type` (`login.default`,
//! `creditcard.default`, ...). Every value is a typed entry in
//! `items[].fields` (`username`, `password`, `url`, `totp`, `ccNumber`,
//! `.Android#`, ...; `section` entries are only headings).
//! Attachments are embedded as base64 in `items[].attachments[].data`.

use std::collections::HashMap;

use chrono::DateTime;
use serde_json::Value;

use super::tabular;
use crate::encoding::b64_decode_lenient;
use crate::error::{Error, Result};
use crate::model::{Attachment, Card, FieldKind, FolderPath, Identity, Item, ItemKind, Vault};
use crate::report::Report;
use crate::secret::{SecretBytes, SecretString};

pub const FORMAT: &str = "Enpass JSON";

pub fn detect(text: &str) -> bool {
    text.contains("\"items\"") && text.contains("\"fields\"") && text.contains("\"uuid\"")
}

pub fn read(data: &[u8], report: &mut Report) -> Result<Vault> {
    let root: Value =
        serde_json::from_slice(data).map_err(|e| Error::invalid(FORMAT, e.to_string()))?;
    let folders = folder_paths(&root["folders"]);
    let mut vault = Vault {
        folders: folders.values().cloned().collect(),
        ..Vault::default()
    };
    let mut trashed = 0;
    for raw in root["items"].as_array().into_iter().flatten() {
        if raw["trashed"].as_i64().unwrap_or(0) != 0 {
            trashed += 1;
            continue;
        }
        let mut item = read_item(raw, report);
        let ids: Vec<&str> = raw["folders"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if let Some(path) = ids.iter().find_map(|id| folders.get(*id)) {
            item.folder = path.clone();
        }
        if ids.len() > 1 {
            report.changed(&item, "item is in several folders; placed in the first one");
        }
        vault.items.push(item);
    }
    tabular::report_trashed(trashed, FORMAT, report);
    Ok(vault)
}

fn folder_paths(folders: &Value) -> HashMap<String, FolderPath> {
    let raw: HashMap<String, (String, Option<String>)> = folders
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| {
            Some((
                f["uuid"].as_str()?.to_string(),
                (
                    f["title"].as_str().unwrap_or_default().to_string(),
                    f["parent_uuid"]
                        .as_str()
                        .filter(|p| !p.is_empty())
                        .map(str::to_string),
                ),
            ))
        })
        .collect();
    raw.keys()
        .map(|id| {
            let mut path = Vec::new();
            let mut current = Some(id.clone());
            while let Some(c) = current.take() {
                let Some((title, parent)) = raw.get(&c) else {
                    break;
                };
                path.insert(0, title.clone());
                if path.len() < 32 {
                    current = parent.clone();
                }
            }
            (id.clone(), path)
        })
        .collect()
}

fn read_item(raw: &Value, report: &mut Report) -> Item {
    let mut item = tabular::new_item(raw["title"].as_str().map(str::to_string));
    if let Some(id) = raw["uuid"].as_str() {
        item.id = id.to_string();
    }
    item.notes = raw["note"]
        .as_str()
        .filter(|n| !n.is_empty())
        .map(SecretString::from);
    item.favorite = raw["favorite"].as_i64().unwrap_or(0) != 0;
    item.created = raw["createdAt"]
        .as_i64()
        .and_then(|s| DateTime::from_timestamp(s, 0));
    item.modified = raw["updated_at"]
        .as_i64()
        .or(raw["updatedAt"].as_i64())
        .and_then(|s| DateTime::from_timestamp(s, 0));
    if raw["archived"].as_i64().unwrap_or(0) != 0 {
        report.info(&item, "archived in Enpass; imported as a normal item");
    }
    let template = raw["template_type"]
        .as_str()
        .or(raw["category"].as_str())
        .unwrap_or("login");
    let family = template.split('.').next().unwrap_or(template);
    let has_password = raw["fields"].as_array().into_iter().flatten().any(|f| {
        f["type"].as_str() == Some("password") && f["value"].as_str().is_some_and(|v| !v.is_empty())
    });
    item.kind = match family {
        "login" | "password" => ItemKind::Login,
        "creditcard" => ItemKind::Card,
        "identity" => ItemKind::Identity,
        _ if has_password => ItemKind::Login,
        _ => ItemKind::Note,
    };

    for field in raw["fields"].as_array().into_iter().flatten() {
        if field["deleted"].as_i64().unwrap_or(0) != 0 {
            continue;
        }
        let value = field["value"].as_str().unwrap_or_default();
        let kind = field["type"].as_str().unwrap_or("text");
        if value.is_empty() || kind == "section" {
            continue;
        }
        let label = field["label"]
            .as_str()
            .filter(|l| !l.is_empty())
            .unwrap_or(kind)
            .to_string();
        let sensitive = field["sensitive"].as_i64().unwrap_or(0) != 0;
        if !place(&mut item, kind, value, report) {
            let kind = if sensitive {
                FieldKind::Hidden
            } else {
                FieldKind::Text
            };
            tabular::add_field(&mut item, &label, Some(value), kind);
        }
    }

    for file in raw["attachments"].as_array().into_iter().flatten() {
        let name = file["name"].as_str().unwrap_or("attachment").to_string();
        match file["data"].as_str().and_then(b64_decode_lenient) {
            Some(data) => item.attachments.push(Attachment {
                name,
                data: SecretBytes::new(data),
            }),
            None => report.lost(&item, format!("attachment '{name}' has no readable data")),
        }
    }
    item
}

fn place(item: &mut Item, kind: &str, value: &str, report: &mut Report) -> bool {
    match kind {
        "username" if item.username.is_none() => item.username = Some(value.into()),
        "email" if item.username.is_none() && item.kind == ItemKind::Login => {
            item.username = Some(value.into());
        }
        "password" if item.password.is_none() => item.password = Some(value.into()),
        "url" => tabular::add_url(item, Some(value)),
        ".Android#" => {
            let url = if value.starts_with("androidapp://") {
                value.to_string()
            } else {
                format!("androidapp://{value}")
            };
            tabular::add_url(item, Some(&url));
        }
        "totp" => tabular::add_totp(item, Some(value), report),
        "ccName" | "ccNumber" | "ccCvc" | "ccPin" | "ccExpiry" | "ccType" => {
            let card = item.card.get_or_insert_with(Card::default);
            match kind {
                "ccName" => card.cardholder_name = Some(value.into()),
                "ccNumber" => card.number = Some(value.into()),
                "ccCvc" => card.code = Some(value.into()),
                "ccPin" => card.pin = Some(value.into()),
                "ccType" => card.brand = Some(value.into()),
                _ => {
                    if let Some((m, y)) = value.split_once('/') {
                        card.exp_month = Some(m.trim().trim_start_matches('0').into());
                        card.exp_year = Some(y.trim().into());
                    }
                }
            }
        }
        "phone" if item.kind == ItemKind::Identity => {
            item.identity.get_or_insert_with(Identity::default).phone = Some(value.into());
        }
        _ => return false,
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = r#"{"folders":[{"uuid":"f1","title":"Work","parent_uuid":""},{"uuid":"f2","title":"Web","parent_uuid":"f1"}],
    "items":[
      {"uuid":"i1","title":"Mail","category":"login","template_type":"login.default","favorite":1,"note":"n","createdAt":1700000000,"updated_at":1700000100,"trashed":0,
       "folders":["f2"],
       "fields":[{"label":"Username","type":"username","value":"jane","sensitive":0},
                 {"label":"Password","type":"password","value":"pw","sensitive":1},
                 {"label":"Website","type":"url","value":"https://mail.test","sensitive":0},
                 {"label":"One-time code","type":"totp","value":"JBSWY3DPEHPK3PXP","sensitive":1},
                 {"label":"Recovery","type":"text","value":"r3c","sensitive":1},
                 {"label":"More","type":"section","value":"","sensitive":0}],
       "attachments":[{"name":"a.txt","data":"aGVsbG8=","kind":"text/plain"}]},
      {"uuid":"i2","title":"Visa","template_type":"creditcard.default","trashed":0,
       "fields":[{"type":"ccNumber","value":"4111","label":"Number"},{"type":"ccExpiry","value":"04/30","label":"Expiry"}]},
      {"uuid":"i3","title":"gone","category":"note","trashed":1,"fields":[]}
    ]}"#;

    #[test]
    fn reads_items_folders_and_attachments() {
        assert!(detect(DATA));
        let mut report = Report::new();
        let vault = read(DATA.as_bytes(), &mut report).unwrap();
        assert_eq!(vault.items.len(), 2);
        let login = &vault.items[0];
        assert_eq!(login.folder, ["Work", "Web"]);
        assert_eq!(login.totp.len(), 1);
        assert_eq!(login.fields[0].kind, FieldKind::Hidden);
        assert_eq!(login.attachments[0].data.expose(), b"hello");
        let card = vault.items[1].card.as_ref().unwrap();
        assert_eq!(card.exp_month.as_deref(), Some("4"));
        assert_eq!(card.exp_year.as_deref(), Some("30"));
    }
}
