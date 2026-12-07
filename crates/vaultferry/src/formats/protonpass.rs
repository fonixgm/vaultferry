//! Proton Pass export: `data.json`, either alone or inside the export ZIP
//! (`Proton Pass/data.json`). PGP-encrypted exports must be decrypted first.
//!
//! Layout: `vaults.<shareId>.{name, items[]}`; each item has `state`
//! (1 active, 2 trashed), `pinned`, `createTime`/`modifyTime` in seconds and
//! `data.{metadata, type, content, extraFields}`.

use chrono::DateTime;
use serde_json::Value;

use super::tabular::{self, Archive};
use crate::error::{Error, Result};
use crate::model::{Card, FieldKind, Identity, Item, ItemKind, SshKey, Vault};
use crate::report::Report;
use crate::secret::SecretString;

pub const FORMAT: &str = "Proton Pass";

pub fn detect_json(text: &str) -> bool {
    text.contains("\"vaults\"") && text.contains("\"userId\"")
}

pub fn detect_zip(names: &[String]) -> bool {
    names
        .iter()
        .any(|n| n.ends_with("data.json") && n.starts_with("Proton Pass"))
}

pub fn read(data: &[u8], report: &mut Report) -> Result<Vault> {
    if tabular::is_zip(data) {
        let mut archive = Archive::open(data, FORMAT)?;
        let name = archive
            .find(|n| n.ends_with("data.json"))
            .ok_or_else(|| Error::invalid(FORMAT, "no data.json in the archive"))?;
        let json = archive.read(&name)?;
        return read_json(&json, report);
    }
    read_json(data, report)
}

fn read_json(data: &[u8], report: &mut Report) -> Result<Vault> {
    let root: Value =
        serde_json::from_slice(data).map_err(|e| Error::invalid(FORMAT, e.to_string()))?;
    if root["encrypted"].as_bool() == Some(true) {
        return Err(Error::Unsupported(
            "encrypted Proton Pass exports are not supported; export without a passphrase".into(),
        ));
    }
    let vaults = root["vaults"]
        .as_object()
        .ok_or_else(|| Error::invalid(FORMAT, "no vaults"))?;

    let mut vault = Vault::default();
    let mut trashed = 0;
    for share in vaults.values() {
        let folder: Vec<String> = text(&share["name"]).into_iter().collect();
        vault.folders.push(folder.clone());
        for raw in share["items"].as_array().into_iter().flatten() {
            if raw["state"].as_i64() == Some(2) {
                trashed += 1;
                continue;
            }
            if let Some(mut item) = read_item(raw, report) {
                item.folder = folder.clone();
                vault.items.push(item);
            }
        }
    }
    tabular::report_trashed(trashed, FORMAT, report);
    Ok(vault)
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

const IDENTITY_KEYS: &[&str] = &[
    "fullName",
    "firstName",
    "middleName",
    "lastName",
    "email",
    "phoneNumber",
    "organization",
    "streetAddress",
    "city",
    "stateOrProvince",
    "zipOrPostalCode",
    "countryOrRegion",
    "socialSecurityNumber",
    "passportNumber",
    "licenseNumber",
    "extraPersonalDetails",
    "extraAddressDetails",
    "extraContactDetails",
    "extraWorkDetails",
    "extraSections",
];

fn read_extra_fields(item: &mut Item, fields: &Value, report: &mut Report) {
    for field in fields.as_array().into_iter().flatten() {
        let name = text(&field["fieldName"]).unwrap_or_else(|| "Field".into());
        let data = &field["data"];
        match field["type"].as_str() {
            Some("totp") => tabular::add_totp(item, data["totpUri"].as_str(), report),
            Some("hidden") => {
                tabular::add_field(item, &name, data["content"].as_str(), FieldKind::Hidden);
            }
            Some("timestamp") => {
                let value = match &data["timestamp"] {
                    Value::Number(n) => Some(n.to_string()),
                    other => other.as_str().map(str::to_string),
                };
                tabular::add_field(item, &name, value.as_deref(), FieldKind::Text);
            }
            _ => tabular::add_field(item, &name, data["content"].as_str(), FieldKind::Text),
        }
    }
}

fn read_item(raw: &Value, report: &mut Report) -> Option<Item> {
    let data = &raw["data"];
    let metadata = &data["metadata"];
    let content = &data["content"];
    let mut item = tabular::new_item(text(&metadata["name"]));
    if let Some(id) = text(&raw["itemId"]) {
        item.id = id;
    }
    item.notes = secret(&metadata["note"]);
    item.favorite = raw["pinned"].as_bool().unwrap_or(false);
    item.created = raw["createTime"]
        .as_i64()
        .and_then(|s| DateTime::from_timestamp(s, 0));
    item.modified = raw["modifyTime"]
        .as_i64()
        .and_then(|s| DateTime::from_timestamp(s, 0));

    let kind = data["type"].as_str().unwrap_or("login");
    match kind {
        "login" => {
            let email = text(&content["itemEmail"]);
            item.username = text(&content["itemUsername"]).or_else(|| email.clone());
            if item.username != email {
                tabular::add_field(&mut item, "Email", email.as_deref(), FieldKind::Text);
            }
            item.password = secret(&content["password"]);
            for url in content["urls"].as_array().into_iter().flatten() {
                tabular::add_url(&mut item, url.as_str());
            }
            tabular::add_totp(&mut item, content["totpUri"].as_str(), report);
            let passkeys = content["passkeys"].as_array().map_or(0, Vec::len);
            if passkeys > 0 {
                report.lost(
                    &item,
                    format!(
                        "{passkeys} passkey(s) skipped: Proton Pass stores them in its own encoding"
                    ),
                );
            }
        }
        "alias" => {
            item.username = text(&raw["aliasEmail"]);
            report.changed(&item, "email alias imported as a login holding the address");
        }
        "note" => item.kind = ItemKind::Note,
        "creditCard" => {
            item.kind = ItemKind::Card;
            let (exp_year, exp_month) = match text(&content["expirationDate"])
                .as_deref()
                .and_then(|d| d.split_once('-'))
            {
                Some((y, m)) => (
                    Some(y.to_string()),
                    Some(m.trim_start_matches('0').to_string()),
                ),
                None => (None, None),
            };
            item.card = Some(Card {
                cardholder_name: text(&content["cardholderName"]),
                number: secret(&content["number"]),
                code: secret(&content["verificationNumber"]),
                pin: secret(&content["pin"]),
                exp_month,
                exp_year,
                ..Card::default()
            });
        }
        "identity" => {
            item.kind = ItemKind::Identity;
            item.identity = Some(Identity {
                first_name: text(&content["firstName"]),
                middle_name: text(&content["middleName"]),
                last_name: text(&content["lastName"]),
                email: text(&content["email"]),
                phone: text(&content["phoneNumber"]),
                company: text(&content["organization"]),
                address1: text(&content["streetAddress"]),
                city: text(&content["city"]),
                state: text(&content["stateOrProvince"]),
                postal_code: text(&content["zipOrPostalCode"]),
                country: text(&content["countryOrRegion"]),
                ssn: secret(&content["socialSecurityNumber"]),
                passport_number: secret(&content["passportNumber"]),
                license_number: secret(&content["licenseNumber"]),
                ..Identity::default()
            });
            if item
                .identity
                .as_ref()
                .is_some_and(|i| i.first_name.is_none())
            {
                if let Some(full) = text(&content["fullName"]) {
                    item.identity.as_mut().unwrap().first_name = Some(full);
                }
            }
        }
        "sshKey" => {
            item.kind = ItemKind::SshKey;
            item.ssh_key = secret(&content["privateKey"]).map(|private_key| SshKey {
                private_key,
                public_key: text(&content["publicKey"]),
                fingerprint: text(&content["fingerprint"]),
            });
        }
        "wifi" => {
            item.kind = ItemKind::Note;
            tabular::add_field(&mut item, "SSID", content["ssid"].as_str(), FieldKind::Text);
            tabular::add_field(
                &mut item,
                "Wi-Fi password",
                content["password"].as_str(),
                FieldKind::Hidden,
            );
            report.changed(&item, "Wi-Fi item stored as a note with custom fields");
        }
        other => {
            item.kind = ItemKind::Note;
            report.changed(
                &item,
                format!("Proton Pass '{other}' item imported as a note"),
            );
        }
    }

    read_extra_fields(&mut item, &data["extraFields"], report);
    for section in content["sections"].as_array().into_iter().flatten() {
        read_extra_fields(&mut item, &section["sectionFields"], report);
    }
    if kind == "identity" {
        for key in [
            "extraPersonalDetails",
            "extraAddressDetails",
            "extraContactDetails",
            "extraWorkDetails",
        ] {
            read_extra_fields(&mut item, &content[key], report);
        }
        for section in content["extraSections"].as_array().into_iter().flatten() {
            read_extra_fields(&mut item, &section["sectionFields"], report);
        }
    }
    if !matches!(
        kind,
        "login" | "alias" | "note" | "creditCard" | "sshKey" | "wifi"
    ) {
        let mapped: &[&str] = if kind == "identity" {
            IDENTITY_KEYS
        } else {
            &[]
        };
        for (key, value) in content.as_object().into_iter().flatten() {
            if mapped.contains(&key.as_str()) {
                continue;
            }
            let value = match value {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            };
            tabular::add_field(&mut item, key, value.as_deref(), FieldKind::Text);
        }
    }

    let files = raw["files"].as_array().map_or(0, Vec::len);
    if files > 0 {
        report.lost(
            &item,
            format!("{files} attachment(s) are not part of the JSON export"),
        );
    }
    Some(item)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = r#"{"version":"1.20.0","userId":"u","encrypted":false,"vaults":{"s1":{"name":"Personal","items":[
      {"itemId":"i1","shareId":"s1","state":1,"pinned":true,"createTime":1700000000,"modifyTime":1700000100,
       "data":{"metadata":{"name":"Mail","note":"n","itemUuid":"x"},"type":"login",
               "content":{"itemEmail":"jane@mail.test","itemUsername":"","password":"pw","urls":["https://mail.test"],
                          "totpUri":"otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP","passkeys":[]},
               "extraFields":[{"fieldName":"PIN","type":"hidden","data":{"content":"1234"}},
                              {"fieldName":"2FA","type":"totp","data":{"totpUri":"otpauth://totp/B?secret=KRSXG5CTMVRXEZLU"}}]}},
      {"itemId":"i2","state":1,"data":{"metadata":{"name":"Visa"},"type":"creditCard",
       "content":{"cardholderName":"Jane","number":"4111","verificationNumber":"123","expirationDate":"2030-04","pin":""},"extraFields":[]}},
      {"itemId":"i3","state":2,"data":{"metadata":{"name":"old"},"type":"note","content":{},"extraFields":[]}}
    ]}}}"#;

    #[test]
    fn reads_items() {
        assert!(detect_json(DATA));
        let mut report = Report::new();
        let vault = read(DATA.as_bytes(), &mut report).unwrap();
        assert_eq!(vault.items.len(), 2);
        let login = &vault.items[0];
        assert_eq!(login.username.as_deref(), Some("jane@mail.test"));
        assert!(login.favorite);
        assert_eq!(login.totp.len(), 2);
        assert_eq!(login.fields[0].kind, FieldKind::Hidden);
        let card = vault.items[1].card.as_ref().unwrap();
        assert_eq!(card.exp_month.as_deref(), Some("4"));
        assert_eq!(report.findings.len(), 1);
        assert!(report.findings[0].message.contains("trash"));
    }
}
