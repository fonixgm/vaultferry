//! NordPass CSV export. One table holds every item type, told apart by the
//! `type` column (`password`, `note`, `credit_card`, `identity`, `folder`).
//! `additional_urls` and `custom_fields` are JSON arrays; card expiry is `MM/YY`.

use super::tabular::{self, Row};
use crate::error::Result;
use crate::model::{Card, FieldKind, Identity, Item, ItemKind, Vault};
use crate::report::Report;

pub const FORMAT: &str = "NordPass CSV";

pub fn detect(header: &str) -> bool {
    header.starts_with("name,url,") && header.contains("cardholdername")
}

pub fn read(data: &[u8], report: &mut Report) -> Result<Vault> {
    let mut vault = Vault::default();
    for row in tabular::parse(data, FORMAT)? {
        let folder = row
            .get("folder")
            .map(|f| tabular::split_folder(f, '/'))
            .unwrap_or_default();
        match row.get("type").unwrap_or("password") {
            "folder" => {
                if let Some(name) = row.string("name") {
                    let mut path = folder;
                    path.push(name);
                    vault.folders.push(path);
                }
            }
            kind => {
                let mut item = read_row(&row, kind, report);
                item.folder = folder;
                tabular::keep_extra(&row, &mut item, report);
                vault.items.push(item);
            }
        }
    }
    Ok(vault)
}

fn read_row(row: &Row, kind: &str, report: &mut Report) -> Item {
    let mut item = tabular::new_item(row.string("name"));
    item.notes = row.secret("note");
    read_custom_fields(&mut item, row.get("custom_fields"), report);
    match kind {
        "note" => item.kind = ItemKind::Note,
        "credit_card" => {
            item.kind = ItemKind::Card;
            let (exp_month, exp_year) = match row.get("expirydate").and_then(|e| e.split_once('/'))
            {
                Some((m, y)) => (Some(m.trim().to_string()), Some(y.trim().to_string())),
                None => (None, None),
            };
            item.card = Some(Card {
                cardholder_name: row.string("cardholdername"),
                number: row.secret("cardnumber"),
                code: row.secret("cvc"),
                pin: row.secret("pin"),
                exp_month,
                exp_year,
                ..Card::default()
            });
            if let Some(zip) = row.get("zipcode") {
                tabular::add_field(&mut item, "ZIP code", Some(zip), FieldKind::Text);
            }
        }
        "identity" => {
            item.kind = ItemKind::Identity;
            let (first, last) = match row.string("full_name") {
                Some(full) => match full.rsplit_once(' ') {
                    Some((f, l)) => (Some(f.to_string()), Some(l.to_string())),
                    None => (Some(full), None),
                },
                None => (None, None),
            };
            item.identity = Some(Identity {
                first_name: first,
                last_name: last,
                phone: row.string("phone_number"),
                email: row.string("email"),
                address1: row.string("address1"),
                address2: row.string("address2"),
                city: row.string("city"),
                country: row.string("country"),
                state: row.string("state"),
                postal_code: row.string("zipcode"),
                ..Identity::default()
            });
        }
        other => {
            if other != "password" {
                report.changed(
                    &item,
                    format!("unknown NordPass type '{other}' read as a login"),
                );
            }
            item.username = row.string("username").or_else(|| row.string("email"));
            item.password = row.secret("password");
            tabular::add_url(&mut item, row.get("url"));
            for url in additional_urls(row.get("additional_urls")) {
                tabular::add_url(&mut item, Some(&url));
            }
        }
    }
    item
}

#[derive(serde::Deserialize)]
struct NordPassField {
    #[serde(default)]
    label: String,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    value: String,
}

fn read_custom_fields(item: &mut Item, value: Option<&str>, report: &mut Report) {
    let Some(value) = value else {
        return;
    };
    match serde_json::from_str::<Vec<NordPassField>>(value) {
        Ok(fields) => {
            for field in fields {
                let kind = if field.kind == "hidden" {
                    FieldKind::Hidden
                } else {
                    FieldKind::Text
                };
                let name = if field.label.is_empty() {
                    "Field"
                } else {
                    &field.label
                };
                tabular::add_field(item, name, Some(&field.value), kind);
            }
        }
        Err(_) => {
            tabular::add_field(item, "Custom fields", Some(value), FieldKind::Hidden);
            report.changed(
                item,
                "NordPass custom fields could not be parsed; kept as text",
            );
        }
    }
}

fn additional_urls(value: Option<&str>) -> Vec<String> {
    let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<String>>(value).unwrap_or_else(|_| {
        value
            .split([',', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_every_type() {
        let csv = "name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,pin,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type\n\
Work,,,,,,,,,,,,,,,,,,,,,folder\n\
Mail,https://mail.test,\"[\"\"https://m.mail.test\"\"]\",jane,pw,,,,,,,,Work,,,,,,,,,password\n\
Visa,,,,,,Jane Doe,4111111111111111,123,0000,04/29,,,,,,,,,,,credit_card\n\
Me,,,,,,,,,,,1000,,Jane Ann Doe,555,j@x.test,Main St 1,,Town,ES,,identity\n";
        let mut report = Report::new();
        let vault = read(csv.as_bytes(), &mut report).unwrap();
        assert_eq!(vault.folders, [vec!["Work".to_string()]]);
        assert_eq!(vault.items.len(), 3);
        assert_eq!(vault.items[0].urls.len(), 2);
        assert_eq!(vault.items[0].folder, ["Work"]);
        let card = vault.items[1].card.as_ref().unwrap();
        assert_eq!(card.exp_month.as_deref(), Some("04"));
        let id = vault.items[2].identity.as_ref().unwrap();
        assert_eq!(id.first_name.as_deref(), Some("Jane Ann"));
        assert_eq!(id.postal_code.as_deref(), Some("1000"));
    }
}
