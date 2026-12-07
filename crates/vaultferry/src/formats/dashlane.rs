//! Dashlane CSV export: a ZIP with one CSV per category, or a single
//! `credentials.csv`.
//!
//! Tables are recognised by their columns, not their file names:
//! - credentials: `username,username2,username3,title,password,note,url,
//!   category,otpSecret` (newer exports use `otpUrl`); `category` is a folder
//! - secure notes: `title,note`
//! - payments: `type,account_name,...`; cards have `type` `payment_card` (or
//!   `credit_card` in older exports), the holder in `account_name` and the
//!   item name in `name`
//! - any other table (ids, personal info) becomes notes with custom fields

use super::tabular::{self, Archive, Row};
use crate::error::Result;
use crate::model::{Card, FieldKind, Item, ItemKind, Vault};
use crate::report::Report;

pub const FORMAT: &str = "Dashlane CSV";

pub fn detect_csv(header: &str) -> bool {
    header.starts_with("username,username2,username3,title,password")
}

pub fn detect_zip(names: &[String]) -> bool {
    names.iter().any(|n| n.ends_with("credentials.csv"))
}

pub fn read(data: &[u8], report: &mut Report) -> Result<Vault> {
    let mut vault = Vault::default();
    if !tabular::is_zip(data) {
        read_table("credentials", data, &mut vault, report)?;
        return Ok(vault);
    }
    let mut archive = Archive::open(data, FORMAT)?;
    let mut names: Vec<String> = archive
        .names()
        .into_iter()
        .filter(|n| n.ends_with(".csv"))
        .collect();
    names.sort();
    for name in names {
        let table = archive.read(&name)?;
        read_table(&name, &table, &mut vault, report)?;
    }
    Ok(vault)
}

#[derive(Clone, Copy, PartialEq)]
enum Table {
    Credentials,
    Notes,
    Payments,
    Other,
}

fn read_table(name: &str, data: &[u8], vault: &mut Vault, report: &mut Report) -> Result<()> {
    let file = name.rsplit('/').next().unwrap_or(name);
    let header = tabular::first_line(data).unwrap_or_default();
    let table = if header.starts_with("username,") {
        Table::Credentials
    } else if header.starts_with("title,note") {
        Table::Notes
    } else if header.starts_with("type,account_name") {
        Table::Payments
    } else {
        Table::Other
    };
    for row in tabular::parse(data, FORMAT)? {
        let mut item = match table {
            Table::Credentials => credential(&row, report),
            Table::Notes => {
                let mut item = tabular::new_item(row.string("title"));
                item.kind = ItemKind::Note;
                item.notes = row.secret("note");
                item
            }
            Table::Payments if matches!(row.get("type"), Some("payment_card" | "credit_card")) => {
                card(&row)
            }
            _ => generic(file, &row, report),
        };
        tabular::keep_extra(&row, &mut item, report);
        vault.items.push(item);
    }
    Ok(())
}

fn credential(row: &Row, report: &mut Report) -> Item {
    let mut item = tabular::new_item(row.string("title"));
    item.username = row.string("username");
    item.password = row.secret("password");
    item.notes = row.secret("note");
    tabular::add_url(&mut item, row.get("url"));
    for extra in ["username2", "username3"] {
        tabular::add_field(
            &mut item,
            "Alternative username",
            row.get(extra),
            FieldKind::Text,
        );
    }
    tabular::add_totp(
        &mut item,
        row.get("otpurl").or(row.get("otpsecret")),
        report,
    );
    if let Some(category) = row.get("category") {
        item.folder = tabular::split_folder(category, '/');
    }
    item
}

fn card(row: &Row) -> Item {
    let mut item = tabular::new_item(row.string("name").or_else(|| row.string("account_name")));
    item.kind = ItemKind::Card;
    item.card = Some(Card {
        cardholder_name: row.string("account_holder"),
        number: row.secret("cc_number"),
        code: row.secret("code"),
        exp_month: row.string("expiration_month"),
        exp_year: row.string("expiration_year"),
        ..Card::default()
    });
    item.notes = row.secret("note");
    const MAPPED: &[&str] = &[
        "type",
        "name",
        "account_name",
        "account_holder",
        "cc_number",
        "code",
        "expiration_month",
        "expiration_year",
        "note",
    ];
    for (column, value) in row.columns() {
        if MAPPED.contains(&column) {
            continue;
        }
        let name = match column {
            "issuing_bank" => "Bank".to_string(),
            other => other.replace('_', " "),
        };
        tabular::add_field(&mut item, &name, Some(value), FieldKind::Text);
    }
    item
}

fn generic(file: &str, row: &Row, report: &mut Report) -> Item {
    let title = row
        .string("title")
        .or_else(|| row.string("name"))
        .or_else(|| row.string("account_name"))
        .or_else(|| row.string("item_name"));
    let mut item = tabular::new_item(title.or_else(|| Some(file.trim_end_matches(".csv").into())));
    item.kind = ItemKind::Note;
    for (column, value) in row.columns() {
        let kind = if column.contains("number") || column.contains("code") {
            FieldKind::Hidden
        } else {
            FieldKind::Text
        };
        tabular::add_field(&mut item, column, Some(value), kind);
    }
    report.changed(
        &item,
        format!("Dashlane '{file}' row imported as a note with custom fields"),
    );
    item
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_zip_export() {
        let data = crate::formats::onepassword::tests::zip(&[
            (
                "credentials.csv",
                b"username,username2,username3,title,password,note,url,category,otpSecret\njane,,,Mail,pw,,https://mail.test,Email,JBSWY3DPEHPK3PXP\n",
            ),
            ("securenotes.csv", b"title,note\nDoor,1234\n"),
            (
                "payments.csv",
                b"type,account_name,account_holder,cc_number,code,expiration_month,expiration_year,routing_number,account_number,country,issuing_bank\npayment_card,Visa,Jane,4111,123,04,2030,,,ES,Bank\n",
            ),
        ]);
        assert!(detect_zip(&tabular::zip_names(&data)));
        let mut report = Report::new();
        let vault = read(&data, &mut report).unwrap();
        assert_eq!(vault.items.len(), 3);
        let login = vault.items.iter().find(|i| i.title == "Mail").unwrap();
        assert_eq!(login.totp.len(), 1);
        assert_eq!(login.folder, ["Email"]);
        let card = vault.items.iter().find(|i| i.title == "Visa").unwrap();
        assert_eq!(
            card.card.as_ref().unwrap().exp_year.as_deref(),
            Some("2030")
        );
        assert!(report.findings.is_empty());
    }
}
