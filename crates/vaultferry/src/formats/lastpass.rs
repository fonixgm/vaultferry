//! LastPass CSV export: `url,username,password,totp,extra,name,grouping,fav`.
//!
//! Secure notes use the placeholder URL `http://sn`; typed notes (cards,
//! addresses, ...) start their `extra` text with `NoteType:<type>` followed by
//! `Key:Value` lines. Folders are separated by backslashes.

use super::tabular::{self, Row};
use crate::error::Result;
use crate::model::{Card, FieldKind, Identity, Item, ItemKind, Vault};
use crate::report::Report;
use crate::secret::SecretString;

pub const FORMAT: &str = "LastPass CSV";

pub fn detect(header: &str) -> bool {
    header.starts_with("url,username,password,") && header.contains(",grouping")
}

pub fn read(data: &[u8], report: &mut Report) -> Result<Vault> {
    let mut vault = Vault::default();
    for row in tabular::parse(data, FORMAT)? {
        let mut item = read_row(&row, report);
        tabular::keep_extra(&row, &mut item, report);
        vault.items.push(item);
    }
    Ok(vault)
}

fn read_row(row: &Row, report: &mut Report) -> Item {
    let mut item = tabular::new_item(row.string("name"));
    item.folder = row
        .get("grouping")
        .map(|g| tabular::split_folder(g, '\\'))
        .unwrap_or_default();
    item.favorite = row.get("fav") == Some("1");

    if row.get("url").map(str::trim) == Some("http://sn") {
        item.kind = ItemKind::Note;
        read_note(&mut item, row.get("extra").unwrap_or_default(), report);
        return item;
    }

    tabular::add_url(&mut item, row.get("url"));
    item.username = row.string("username");
    item.password = row.secret("password");
    item.notes = row.secret("extra");
    tabular::add_totp(&mut item, row.get("totp"), report);
    item
}

fn read_note(item: &mut Item, extra: &str, report: &mut Report) {
    let Some(rest) = extra.strip_prefix("NoteType:") else {
        item.notes = Some(SecretString::from(extra)).filter(|n| !n.is_empty());
        return;
    };
    let mut lines = rest.lines();
    let note_type = lines.next().unwrap_or_default().trim().to_string();
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut notes = String::new();
    let mut in_notes = false;
    for line in lines {
        if in_notes {
            notes.push('\n');
            notes.push_str(line);
            continue;
        }
        match line.split_once(':') {
            Some(("Notes", value)) => {
                notes.push_str(value);
                in_notes = true;
            }
            Some((key, value)) => pairs.push((key.trim().to_string(), value.trim().to_string())),
            None => {
                if let Some(last) = pairs.last_mut() {
                    last.1.push('\n');
                    last.1.push_str(line);
                }
            }
        }
    }
    item.notes = Some(SecretString::new(notes.trim().to_string())).filter(|n| !n.is_empty());

    if note_type == "Credit Card" {
        let mut card = Card::default();
        let mut leftovers = Vec::new();
        for (key, value) in pairs {
            if value.is_empty() || value == "," {
                continue;
            }
            match key.as_str() {
                "Name on Card" => card.cardholder_name = Some(value),
                "Type" => card.brand = Some(value),
                "Number" => card.number = Some(value.into()),
                "Security Code" => card.code = Some(value.into()),
                "Expiration Date" => {
                    let (month, year) = expiry(&value);
                    card.exp_month = month;
                    card.exp_year = year;
                }
                _ => leftovers.push((key, value)),
            }
        }
        item.kind = ItemKind::Card;
        item.card = Some(card);
        pairs = leftovers;
    } else if note_type == "Address" {
        let mut identity = Identity::default();
        let mut leftovers = Vec::new();
        for (key, value) in pairs {
            if value.is_empty() {
                continue;
            }
            let slot = match key.as_str() {
                "Title" => &mut identity.title,
                "First Name" => &mut identity.first_name,
                "Middle Name" => &mut identity.middle_name,
                "Last Name" => &mut identity.last_name,
                "Company" => &mut identity.company,
                "Address 1" => &mut identity.address1,
                "Address 2" => &mut identity.address2,
                "Address 3" => &mut identity.address3,
                "City / Town" => &mut identity.city,
                "State" => &mut identity.state,
                "Zip / Postal Code" => &mut identity.postal_code,
                "Country" => &mut identity.country,
                "Email Address" => &mut identity.email,
                "Username" => &mut identity.username,
                _ => {
                    leftovers.push((key, value));
                    continue;
                }
            };
            *slot = Some(value);
        }
        item.kind = ItemKind::Identity;
        item.identity = Some(identity);
        pairs = leftovers;
    } else {
        report.changed(
            item,
            format!("LastPass '{note_type}' note kept as a secure note with custom fields"),
        );
    }
    for (key, value) in pairs {
        let kind = if key.contains("Password") || key.contains("PIN") || key.contains("Key") {
            FieldKind::Hidden
        } else {
            FieldKind::Text
        };
        tabular::add_field(item, &key, Some(&value), kind);
    }
}

fn expiry(value: &str) -> (Option<String>, Option<String>) {
    const MONTHS: [&str; 12] = [
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    let Some((month, year)) = value.split_once(',') else {
        return (None, Some(value.to_string()).filter(|v| !v.is_empty()));
    };
    let month = month.trim().to_ascii_lowercase();
    let month = MONTHS
        .iter()
        .position(|m| *m == month)
        .map(|i| (i + 1).to_string())
        .or_else(|| month.parse::<u8>().ok().map(|m| m.to_string()));
    (
        month,
        Some(year.trim().to_string()).filter(|y| !y.is_empty()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "url,username,password,totp,extra,name,grouping,fav\n\
https://example.com,jane,pw,JBSWY3DPEHPK3PXP,some notes,Example,Work\\Web,1\n\
http://sn,,,,\"NoteType:Credit Card\nLanguage:en-US\nName on Card:Jane Doe\nType:Visa\nNumber:4111111111111111\nSecurity Code:123\nStart Date:,\nExpiration Date:March,2030\nNotes:line one\nline two\",My card,,0\n\
http://sn,,,,plain secret note,Note,,0\n\
http://sn,,,,\"NoteType:Address\nFirst Name:Jane\nCity / Town:Madrid\nNotes:\",Home,,0\n";

    #[test]
    fn reads_logins_cards_and_notes() {
        let mut report = Report::new();
        let vault = read(SAMPLE.as_bytes(), &mut report).unwrap();
        let login = &vault.items[0];
        assert_eq!(login.folder, ["Work", "Web"]);
        assert!(login.favorite);
        assert_eq!(login.totp.len(), 1);

        let card = &vault.items[1];
        assert_eq!(card.kind, ItemKind::Card);
        let c = card.card.as_ref().unwrap();
        assert_eq!(c.number.as_ref().unwrap().expose(), "4111111111111111");
        assert_eq!(c.exp_month.as_deref(), Some("3"));
        assert_eq!(c.exp_year.as_deref(), Some("2030"));
        assert_eq!(card.notes.as_ref().unwrap().expose(), "line one\nline two");
        assert!(card.fields.iter().any(|f| f.name == "Language"));

        assert_eq!(vault.items[2].kind, ItemKind::Note);
        assert_eq!(
            vault.items[2].notes.as_ref().unwrap().expose(),
            "plain secret note"
        );
        let home = vault.items[3].identity.as_ref().unwrap();
        assert_eq!(home.first_name.as_deref(), Some("Jane"));
        assert_eq!(home.city.as_deref(), Some("Madrid"));
        assert!(report.findings.is_empty());
    }
}
