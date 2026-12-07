//! RoboForm CSV export: `Name,Url,MatchUrl,Login,Pwd,Note,Folder,RfFieldsV2`.
//! Folders are absolute paths (`/Work/Mail`). Each extra form field is one
//! `name,id,?,type,value` cell in `RfFieldsV2` and in the unnamed cells after
//! it; `TOTP KEY$` holds the TOTP secret and `User ID$` / `Password$` repeat
//! the login.

use super::tabular;
use crate::error::Result;
use crate::model::{FieldKind, Item, ItemKind, Vault};
use crate::report::Report;

pub const FORMAT: &str = "RoboForm CSV";

pub fn detect(header: &str) -> bool {
    header.starts_with("name,url,matchurl,login,pwd")
}

pub fn read(data: &[u8], report: &mut Report) -> Result<Vault> {
    let mut vault = Vault::default();
    for row in tabular::parse(data, FORMAT)? {
        let mut item = tabular::new_item(row.string("name"));
        item.folder = row
            .get("folder")
            .map(|f| tabular::split_folder(f, '/'))
            .unwrap_or_default();
        item.notes = row.secret("note");
        item.username = row.string("login");
        item.password = row.secret("pwd").or_else(|| row.secret("password"));
        tabular::add_url(&mut item, row.get("url"));
        tabular::add_url(&mut item, row.get("matchurl"));
        let cells = row.get("rffieldsv2").into_iter().chain(row.extra());
        read_form_fields(&mut item, cells, report);
        if item.urls.is_empty()
            && item.username.is_none()
            && item.password.is_none()
            && item.totp.is_empty()
        {
            item.kind = ItemKind::Note;
        }
        vault.items.push(item);
    }
    Ok(vault)
}

fn read_form_fields<'a>(
    item: &mut Item,
    cells: impl Iterator<Item = &'a str>,
    report: &mut Report,
) {
    let (mut user_ids, mut passwords) = (1, 1);
    for cell in cells {
        let parts: Vec<&str> = cell.splitn(5, ',').collect();
        let [name, _, _, kind, value] = parts[..] else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        let name = match name {
            "TOTP KEY$" => {
                tabular::add_totp(item, Some(value), report);
                continue;
            }
            "User ID$" if item.username.as_deref() == Some(value) => continue,
            "Password$" if item.password.as_ref().map(|p| p.expose()) == Some(value) => continue,
            "User ID$" => {
                user_ids += 1;
                format!("Alternate User ID {}", user_ids - 1)
            }
            "Password$" => {
                passwords += 1;
                format!("Alternate Password {}", passwords - 1)
            }
            "-no-name-" => "Field".to_string(),
            other => other.to_string(),
        };
        let kind = if kind == "pwd" {
            FieldKind::Hidden
        } else {
            FieldKind::Text
        };
        tabular::add_field(item, &name, Some(value), kind);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_logins_and_notes() {
        let csv = "Name,Url,MatchUrl,Login,Pwd,Note,Folder,RfFieldsV2\n\
Mail,https://mail.test/login,https://mail.test/,jane,pw,,/Work/Mail,\n\
Wifi code,,,,,the code is 1234,/,\n\
Bank,https://bank.test,,jane,pw,,/,\"User ID$,,,txt,jane\",\"TOTP KEY$,,,txt,JBSWY3DPEHPK3PXP\",\"Memorable word$,,,pwd,blue\"\n";
        let mut report = Report::new();
        let vault = read(csv.as_bytes(), &mut report).unwrap();
        assert_eq!(vault.items[0].folder, ["Work", "Mail"]);
        assert_eq!(vault.items[0].urls.len(), 2);
        assert_eq!(vault.items[1].kind, ItemKind::Note);
        assert!(vault.items[1].folder.is_empty());
        let bank = &vault.items[2];
        assert_eq!(bank.totp.len(), 1);
        assert_eq!(bank.fields.len(), 1);
        assert_eq!(bank.fields[0].name, "Memorable word$");
        assert_eq!(bank.fields[0].kind, FieldKind::Hidden);
    }
}
