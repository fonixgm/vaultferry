//! RoboForm CSV export: `Name,Url,MatchUrl,Login,Pwd,Note,Folder,RfFieldsV2`.
//! Folders are absolute paths (`/Work/Mail`). `RfFieldsV2` holds extra form
//! fields as `name,id,type,value` groups and is kept verbatim.

use super::tabular;
use crate::error::Result;
use crate::model::{FieldKind, ItemKind, Vault};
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
        item.password = row.secret("pwd");
        tabular::add_url(&mut item, row.get("url"));
        tabular::add_url(&mut item, row.get("matchurl"));
        if item.urls.is_empty() && item.username.is_none() && item.password.is_none() {
            item.kind = ItemKind::Note;
        }
        if let Some(fields) = row.get("rffieldsv2") {
            tabular::add_field(
                &mut item,
                "RoboForm fields",
                Some(fields),
                FieldKind::Hidden,
            );
            report.changed(
                &item,
                "RoboForm extra form fields kept unparsed in a hidden field",
            );
        }
        vault.items.push(item);
    }
    Ok(vault)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_logins_and_notes() {
        let csv = "Name,Url,MatchUrl,Login,Pwd,Note,Folder,RfFieldsV2\n\
Mail,https://mail.test/login,https://mail.test/,jane,pw,,/Work/Mail,\n\
Wifi code,,,,,the code is 1234,/,\n";
        let mut report = Report::new();
        let vault = read(csv.as_bytes(), &mut report).unwrap();
        assert_eq!(vault.items[0].folder, ["Work", "Mail"]);
        assert_eq!(vault.items[0].urls.len(), 2);
        assert_eq!(vault.items[1].kind, ItemKind::Note);
        assert!(vault.items[1].folder.is_empty());
    }
}
