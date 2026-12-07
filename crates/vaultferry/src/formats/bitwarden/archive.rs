//! Bitwarden "JSON with attachments" export: a ZIP with `data.json` and
//! `attachments/<item name>/<file name>`.
//!
//! The JSON does not list attachments, so folders are matched to items by
//! name. Bitwarden replaces `/\><:"|?*` with `_`, collapses runs of `_`, and
//! appends `_1`, `_2`… to repeated item names, counting only items that have
//! attachments.

use std::collections::BTreeMap;

use super::super::tabular::{self, Archive};
use super::FORMAT;
use crate::error::{Error, Result};
use crate::model::{Attachment, Item, ItemKind, Vault};
use crate::report::Report;
use crate::secret::SecretBytes;

const DATA: &str = "data.json";
const PREFIX: &str = "attachments/";

pub fn detect(names: &[String]) -> bool {
    names.iter().any(|n| n == DATA)
}

pub fn read(
    data: &[u8],
    parse: impl FnOnce(&[u8], &mut Report) -> Result<Vault>,
    report: &mut Report,
) -> Result<Vault> {
    let mut archive = Archive::open(data, FORMAT)?;
    let json = archive
        .read(DATA)
        .map_err(|_| Error::invalid(FORMAT, "data.json is missing from the archive"))?;
    let mut vault = parse(&json, report)?;

    let mut folders: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for name in archive.names() {
        let Some(rest) = name.strip_prefix(PREFIX) else {
            continue;
        };
        if let Some((folder, file)) = rest.split_once('/') {
            if !file.is_empty() && !file.ends_with('/') {
                folders
                    .entry(folder.to_string())
                    .or_default()
                    .push((name.clone(), file.to_string()));
            }
        }
    }

    for (folder, files) in folders {
        let target = match_item(&vault.items, &folder);
        let index = match target {
            Some((index, ambiguous)) => {
                if ambiguous {
                    report.changed(
                        &vault.items[index],
                        format!(
                            "attachments in '{folder}' matched by name among items with the same \
                             name; check they belong to this item"
                        ),
                    );
                }
                index
            }
            None => {
                let mut item = tabular::new_item(Some(folder.clone()));
                item.kind = ItemKind::Note;
                report.changed(
                    &item,
                    format!("attachments in '{folder}' match no item; kept in a new note"),
                );
                vault.items.push(item);
                vault.items.len() - 1
            }
        };
        for (path, file) in files {
            let data = archive.read(&path)?;
            vault.items[index].attachments.push(Attachment {
                name: file,
                data: SecretBytes::new(data.to_vec()),
            });
        }
    }
    Ok(vault)
}

fn folder_name(title: &str) -> String {
    let mut out = String::with_capacity(title.len());
    for c in title.chars() {
        let c = if r#"/\><:"|?*"#.contains(c) { '_' } else { c };
        if !(c == '_' && out.ends_with('_')) {
            out.push(c);
        }
    }
    out
}

/// Returns the item index and whether several items shared the name.
fn match_item(items: &[Item], folder: &str) -> Option<(usize, bool)> {
    let named = |base: &str| -> Vec<usize> {
        items
            .iter()
            .enumerate()
            .filter(|(_, i)| folder_name(&i.title) == base)
            .map(|(n, _)| n)
            .collect()
    };
    let exact = named(folder);
    if !exact.is_empty() {
        return Some((exact[0], exact.len() > 1));
    }
    let (base, n) = folder.rsplit_once('_')?;
    let n: usize = n.parse().ok()?;
    let candidates = named(base);
    let index = *candidates.get(n).or(candidates.last())?;
    Some((index, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::onepassword::tests::zip;
    use crate::formats::{read as read_format, Format, ReadOptions};

    #[test]
    fn attaches_files_by_item_name() {
        let json = br#"{"encrypted":false,"folders":[],"items":[
          {"id":"1","type":2,"name":"Server: certs","notes":"n","secureNote":{"type":0},"favorite":false},
          {"id":"2","type":2,"name":"Dup","secureNote":{"type":0},"favorite":false},
          {"id":"3","type":2,"name":"Dup","secureNote":{"type":0},"favorite":false}]}"#;
        let data = zip(&[
            ("data.json", json),
            (
                "attachments/Server_ certs/ca.pem",
                b"-----BEGIN CERTIFICATE-----",
            ),
            ("attachments/Dup_1/b.txt", b"two"),
            ("attachments/Gone/x.bin", b"x"),
        ]);
        assert_eq!(crate::formats::detect(&data), Some(Format::Bitwarden));
        let mut report = Report::new();
        let vault = read_format(
            Format::Bitwarden,
            &data,
            &ReadOptions::default(),
            &mut report,
        )
        .unwrap();
        assert_eq!(vault.items[0].attachments[0].name, "ca.pem");
        assert_eq!(vault.items[2].attachments[0].data.expose(), b"two");
        assert_eq!(vault.items[3].title, "Gone");
        assert_eq!(vault.items[3].attachments.len(), 1);
        assert!(report
            .findings
            .iter()
            .any(|f| f.message.contains("'ca.pem' looks like a certificate")));
    }
}
