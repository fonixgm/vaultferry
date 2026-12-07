use std::collections::HashMap;
use std::io::{Cursor, Read};

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::model::{CustomField, FieldKind, FolderPath, Item, Url};
use crate::report::Report;
use crate::secret::SecretString;
use crate::totp::Totp;

const MAX_ARCHIVE_ENTRY: u64 = 256 * 1024 * 1024;
const MAX_ARCHIVE_TOTAL: u64 = 1024 * 1024 * 1024;

pub(crate) struct Row {
    cells: HashMap<String, Zeroizing<String>>,
    order: Vec<String>,
    extra: Vec<Zeroizing<String>>,
}

impl Row {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.cells
            .get(key)
            .map(|v| v.as_str())
            .filter(|v| !v.trim().is_empty())
    }

    pub fn string(&self, key: &str) -> Option<String> {
        self.get(key).map(|v| v.trim().to_string())
    }

    /// Secrets keep surrounding whitespace, and a whitespace-only value counts.
    pub fn secret(&self, key: &str) -> Option<SecretString> {
        self.cells
            .get(key)
            .map(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .map(SecretString::from)
    }

    /// Cells past the last header column (some exporters spill into them).
    pub fn extra(&self) -> impl Iterator<Item = &str> {
        self.extra.iter().map(|v| v.as_str())
    }

    pub fn columns(&self) -> impl Iterator<Item = (&str, &str)> {
        self.order
            .iter()
            .filter_map(|k| Some((k.as_str(), self.get(k)?)))
    }
}

/// Keeps cells past the header as hidden fields instead of dropping them.
pub(crate) fn keep_extra(row: &Row, item: &mut Item, report: &mut Report) {
    let mut kept = 0;
    for (n, value) in row.extra().enumerate() {
        if !value.trim().is_empty() {
            item.fields.push(CustomField::new(
                format!("Extra column {}", n + 1),
                value,
                FieldKind::Hidden,
            ));
            kept += 1;
        }
    }
    if kept > 0 {
        report.changed(
            item,
            format!("{kept} cell(s) past the last CSV column kept as hidden fields"),
        );
    }
}

pub(crate) fn report_trashed(count: usize, format: &str, report: &mut Report) {
    if count > 0 {
        report.global(
            crate::report::Severity::Info,
            format!("skipped {count} item(s) in the {format} trash"),
        );
    }
}

pub(crate) fn header_key(name: &str) -> String {
    name.trim_start_matches('\u{feff}')
        .trim()
        .to_ascii_lowercase()
}

pub(crate) fn first_line(data: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&data[..data.len().min(4096)]);
    let line = text.trim_start_matches('\u{feff}').lines().next()?;
    Some(
        line.split(',')
            .map(|c| header_key(c.trim_matches('"')))
            .collect::<Vec<_>>()
            .join(","),
    )
}

pub(crate) fn parse(data: &[u8], format: &'static str) -> Result<Vec<Row>> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data));
    let headers: Vec<String> = reader
        .headers()
        .map_err(|e| Error::invalid(format, e.to_string()))?
        .iter()
        .map(header_key)
        .collect();
    let mut rows = Vec::new();
    for record in reader.records() {
        let record = record.map_err(|e| Error::invalid(format, e.to_string()))?;
        let cells = headers
            .iter()
            .zip(record.iter())
            .map(|(k, v)| (k.clone(), Zeroizing::new(v.to_string())))
            .collect();
        rows.push(Row {
            cells,
            order: headers.clone(),
            extra: record
                .iter()
                .skip(headers.len())
                .map(|v| Zeroizing::new(v.to_string()))
                .collect(),
        });
    }
    Ok(rows)
}

pub(crate) fn new_item(title: Option<String>) -> Item {
    Item {
        id: uuid::Uuid::new_v4().to_string(),
        title: title.unwrap_or_default(),
        ..Item::default()
    }
}

pub(crate) fn add_url(item: &mut Item, url: Option<&str>) {
    if let Some(url) = url.map(str::trim).filter(|u| !u.is_empty()) {
        if !item.urls.iter().any(|u| u.url == url) {
            item.urls.push(Url::new(url));
        }
    }
}

pub(crate) fn add_totp(item: &mut Item, value: Option<&str>, report: &mut Report) {
    let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return;
    };
    match Totp::parse(value) {
        Ok(totp) => item.totp.push(totp),
        Err(err) => {
            item.fields
                .push(CustomField::new("TOTP", value, FieldKind::Hidden));
            report.changed(
                item,
                format!("TOTP value could not be parsed ({err}); kept as a hidden field"),
            );
        }
    }
}

pub(crate) fn add_field(item: &mut Item, name: &str, value: Option<&str>, kind: FieldKind) {
    if let Some(value) = value.filter(|v| !v.trim().is_empty()) {
        item.fields.push(CustomField::new(name, value, kind));
    }
}

pub(crate) fn split_folder(path: &str, separator: char) -> FolderPath {
    path.split(separator)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub(crate) fn is_zip(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04")
}

pub(crate) struct Archive<'a> {
    zip: zip::ZipArchive<Cursor<&'a [u8]>>,
    format: &'static str,
    budget: u64,
}

impl<'a> Archive<'a> {
    pub fn open(data: &'a [u8], format: &'static str) -> Result<Self> {
        let zip = zip::ZipArchive::new(Cursor::new(data))
            .map_err(|e| Error::invalid(format, e.to_string()))?;
        Ok(Self {
            zip,
            format,
            budget: MAX_ARCHIVE_TOTAL,
        })
    }

    pub fn names(&self) -> Vec<String> {
        self.zip
            .file_names()
            .filter_map(|n| n.ok())
            .map(|n| n.into_owned())
            .collect()
    }

    pub fn find(&self, wanted: impl Fn(&str) -> bool) -> Option<String> {
        self.names().into_iter().find(|n| wanted(n))
    }

    pub fn read(&mut self, name: &str) -> Result<Zeroizing<Vec<u8>>> {
        let file = self
            .zip
            .by_name(name)
            .map_err(|e| Error::invalid(self.format, format!("{name}: {e}")))?;
        let mut out = Zeroizing::new(Vec::new());
        let size = file.size();
        if size > MAX_ARCHIVE_ENTRY || size > self.budget {
            return Err(Error::invalid(self.format, format!("{name} is too large")));
        }
        file.take(size + 1)
            .read_to_end(&mut out)
            .map_err(|e| Error::invalid(self.format, format!("{name}: {e}")))?;
        if out.len() as u64 != size {
            return Err(Error::invalid(
                self.format,
                format!("{name}: size does not match the archive directory"),
            ));
        }
        self.budget -= size;
        Ok(out)
    }
}

pub(crate) fn zip_names(data: &[u8]) -> Vec<String> {
    zip::ZipArchive::new(Cursor::new(data))
        .map(|z| {
            z.file_names()
                .filter_map(|n| n.ok())
                .map(|n| n.into_owned())
                .collect()
        })
        .unwrap_or_default()
}
