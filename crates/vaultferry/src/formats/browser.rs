//! Password CSVs exported by browsers.
//!
//! - Chrome / Edge / Brave: `name,url,username,password[,note]`
//! - Firefox: `url,username,password,httpRealm,formActionOrigin,guid,timeCreated,
//!   timeLastUsed,timePasswordChanged` (times in milliseconds since the epoch)
//! - Apple Passwords / Safari: `Title,URL,Username,Password,Notes,OTPAuth`

use chrono::{DateTime, Utc};

use super::tabular::{self, Row};
use crate::error::Result;
use crate::model::{FieldKind, Vault};
use crate::report::Report;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Browser {
    Chrome,
    Firefox,
    Apple,
}

impl Browser {
    pub fn detect(header: &str) -> Option<Self> {
        if header.starts_with("name,url,username,password") {
            Some(Browser::Chrome)
        } else if header.starts_with("url,username,password,httprealm") {
            Some(Browser::Firefox)
        } else if header.starts_with("title,url,username,password,notes") {
            Some(Browser::Apple)
        } else {
            None
        }
    }

    fn format(self) -> &'static str {
        match self {
            Browser::Chrome => "Chrome CSV",
            Browser::Firefox => "Firefox CSV",
            Browser::Apple => "Apple Passwords CSV",
        }
    }
}

pub fn read(data: &[u8], browser: Browser, report: &mut Report) -> Result<Vault> {
    let rows = tabular::parse(data, browser.format())?;
    let mut vault = Vault::default();
    for row in rows {
        let mut item = match browser {
            Browser::Chrome => chrome(&row),
            Browser::Firefox => firefox(&row),
            Browser::Apple => apple(&row, report),
        };
        tabular::keep_extra(&row, &mut item, report);
        vault.items.push(item);
    }
    Ok(vault)
}

fn chrome(row: &Row) -> crate::model::Item {
    let mut item = tabular::new_item(row.string("name").or_else(|| host(row.get("url"))));
    tabular::add_url(&mut item, row.get("url"));
    item.username = row.string("username");
    item.password = row.secret("password");
    item.notes = row.secret("note");
    item
}

fn firefox(row: &Row) -> crate::model::Item {
    let mut item = tabular::new_item(host(row.get("url")));
    tabular::add_url(&mut item, row.get("url"));
    item.username = row.string("username");
    item.password = row.secret("password");
    if let Some(id) = row.string("guid") {
        item.id = id.trim_matches(['{', '}']).to_string();
    }
    item.created = millis(row.get("timecreated"));
    item.modified = millis(row.get("timepasswordchanged")).or(item.created);
    if let Some(realm) = row.get("httprealm") {
        tabular::add_field(&mut item, "HTTP realm", Some(realm), FieldKind::Text);
    }
    if let Some(origin) = row.get("formactionorigin") {
        if Some(origin) != row.get("url") {
            tabular::add_field(
                &mut item,
                "Form action origin",
                Some(origin),
                FieldKind::Text,
            );
        }
    }
    item
}

fn apple(row: &Row, report: &mut Report) -> crate::model::Item {
    let mut item = tabular::new_item(row.string("title").or_else(|| host(row.get("url"))));
    tabular::add_url(&mut item, row.get("url"));
    item.username = row.string("username");
    item.password = row.secret("password");
    item.notes = row.secret("notes");
    tabular::add_totp(&mut item, row.get("otpauth"), report);
    item
}

fn host(url: Option<&str>) -> Option<String> {
    let url = url?;
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .or_else(|| Some(url.to_string()))
}

fn millis(value: Option<&str>) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp_millis(value?.trim().parse().ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_chrome_firefox_and_apple() {
        let mut report = Report::new();
        let chrome = read(
            b"name,url,username,password,note\nexample.com,https://example.com/,jane,pw1,hello\n",
            Browser::Chrome,
            &mut report,
        )
        .unwrap();
        let item = &chrome.items[0];
        assert_eq!(item.title, "example.com");
        assert_eq!(item.password.as_ref().unwrap().expose(), "pw1");
        assert_eq!(item.notes.as_ref().unwrap().expose(), "hello");

        let firefox = read(
            b"\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\"https://a.test\",\"bob\",\"pw2\",,\"https://a.test\",\"{0b1c}\",\"1700000000000\",\"1700000000000\",\"1700000500000\"\n",
            Browser::Firefox,
            &mut report,
        )
        .unwrap();
        let item = &firefox.items[0];
        assert_eq!(item.title, "a.test");
        assert_eq!(item.id, "0b1c");
        assert_eq!(item.modified.unwrap().timestamp(), 1_700_000_500);
        assert!(item.fields.is_empty());

        let apple = read(
            b"Title,URL,Username,Password,Notes,OTPAuth\nShop,https://shop.test,amy,pw3,,otpauth://totp/Shop:amy?secret=JBSWY3DPEHPK3PXP\n",
            Browser::Apple,
            &mut report,
        )
        .unwrap();
        assert_eq!(apple.items[0].totp.len(), 1);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn detects_headers() {
        let h = |s: &[u8]| tabular::first_line(s).and_then(|l| Browser::detect(&l));
        assert_eq!(
            h(b"name,url,username,password,note\n"),
            Some(Browser::Chrome)
        );
        assert_eq!(
            h(b"\"url\",\"username\",\"password\",\"httpRealm\"\n"),
            Some(Browser::Firefox)
        );
        assert_eq!(
            h(b"\xef\xbb\xbfTitle,URL,Username,Password,Notes,OTPAuth\n"),
            Some(Browser::Apple)
        );
    }

    #[test]
    fn keeps_whitespace_passwords_and_extra_cells() {
        let mut report = Report::new();
        let vault = read(
            b"name,url,username,password
A,https://a.test,jane,\"  \",spill
",
            Browser::Chrome,
            &mut report,
        )
        .unwrap();
        let item = &vault.items[0];
        assert_eq!(item.password.as_ref().unwrap().expose(), "  ");
        assert_eq!(item.fields[0].value.expose(), "spill");
        assert_eq!(report.findings.len(), 1);
    }
}
