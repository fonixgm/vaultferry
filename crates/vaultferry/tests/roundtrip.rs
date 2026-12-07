use chrono::{TimeZone, Utc};
use vaultferry::model::{
    Attachment, Card, CustomField, FieldKind, Identity, Item, ItemKind, PasswordHistoryEntry,
    SshKey, Url,
};
use vaultferry::passkey::Passkey;
use vaultferry::totp::{OtpAlgorithm, OtpKind, Totp};
use vaultferry::{
    read, write, Error, Format, KdfStrength, ReadOptions, Report, SecretBytes, SecretString,
    Severity, Vault, WriteOptions,
};

const PASSWORD: &str = "test-only-password";
const LOGIN_PASSWORD: &str = "s3cr3t-login-pw";

fn fake_p256_pkcs8(seed: u8) -> Vec<u8> {
    let mut der = vec![
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d,
    ];
    der.extend((0..0x6d).map(|i: u8| i.wrapping_mul(seed)));
    der
}

fn passkey(seed: u8) -> Passkey {
    Passkey {
        credential_id: (0..16).map(|i| i ^ seed).collect(),
        rp_id: "example.com".into(),
        rp_name: None,
        user_name: Some("jane@example.com".into()),
        user_display_name: None,
        user_handle: Some(vec![seed; 32]),
        private_key: SecretBytes::new(fake_p256_pkcs8(seed)),
        counter: 0,
        discoverable: true,
        created: None,
        fido2_extensions: None,
    }
}

fn sample_vault() -> Vault {
    let when = Utc.with_ymd_and_hms(2024, 5, 1, 12, 0, 0).unwrap();
    let mut totp = Totp::parse(
        "otpauth://totp/Example:jane?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8",
    )
    .unwrap();
    totp.issuer = Some("Example".into());

    let login = Item {
        id: "3f1d2c4b-0000-4000-8000-000000000001".into(),
        kind: ItemKind::Login,
        title: "Example".into(),
        folder: vec!["Work".into(), "Web".into()],
        favorite: true,
        tags: vec!["shared".into()],
        notes: Some("recovery code: 1234".into()),
        created: Some(when),
        modified: Some(when),
        username: Some("jane@example.com".into()),
        password: Some(LOGIN_PASSWORD.into()),
        urls: vec![
            Url::new("https://example.com/login"),
            Url::new("https://m.example.com"),
        ],
        totp: vec![totp],
        passkeys: vec![passkey(7)],
        fields: vec![
            CustomField::new("Account ID", "A-100", FieldKind::Text),
            CustomField::new("PIN", "4321", FieldKind::Hidden),
        ],
        attachments: vec![Attachment {
            name: "backup-codes.txt".into(),
            data: SecretBytes::new(b"one\ntwo\n".to_vec()),
        }],
        password_history: vec![PasswordHistoryEntry {
            password: "old-password".into(),
            last_used: Some(when),
        }],
        ..Item::default()
    };
    let steam = Item {
        id: "3f1d2c4b-0000-4000-8000-000000000002".into(),
        title: "Steam".into(),
        username: Some("gamer".into()),
        password: Some("hunter2".into()),
        totp: vec![Totp::parse("steam://JBSWY3DPEHPK3PXP").unwrap()],
        ..Item::default()
    };
    let note = Item {
        id: "3f1d2c4b-0000-4000-8000-000000000003".into(),
        kind: ItemKind::Note,
        title: "Wi-Fi".into(),
        notes: Some("guest network key".into()),
        ..Item::default()
    };
    let card = Item {
        id: "3f1d2c4b-0000-4000-8000-000000000004".into(),
        kind: ItemKind::Card,
        title: "Visa".into(),
        folder: vec!["Finance".into()],
        card: Some(Card {
            cardholder_name: Some("Jane Doe".into()),
            brand: Some("Visa".into()),
            number: Some("4111111111111111".into()),
            exp_month: Some("4".into()),
            exp_year: Some("2030".into()),
            code: Some("123".into()),
            pin: None,
        }),
        ..Item::default()
    };
    let identity = Item {
        id: "3f1d2c4b-0000-4000-8000-000000000005".into(),
        kind: ItemKind::Identity,
        title: "Me".into(),
        identity: Some(Identity {
            first_name: Some("Jane".into()),
            last_name: Some("Doe".into()),
            city: Some("Springfield".into()),
            passport_number: Some("X1234567".into()),
            ..Identity::default()
        }),
        ..Item::default()
    };
    let ssh = Item {
        id: "3f1d2c4b-0000-4000-8000-000000000006".into(),
        kind: ItemKind::SshKey,
        title: "Server key".into(),
        ssh_key: Some(SshKey {
            private_key:
                "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
                    .into(),
            public_key: Some("ssh-ed25519 AAAA test".into()),
            fingerprint: Some("SHA256:abc".into()),
        }),
        ..Item::default()
    };
    Vault {
        items: vec![login, steam, note, card, identity, ssh],
        folders: vec![vec!["Empty".into()]],
    }
}

fn write_opts(password: bool) -> WriteOptions {
    WriteOptions {
        password: password.then(|| SecretString::new(PASSWORD)),
        kdf: KdfStrength::Insecure,
        ..WriteOptions::default()
    }
}

fn read_opts() -> ReadOptions {
    ReadOptions {
        password: Some(SecretString::new(PASSWORD)),
        ..ReadOptions::default()
    }
}

fn roundtrip(format: Format, encrypted: bool) -> (Vault, Report) {
    let mut report = Report::new();
    let bytes = write(format, &sample_vault(), &write_opts(encrypted), &mut report).unwrap();
    let vault = read(format, &bytes, &read_opts(), &mut report).unwrap();
    (vault, report)
}

fn find<'a>(vault: &'a Vault, title: &str) -> &'a Item {
    vault
        .items
        .iter()
        .find(|i| i.title == title)
        .unwrap_or_else(|| panic!("item '{title}' missing"))
}

fn otp_params(totp: &[Totp]) -> Vec<(String, OtpAlgorithm, u8, u32, OtpKind)> {
    totp.iter()
        .map(|t| (t.secret_base32(), t.algorithm, t.digits, t.period, t.kind))
        .collect()
}

fn assert_core_preserved(vault: &Vault) {
    let original = sample_vault();
    let login = find(vault, "Example");
    let expected = &original.items[0];
    assert_eq!(login.username, expected.username);
    assert_eq!(login.password, expected.password);
    assert_eq!(
        login.urls.iter().map(|u| &u.url).collect::<Vec<_>>(),
        vec!["https://example.com/login", "https://m.example.com"]
    );
    assert_eq!(otp_params(&login.totp), otp_params(&expected.totp));
    assert_eq!(login.passkeys.len(), 1);
    let (got, want) = (&login.passkeys[0], &expected.passkeys[0]);
    assert_eq!(got.credential_id, want.credential_id);
    assert_eq!(got.rp_id, want.rp_id);
    assert_eq!(got.user_handle, want.user_handle);
    assert_eq!(got.user_name, want.user_name);
    assert_eq!(got.private_key, want.private_key);
    assert_eq!(login.folder, expected.folder);
    assert_eq!(login.notes, expected.notes);
    for field in &expected.fields {
        assert!(login.fields.contains(field), "missing field {}", field.name);
    }

    let steam = find(vault, "Steam");
    assert_eq!(otp_params(&steam.totp), otp_params(&original.items[1].totp));

    let card = find(vault, "Visa");
    assert_eq!(card.kind, ItemKind::Card);
    assert_eq!(
        card.card.as_ref().unwrap().number,
        original.items[3].card.as_ref().unwrap().number
    );

    let me = find(vault, "Me");
    assert_eq!(me.kind, ItemKind::Identity);
    assert_eq!(
        me.identity.as_ref().unwrap().passport_number,
        original.items[4].identity.as_ref().unwrap().passport_number
    );
}

#[test]
fn keepassxc_roundtrip_keeps_everything() {
    let (vault, report) = roundtrip(Format::KeePassXc, true);
    assert_core_preserved(&vault);
    let login = find(&vault, "Example");
    assert!(login.favorite);
    assert_eq!(login.tags, vec!["shared".to_string()]);
    assert_eq!(login.attachments, sample_vault().items[0].attachments);
    assert_eq!(login.password_history.len(), 1);
    assert_eq!(login.password_history[0].password.expose(), "old-password");
    assert_eq!(login.created, sample_vault().items[0].created);
    assert_eq!(find(&vault, "Wi-Fi").kind, ItemKind::Note);
    assert_eq!(
        find(&vault, "Server key").ssh_key,
        sample_vault().items[5].ssh_key
    );
    assert!(vault.folders.contains(&vec!["Empty".to_string()]));
    assert_eq!(login.totp, sample_vault().items[0].totp);
    assert!(report.is_lossless(), "{report}");
}

#[test]
fn keepass2_uses_native_totp_fields() {
    let (vault, report) = roundtrip(Format::KeePass2, true);
    assert_core_preserved(&vault);
    assert_eq!(
        find(&vault, "Example").totp[0].algorithm,
        OtpAlgorithm::Sha256
    );
    assert!(report.is_lossless(), "{report}");
}

#[test]
fn kdbx_requires_the_right_password() {
    let mut report = Report::new();
    let bytes = write(
        Format::KeePassXc,
        &sample_vault(),
        &write_opts(true),
        &mut report,
    )
    .unwrap();
    let wrong = ReadOptions {
        password: Some("wrong".into()),
        ..ReadOptions::default()
    };
    assert!(matches!(
        read(Format::KeePassXc, &bytes, &wrong, &mut report),
        Err(Error::WrongCredentials)
    ));
    assert!(matches!(
        read(
            Format::KeePassXc,
            &bytes,
            &ReadOptions::default(),
            &mut report
        ),
        Err(Error::PasswordRequired)
    ));
    assert!(write(
        Format::KeePassXc,
        &sample_vault(),
        &write_opts(false),
        &mut report
    )
    .is_err());
}

#[test]
fn bitwarden_plain_roundtrip_reports_attachments_and_tags() {
    let (vault, report) = roundtrip(Format::Bitwarden, false);
    assert_core_preserved(&vault);
    assert_eq!(
        find(&vault, "Server key").ssh_key,
        sample_vault().items[5].ssh_key
    );
    let lost: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Lost)
        .map(|f| f.message.as_str())
        .collect();
    assert!(lost.iter().any(|m| m.contains("backup-codes.txt")));
    assert!(lost.iter().any(|m| m.contains("tags")));
}

#[test]
fn bitwarden_encrypted_roundtrip() {
    let mut report = Report::new();
    let bytes = write(
        Format::Bitwarden,
        &sample_vault(),
        &write_opts(true),
        &mut report,
    )
    .unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.contains("\"passwordProtected\": true"));
    assert!(!text.contains(LOGIN_PASSWORD));
    let vault = read(Format::Bitwarden, &bytes, &read_opts(), &mut report).unwrap();
    assert_core_preserved(&vault);
    assert!(matches!(
        read(
            Format::Bitwarden,
            &bytes,
            &ReadOptions::default(),
            &mut report
        ),
        Err(Error::PasswordRequired)
    ));
}

#[test]
fn cxf_roundtrip() {
    let (vault, report) = roundtrip(Format::Cxf, false);
    assert_core_preserved(&vault);
    assert!(find(&vault, "Example").favorite);
    assert!(report
        .findings
        .iter()
        .any(|f| f.message.contains("backup-codes.txt")));
}

#[test]
fn passkey_survives_a_chain_of_conversions() {
    let original = sample_vault();
    let mut report = Report::new();
    let mut vault = original.clone();
    for format in [
        Format::KeePassXc,
        Format::Bitwarden,
        Format::Cxf,
        Format::KeePass2,
        Format::KeePassXc,
    ] {
        let bytes = write(
            format,
            &vault,
            &write_opts(format != Format::Cxf),
            &mut report,
        )
        .unwrap();
        vault = read(format, &bytes, &read_opts(), &mut report).unwrap();
    }
    let got = &find(&vault, "Example").passkeys[0];
    let want = &original.items[0].passkeys[0];
    assert_eq!(got.private_key, want.private_key);
    assert_eq!(got.credential_id, want.credential_id);
    assert_eq!(got.user_handle, want.user_handle);
}

#[test]
fn extra_passkeys_become_separate_entries() {
    let mut vault = sample_vault();
    vault.items[0].passkeys.push(passkey(9));
    for format in [Format::KeePassXc, Format::Bitwarden] {
        let mut report = Report::new();
        let bytes = write(
            format,
            &vault,
            &write_opts(format != Format::Bitwarden),
            &mut report,
        )
        .unwrap();
        let back = read(format, &bytes, &read_opts(), &mut report).unwrap();
        let passkeys: usize = back.items.iter().map(|i| i.passkeys.len()).sum();
        assert_eq!(passkeys, 2, "{format}");
        assert!(report.count(Severity::Changed) > 0);
    }
}

#[test]
fn report_never_contains_secrets() {
    let mut vault = sample_vault();
    vault.items[0].urls[0].match_rule = Some(1);
    for format in [Format::KeePassXc, Format::Bitwarden, Format::Cxf] {
        let mut report = Report::new();
        write(
            format,
            &vault,
            &write_opts(format == Format::KeePassXc),
            &mut report,
        )
        .unwrap();
        let rendered = format!("{report}{}", serde_json::to_string(&report).unwrap());
        for secret in [
            LOGIN_PASSWORD,
            "old-password",
            "4111111111111111",
            "JBSWY3DPEHPK3PXP",
            "4321",
        ] {
            assert!(!rendered.contains(secret), "{format} report leaks a secret");
        }
    }
}

#[test]
fn reads_a_bitwarden_export_with_a_guid_passkey() {
    let json = r#"{
      "encrypted": false,
      "folders": [{ "id": "f1", "name": "Social/Friends" }],
      "items": [{
        "id": "c1", "folderId": "f1", "type": 1, "reprompt": 0, "name": "Forum",
        "favorite": false, "notes": null,
        "fields": [{ "name": "linked", "value": null, "type": 3, "linkedId": 100 }],
        "login": {
          "uris": [{ "match": null, "uri": "https://forum.example" }],
          "username": "jane", "password": "pw", "totp": "JBSWY3DPEHPK3PXP",
          "fido2Credentials": [{
            "credentialId": "e8d88789-e916-e196-3cbd-81dafae71bbc",
            "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256",
            "keyValue": "AAECAwQFBg", "rpId": "forum.example", "userHandle": "AAECAwQFBg",
            "userName": "jane", "counter": "3", "rpName": "Forum", "userDisplayName": "Jane",
            "discoverable": "true", "creationDate": "2024-01-01T00:00:00.000Z"
          }]
        },
        "revisionDate": "2024-01-02T00:00:00.000Z", "creationDate": "2024-01-01T00:00:00.000Z",
        "deletedDate": null
      }, {
        "id": "c2", "type": 2, "name": "Deleted", "secureNote": { "type": 0 },
        "deletedDate": "2024-02-01T00:00:00.000Z"
      }]
    }"#;
    let mut report = Report::new();
    let vault = read(
        Format::Bitwarden,
        json.as_bytes(),
        &ReadOptions::default(),
        &mut report,
    )
    .unwrap();
    assert_eq!(vault.items.len(), 1);
    let item = &vault.items[0];
    assert_eq!(
        item.folder,
        vec!["Social".to_string(), "Friends".to_string()]
    );
    assert_eq!(item.passkeys[0].credential_id.len(), 16);
    assert_eq!(item.passkeys[0].counter, 3);
    assert_eq!(
        item.passkeys[0].user_handle.as_deref(),
        Some(&[0, 1, 2, 3, 4, 5, 6][..])
    );
    assert_eq!(item.totp.len(), 1);
    assert!(report
        .findings
        .iter()
        .any(|f| f.message.contains("linked field")));
    assert!(report.findings.iter().any(|f| f.message.contains("trash")));
}

#[test]
fn extra_totp_codes_come_back_as_totp() {
    let mut vault = sample_vault();
    let second = Totp::parse("otpauth://totp/Second:jane?secret=KRSXG5CTMVRXEZLU").unwrap();
    vault.items[0].totp.push(second);
    let expected = otp_params(&vault.items[0].totp);

    for format in [Format::KeePassXc, Format::KeePass2, Format::Bitwarden] {
        let mut report = Report::new();
        let bytes = write(format, &vault, &write_opts(true), &mut report).unwrap();
        let back = read(format, &bytes, &read_opts(), &mut report).unwrap();
        let item = find(&back, "Example");
        assert_eq!(otp_params(&item.totp), expected, "{format:?}");
        assert!(!item.fields.iter().any(|f| f.name.starts_with("TOTP")));
    }
}

#[test]
fn kdbx_history_snapshots_are_not_nested() {
    let mut vault = sample_vault();
    let item = &mut vault.items[0];
    item.password_history = (1..=3)
        .map(|n| PasswordHistoryEntry {
            password: format!("old-{n}").into(),
            last_used: None,
        })
        .collect();
    let mut report = Report::new();
    let bytes = write(Format::KeePassXc, &vault, &write_opts(true), &mut report).unwrap();
    let key = keepass::DatabaseKey::new().with_password(PASSWORD);
    let db = keepass::Database::parse(&bytes, key).unwrap();
    fn count(group: &keepass::db::GroupRef<'_>) -> usize {
        let mut entries = 0;
        for entry in group.entries() {
            if let Some(history) = &entry.history {
                for old in history.get_entries() {
                    assert!(
                        old.history.is_none(),
                        "history snapshot holds its own history"
                    );
                    entries += 1;
                }
            }
        }
        entries + group.groups().map(|g| count(&g)).sum::<usize>()
    }
    let entries = count(&db.root());
    assert!(entries >= 3);
}

#[test]
fn cxf_archive_keeps_attachments() {
    let (vault, report) = roundtrip(Format::CxfArchive, false);
    let original = sample_vault();
    for item in &original.items {
        let back = find(&vault, &item.title);
        let names: Vec<_> = back.attachments.iter().map(|a| a.name.as_str()).collect();
        let expected: Vec<_> = item.attachments.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, expected, "{}", item.title);
        for (a, b) in back.attachments.iter().zip(&item.attachments) {
            assert_eq!(a.data, b.data);
        }
    }
    assert!(!report
        .findings
        .iter()
        .any(|f| f.message.contains("attachment")));
}

#[test]
fn cxf_keeps_a_login_with_only_urls_and_notes() {
    let mut item = Item {
        title: "bookmark".into(),
        kind: ItemKind::Login,
        notes: Some(SecretString::new("n")),
        ..Item::default()
    };
    item.urls.push(Url::new("https://example.test"));
    let note = Item {
        title: "note".into(),
        kind: ItemKind::Note,
        notes: Some(SecretString::new("n")),
        ..Item::default()
    };
    let vault = Vault {
        items: vec![item, note],
        ..Vault::default()
    };
    let mut report = Report::new();
    let bytes = write(Format::Cxf, &vault, &write_opts(false), &mut report).unwrap();
    let back = read(Format::Cxf, &bytes, &read_opts(), &mut report).unwrap();
    assert_eq!(back.items[0].kind, ItemKind::Login);
    assert_eq!(back.items[0].urls.len(), 1);
    assert_eq!(back.items[1].kind, ItemKind::Note);
}
