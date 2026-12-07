# vaultferry

Move your passwords between password managers **without losing passkeys, TOTP
codes or attachments**, entirely offline.

Most migrations today go through CSV, which silently drops everything that is
not a username or a password. vaultferry reads the native export of each manager
into a neutral model, writes the format the destination can import, and tells
you exactly what (if anything) could not be carried over.

```
$ vaultferry convert --to keepassxc bitwarden_export.json vault.kdbx
New password for the output:
Repeat password:
1 item(s) read, 1 written; 0 lost, 0 changed, 2 info
  [info] Demo: KeePass has no favourites; the flag is kept in hidden entry data for round trips
  [info] Demo: passkey display names (relying party / user) are not stored by KeePass
```

## Supported formats

| Format | Read | Write | Notes |
|---|---|---|---|
| KeePassXC `.kdbx` (KDBX 3.1 / 4) | yes | yes (KDBX 4) | passkeys, TOTP, attachments, groups, history |
| KeePass 2 `.kdbx` | yes | yes (KDBX 4) | TOTP as native `TimeOtp-*` fields |
| Bitwarden / Vaultwarden JSON | yes | yes | plain and password-protected exports; reads the ZIP export with attachments |
| FIDO Credential Exchange Format 1.0 (JSON) | yes | yes | the new industry standard for passkey export |
| CXF with attachments (`cxf-zip`) | yes | yes | `index.json` + `documents/`, the CXP archive layout without encryption |
| 1Password `.1pux` | yes | no | attachments included; 1Password does not export passkey keys |
| Proton Pass (unencrypted `.zip` / `data.json`) | yes | no | passkeys and attachments are not in the export |
| Dashlane CSV (`.zip` / `credentials.csv`) | yes | no | |
| Enpass JSON | yes | no | attachments included |
| Keeper JSON | yes | no | attachments are not in the export |
| LastPass CSV | yes | no | typed secure notes (cards) are parsed |
| NordPass CSV | yes | no | |
| RoboForm CSV | yes | no | |
| Chrome / Edge / Brave, Firefox, Apple Passwords CSV | yes | no | |

Any reader can feed any writer. The import-only readers follow the vendors'
documented export layouts; please open an issue with an anonymised sample if
an export from your version is not read correctly.

### Support matrix

✓ carried over in full · ◐ partial (see note) · — not in the vendor's export

What each reader takes from an export:

| Source | Login | Note | Card | Identity | SSH key | Passkey | TOTP | Custom fields | History | Attachments | Folders | Certificates |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| KeePassXC / KeePass 2 | ✓ | ✓ | ◐ a | ◐ a | ◐ a | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ i |
| Bitwarden JSON | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ b | ◐ c | ◐ b |
| CXF / `cxf-zip` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ d | ◐ e | ✓ | ◐ e |
| 1Password `.1pux` | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | ✓ | ✓ | ◐ f | ✓ i |
| Proton Pass | ✓ | ✓ | ✓ | ✓ | ✓ | — g | ✓ | ✓ | — | — | ◐ f | — |
| Enpass JSON | ✓ | ✓ | ✓ | ✓ | ◐ h | — | ✓ | ✓ | — | ✓ | ✓ | ✓ i |
| Keeper JSON | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ | — | — | ✓ | — |
| Dashlane CSV | ✓ | ✓ | ✓ | ◐ h | — | — | ✓ | ◐ h | — | — | ◐ j | — |
| LastPass CSV | ✓ | ✓ | ✓ | ◐ k | ◐ h | — | ✓ | ◐ h | — | — | ✓ | — |
| NordPass CSV | ✓ | ✓ | ✓ | ✓ | — | — | — | ✓ | — | — | ✓ | — |
| RoboForm CSV | ✓ | ✓ | — | — | — | — | ✓ | ✓ | — | — | ✓ | — |
| Browser CSVs | ✓ | ◐ l | — | — | — | — | ◐ l | — | — | — | — | — |

a. KeePass has no item types. Entries written by vaultferry keep their type
   and are restored; other entries are read as logins with custom fields.
b. The plain JSON export has no files. The ZIP export ("JSON with attachments")
   is read; its files are matched to items by name.
c. An item in several collections is placed in the first one (reported).
d. Password history keeps the passwords but not their dates.
e. Plain `cxf` has no room for files; `cxf-zip` keeps them and checks their hash.
f. Vaults become top-level folders; these managers have no nested folders.
g. Proton Pass exports passkeys in an undocumented encoding; they are reported
   as lost.
h. Kept as custom fields on a note instead of a typed item.
i. As attachments, byte for byte; see Certificates below.
j. Dashlane's category becomes the folder.
k. LastPass "Address" secure notes become identities; other note types keep
   their fields.
l. Firefox and Chrome export no notes or TOTP; Apple Passwords exports both.

What each writer can store:

| | KeePassXC | KeePass 2 | Bitwarden JSON | CXF / `cxf-zip` |
|---|---|---|---|---|
| Passkeys | yes | yes ¹ | yes, ECDSA P-256 only ² | yes |
| TOTP (incl. SHA-256/512, 8 digits, custom period) | yes | yes | yes | yes |
| Steam Guard codes | yes | as `otp` URI ³ | yes | yes |
| Attachments | yes | yes | no ⁴ | `cxf-zip` only ⁵ |
| Folders / groups (nested) | yes | yes | yes | yes (collections) |
| Custom fields (text / hidden) | yes | yes | yes | yes |
| Cards, identities, SSH keys | as fields ⁶ | as fields ⁶ | yes | yes |
| Tags | yes | yes | no | yes |
| Favourites | round trip ⁶ | round trip ⁶ | yes | yes |
| Password history | yes | yes | yes | yes, without dates |
| Creation / modification time | yes | yes | yes | yes |

1. KeePass 2 has no built-in passkey support. Passkeys are written in
   KeePassXC's `KPEX_PASSKEY_*` attributes, which passkey plugins and
   KeePassXC itself understand.
2. Bitwarden only supports ES256 passkeys. Ed25519/RSA passkeys from KeePassXC
   are reported as lost.
3. KeePass 2 cannot generate Steam codes; the entry keeps an `otpauth` URI
   with `encoder=steam` for plugins and KeePassXC.
4. Bitwarden JSON exports never contain attachments. Use
   `--attachments-dir DIR` to save them next to the export and re-upload them.
5. CXF keeps files outside the JSON document. Plain `cxf` reports them as
   lost; `cxf-zip` stores them next to the document and checks their SHA-256
   hash on import.
6. KeePass has no item types or favourites. Card, identity and SSH data is
   written as named entry fields, and the type and favourite flag are kept in
   the entry's custom data so converting back restores them.

When an item has several passkeys or TOTP codes and the target only holds
one, the extras become separate entries or extra fields; the report lists
each case.

### Certificates

No supported manager has a certificate type. Certificates and keys
(`.pem`, `.crt`, `.cer`, `.der`, `.p12`, `.pfx`, `.p7b`, `.key`, `.csr`, or any
file starting with `-----BEGIN`) are carried as ordinary attachments, byte for
byte, and the report lists each one so nothing is left implicit. In CXF they
become file credentials inside `cxf-zip`. Bitwarden cannot import files from
an export, so for Bitwarden output use `--attachments-dir` and re-upload them.

## Installation

Download the archive for your system from the
[Releases page](https://github.com/fonixgm/vaultferry/releases), unpack it and
run `vaultferry --help`. Binaries are published for Windows, Linux (x64 and
ARM64) and macOS (Apple Silicon and Intel).

With a Rust toolchain you can also build it yourself:

```sh
cargo install --git https://github.com/fonixgm/vaultferry vaultferry-cli
```

## Usage

```
vaultferry convert [--from FORMAT] --to FORMAT INPUT OUTPUT [options]
vaultferry inspect [--from FORMAT] INPUT
vaultferry formats
```

The input format is detected from the file when `--from` is omitted.

| Option | |
|---|---|
| `--keyfile PATH` / `--output-keyfile PATH` | KeePass key files |
| `--encrypt` | write a password-protected Bitwarden export |
| `--password-stdin` | read passwords from stdin, one per line (input first, then output) |
| `--attachments-dir DIR` | also save every attachment under `DIR/<item>/` |
| `--report PATH` | save the loss report as JSON |
| `--force` | overwrite an existing output file |

The exit status is 0 when nothing was lost, 2 when the conversion finished but
the report lists lost data, and 1 on errors.

Passwords are prompted on the terminal. For scripts, set `VAULTFERRY_PASSWORD`
(input) and `VAULTFERRY_OUTPUT_PASSWORD` (output), or use `--password-stdin`.

Examples:

```sh
# KeePassXC -> Bitwarden, password-protected export
vaultferry convert --to bitwarden --encrypt vault.kdbx bitwarden.json

# Bitwarden -> KeePass 2
vaultferry convert --to keepass2 bitwarden_export.json vault.kdbx

# Anything -> CXF, for managers that import the FIDO standard
vaultferry convert --to cxf vault.kdbx export.cxf.json

# 1Password -> KeePassXC
vaultferry convert --to keepassxc 1PasswordExport.1pux vault.kdbx
```

## Security

- **No network access.** vaultferry has no networking code or dependencies.
- **No temporary files.** Data goes from the input file to memory to the
  output file. Output files are created with owner-only permissions on Unix
  and existing files are never overwritten without `--force`.
- **Secrets are wiped.** Passwords, keys, notes and attachments are held in
  types that zero their memory on drop and print as `<redacted>` in debug
  output. The loss report contains titles and field names, never values.
- **Strong defaults.** KDBX output uses Argon2id (64 MiB, 10 iterations,
  4 lanes). Encrypted Bitwarden output uses PBKDF2-SHA256 with 600 000
  iterations, Bitwarden's own default.
- Unencrypted outputs (Bitwarden plain JSON, CXF, `cxf-zip`) print a warning. Import them
  and delete them right away.

## Limitations

- Bitwarden *account-restricted* encrypted exports are bound to the account
  key and can only be opened by Bitwarden. Export as *password protected* or
  unencrypted instead.
- Bitwarden URI match rules, linked fields and the "master password re-prompt"
  setting have no equivalent elsewhere and are reported.
- Counter-based HOTP codes are not supported.
- KeePass key files are supported; YubiKey challenge-response is not.

## Roadmap

- Writers for more managers (Proton Pass, 1Password CSV).
- Encrypted CXP archives (HPKE / JWE).
- Passkey import from Proton Pass once its export encoding is documented.

## Format references

- KeePassXC: `src/core/EntryAttributes.cpp`, `src/browser/BrowserService.cpp`
  (passkeys) and `src/core/Totp.h` (TOTP).
- KeePass 2: [one-time passwords](https://keepass.info/help/base/placeholders.html#otp).
- Bitwarden: `bitwarden/sdk-internal`, crates `bitwarden-exporters` (JSON and
  CXF mapping) and `bitwarden-crypto` (export encryption);
  `bitwarden/clients` `credential-id-utils.ts`.
- [FIDO Alliance Credential Exchange Format](https://fidoalliance.org/specifications-credential-exchange-specifications/),
  via the `credential-exchange-format` crate.

## Building

```sh
cargo build --release
cargo test
```

Requires Rust 1.89 or newer.

## License

MIT © Fonix. See [LICENSE](LICENSE).
