use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use vaultferry::{
    detect, read, write, Error, Format, ReadOptions, Report, SecretBytes, SecretString, Vault,
    WriteOptions,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "vaultferry",
    version,
    about = "Convert password manager exports offline without losing passkeys, TOTP or attachments"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Convert {
        #[arg(long, short)]
        from: Option<Format>,
        #[arg(long, short)]
        to: Format,
        input: PathBuf,
        output: PathBuf,
        #[arg(long)]
        keyfile: Option<PathBuf>,
        #[arg(long)]
        output_keyfile: Option<PathBuf>,
        #[arg(long)]
        encrypt: bool,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        attachments_dir: Option<PathBuf>,
        #[arg(long)]
        report: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    Inspect {
        #[arg(long, short)]
        from: Option<Format>,
        input: PathBuf,
        #[arg(long)]
        keyfile: Option<PathBuf>,
        #[arg(long)]
        password_stdin: bool,
    },
    Formats,
}

const INPUT_PASSWORD_ENV: &str = "VAULTFERRY_PASSWORD";
const OUTPUT_PASSWORD_ENV: &str = "VAULTFERRY_OUTPUT_PASSWORD";

struct Passwords {
    from_stdin: bool,
}

impl Passwords {
    fn input(&self) -> Result<SecretString> {
        self.get(INPUT_PASSWORD_ENV, "Input password: ", false)
    }

    fn output(&self) -> Result<SecretString> {
        let password = self.get(OUTPUT_PASSWORD_ENV, "New password for the output: ", true)?;
        if password.is_empty() {
            bail!("refusing to protect the output with an empty password");
        }
        Ok(password)
    }

    fn get(&self, env: &str, prompt: &str, confirm: bool) -> Result<SecretString> {
        if let Ok(value) = std::env::var(env) {
            return Ok(SecretString::new(value));
        }
        if self.from_stdin {
            let mut line = Zeroizing::new(String::new());
            io::stdin().lock().read_line(&mut line)?;
            return Ok(SecretString::new(line.trim_end_matches(['\r', '\n'])));
        }
        if !io::stdin().is_terminal() {
            bail!("a password is required: set {env} or use --password-stdin");
        }
        let first = SecretString::new(rpassword::prompt_password(prompt)?);
        if confirm {
            let second = SecretString::new(rpassword::prompt_password("Repeat password: ")?);
            if first != second {
                bail!("passwords do not match");
            }
        }
        Ok(first)
    }
}

fn read_secret_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(fs::read(path).with_context(|| {
        format!("cannot read {}", path.display())
    })?))
}

fn resolve_format(explicit: Option<Format>, data: &[u8]) -> Result<Format> {
    match explicit.or_else(|| detect(data)) {
        Some(format) => Ok(format),
        None => Err(Error::UnknownFormat.into()),
    }
}

fn open_input(
    format: Format,
    data: &[u8],
    keyfile: Option<&Path>,
    passwords: &Passwords,
    report: &mut Report,
) -> Result<Vault> {
    let mut options = ReadOptions {
        keyfile: keyfile
            .map(read_secret_file)
            .transpose()?
            .map(|k| SecretBytes::new(k.to_vec())),
        ..ReadOptions::default()
    };
    if format.needs_password_to_read() && options.keyfile.is_none() {
        options.password = Some(passwords.input()?);
    }
    if options.keyfile.is_some() && std::env::var_os(INPUT_PASSWORD_ENV).is_some() {
        options.password = Some(passwords.input()?);
    }
    match read(format, data, &options, report) {
        Err(Error::PasswordRequired | Error::WrongCredentials) if options.password.is_none() => {
            options.password = Some(passwords.input()?);
            Ok(read(format, data, &options, report)?)
        }
        other => Ok(other?),
    }
}

fn sanitize(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_control() || r#"<>:"/\|?*"#.contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_matches('.').to_string();
    if cleaned.is_empty() {
        "_".into()
    } else {
        cleaned
    }
}

fn create_private(path: &Path, force: bool) -> Result<fs::File> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!(
            "{} is a symbolic link; refusing to write through it",
            path.display()
        );
    }
    let mut options = OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path).with_context(|| {
        if path.exists() && !force {
            format!(
                "{} already exists (use --force to overwrite)",
                path.display()
            )
        } else {
            format!("cannot create {}", path.display())
        }
    })?;
    // `mode` only applies to new files; an overwritten file keeps its old
    // permissions otherwise.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn save_attachments(vault: &Vault, dir: &Path) -> Result<usize> {
    let mut count = 0;
    for item in &vault.items {
        if item.attachments.is_empty() {
            continue;
        }
        let id_suffix: String = item
            .id
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(8)
            .collect();
        let item_dir = dir.join(sanitize(&format!("{} {}", item.label(), id_suffix)));
        fs::create_dir_all(&item_dir)?;
        if fs::symlink_metadata(&item_dir)?.file_type().is_symlink() {
            bail!(
                "{} is a symbolic link; refusing to write through it",
                item_dir.display()
            );
        }
        let mut used = HashSet::new();
        for attachment in &item.attachments {
            let base = sanitize(&attachment.name);
            let mut name = base.clone();
            let mut n = 2;
            while !used.insert(name.to_lowercase()) {
                name = format!("{base} ({n})");
                n += 1;
            }
            let mut file = create_private(&item_dir.join(name), false)?;
            file.write_all(attachment.data.expose())?;
            count += 1;
        }
    }
    Ok(count)
}

#[allow(clippy::too_many_arguments)]
fn convert(
    from: Option<Format>,
    to: Format,
    input: &Path,
    output: &Path,
    keyfile: Option<&Path>,
    output_keyfile: Option<&Path>,
    encrypt: bool,
    passwords: &Passwords,
    attachments_dir: Option<&Path>,
    report_path: Option<&Path>,
    force: bool,
) -> Result<Report> {
    if !to.can_write() {
        bail!(
            "{} can only be read; write to keepassxc, keepass2, bitwarden, cxf or cxf-zip",
            to.description()
        );
    }
    if encrypt && to != Format::Bitwarden {
        bail!("--encrypt only applies to Bitwarden output; KeePass output is always encrypted");
    }
    for path in std::iter::once(output).chain(report_path) {
        if !force && path.exists() {
            bail!(
                "{} already exists (use --force to overwrite)",
                path.display()
            );
        }
    }
    let same = |a: &Path, b: &Path| {
        a == b || matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
    };
    if report_path.is_some_and(|r| same(r, output) || same(r, input)) {
        bail!("the report path must differ from the input and output files");
    }
    let data = read_secret_file(input)?;
    let from = resolve_format(from, &data)?;
    let mut report = Report::new();
    let vault = open_input(from, &data, keyfile, passwords, &mut report)?;
    drop(data);

    let mut options = WriteOptions {
        keyfile: output_keyfile
            .map(read_secret_file)
            .transpose()?
            .map(|k| SecretBytes::new(k.to_vec())),
        ..WriteOptions::default()
    };
    let needs_password = match to {
        Format::KeePassXc | Format::KeePass2 => options.keyfile.is_none(),
        Format::Bitwarden => encrypt,
        _ => false,
    };
    if needs_password {
        options.password = Some(passwords.output()?);
    }

    let bytes = write(to, &vault, &options, &mut report)?;
    create_private(output, force)?.write_all(&bytes)?;

    if let Some(dir) = attachments_dir {
        let saved = save_attachments(&vault, dir)?;
        eprintln!("saved {saved} attachment(s) under {}", dir.display());
    }
    if let Some(path) = report_path {
        create_private(path, force)?.write_all(&serde_json::to_vec_pretty(&report)?)?;
    }
    if matches!(to, Format::Cxf | Format::CxfArchive) || (to == Format::Bitwarden && !encrypt) {
        eprintln!(
            "warning: {} is NOT encrypted. Import it, then delete it securely.",
            output.display()
        );
    }
    Ok(report)
}

fn inspect(
    from: Option<Format>,
    input: &Path,
    keyfile: Option<&Path>,
    passwords: &Passwords,
) -> Result<()> {
    let data = read_secret_file(input)?;
    let format = resolve_format(from, &data)?;
    let mut report = Report::new();
    let vault = open_input(format, &data, keyfile, passwords, &mut report)?;
    let count = |f: &dyn Fn(&vaultferry::Item) -> usize| vault.items.iter().map(f).sum::<usize>();
    println!("format         {format}");
    println!("items          {}", vault.items.len());
    println!("folders        {}", vault.all_folders().len());
    println!("passkeys       {}", count(&|i| i.passkeys.len()));
    println!("totp           {}", count(&|i| i.totp.len()));
    println!("attachments    {}", count(&|i| i.attachments.len()));
    println!("custom fields  {}", count(&|i| i.fields.len()));
    if !report.findings.is_empty() {
        eprint!("{report}");
    }
    Ok(())
}

enum Outcome {
    Complete,
    Lossy,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Formats => {
            for format in Format::ALL {
                let mode = if format.can_write() {
                    "read/write"
                } else {
                    "read"
                };
                println!("{:<10} {:<11} {}", format.id(), mode, format.description());
            }
            Ok(Outcome::Complete)
        }
        Command::Inspect {
            from,
            input,
            keyfile,
            password_stdin,
        } => inspect(
            from,
            &input,
            keyfile.as_deref(),
            &Passwords {
                from_stdin: password_stdin,
            },
        )
        .map(|()| Outcome::Complete),
        Command::Convert {
            from,
            to,
            input,
            output,
            keyfile,
            output_keyfile,
            encrypt,
            password_stdin,
            attachments_dir,
            report,
            force,
        } => convert(
            from,
            to,
            &input,
            &output,
            keyfile.as_deref(),
            output_keyfile.as_deref(),
            encrypt,
            &Passwords {
                from_stdin: password_stdin,
            },
            attachments_dir.as_deref(),
            report.as_deref(),
            force,
        )
        .map(|report| {
            eprint!("{report}");
            if report.is_lossless() {
                Outcome::Complete
            } else {
                Outcome::Lossy
            }
        }),
    };
    match result {
        Ok(Outcome::Complete) => ExitCode::SUCCESS,
        Ok(Outcome::Lossy) => ExitCode::from(2),
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
