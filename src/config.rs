use std::{
    env,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::Command,
};

use age::{Identity, IdentityFile, Recipient};
use anyhow::{Context, Result, anyhow, bail};
use zeroize::Zeroizing;

use crate::platform;

const CONFIG_LIMIT: u64 = 1024 * 1024;

fn setting(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn home() -> Option<PathBuf> {
    #[cfg(unix)]
    let name = "HOME";
    #[cfg(windows)]
    let name = "USERPROFILE";
    setting(name)
}

fn config_dir() -> Option<PathBuf> {
    setting("SEC_CONFIG_DIR").or_else(|| {
        #[cfg(unix)]
        let local = setting("XDG_CONFIG_HOME").or_else(|| home().map(|home| home.join(".config")));
        #[cfg(windows)]
        let local = setting("APPDATA");
        local.map(|config| config.join("sec"))
    })
}

fn bounded(mut reader: impl Read) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::new());
    reader
        .by_ref()
        .take(CONFIG_LIMIT + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > CONFIG_LIMIT {
        bail!("configuration exceeds 1 MiB");
    }
    Ok(data)
}

fn configured_file(
    file: std::io::Result<std::fs::File>,
    source: impl std::fmt::Display,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    match file {
        Ok(file) => Ok(Some(
            bounded(file).with_context(|| format!("read {source}"))?,
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("open {source}")),
    }
}

fn add_identity(result: &mut Vec<PathBuf>, path: PathBuf, required: bool) -> Result<()> {
    let looks_like_key = path.to_str().is_some_and(|value| {
        value.starts_with("AGE-SECRET-KEY-") || value.starts_with("AGE-PLUGIN-")
    });
    let path = std::path::absolute(path).context("resolve the configured private identity path")?;
    match platform::open_identity(&path) {
        Ok(_) if !result.contains(&path) => result.push(path),
        Ok(_) => {}
        Err(error) if !required && error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) if looks_like_key => {
            return Err(std::io::Error::from(error.kind())).context("the configured identity looks like an inline key. Supply the path to a file containing the private identity");
        }
        Err(error) => {
            return Err(error).with_context(|| format!("open private identity file {path:?}"));
        }
    }
    Ok(())
}

pub fn identity_paths() -> Result<Vec<PathBuf>> {
    let mut result = Vec::new();
    if let Some(identity) = setting("SEC_IDENTITY") {
        add_identity(&mut result, identity, true)
            .context("resolve the private identity selected by SEC_IDENTITY")?;
    }
    let config = config_dir();
    if let Some(config) = &config {
        add_identity(&mut result, config.join("identity"), false)?;
    }
    if crate::common::on("SEC_ALLOW_SSH_IDENTITIES")
        && let Some(home) = home()
    {
        for name in ["id_ed25519", "id_rsa"] {
            add_identity(&mut result, home.join(".ssh").join(name), false)?;
        }
    }
    if let Some(config) = config {
        let file = config.join("identities");
        if let Some(list) = configured_file(
            platform::open_read(&file),
            format_args!("identity list {file:?}"),
        )? {
            let list = crate::common::utf8(&list)
                .with_context(|| format!("parse identity list {file:?}"))?;
            for (number, line) in list.lines().map(str::trim).enumerate() {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let location = || format!("identity list {file:?}, line {}", number + 1);
                let path = if let Some(rest) = line.strip_prefix("~/") {
                    home()
                        .with_context(|| {
                            format!(
                                "{} uses ~/ but the home directory is unavailable",
                                location()
                            )
                        })?
                        .join(rest)
                } else {
                    PathBuf::from(line)
                };
                add_identity(&mut result, path, true).with_context(location)?;
            }
        }
    }
    if result.is_empty() {
        if let Some(dir) = config_dir() {
            bail!(
                "no private identity found. Set SEC_IDENTITY to your private key file or configure `identity` or `identities` in {dir:?}. See `sec identity --help`"
            );
        }
        bail!(
            "no private identity found. Set SEC_IDENTITY to your private key file or set SEC_CONFIG_DIR to the directory containing your identity configuration. See `sec identity --help`"
        );
    }
    Ok(result)
}

fn identity_data(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let source = platform::open_identity(path)
        .with_context(|| format!("open private identity file {path:?}"))?;
    bounded(source).with_context(|| format!("read private identity file {path:?}"))
}

pub struct Decryption {
    pub identities: Vec<Box<dyn Identity + Send + Sync>>,
    pub external_paths: Vec<PathBuf>,
    pub buffered: bool,
}

fn legacy_identity(data: &[u8]) -> bool {
    data.starts_with(b"age-encryption.org/v1\n")
        || data.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
        || data.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----")
        || data.starts_with(b"-----BEGIN RSA PRIVATE KEY-----")
        || data.starts_with(b"-----BEGIN PRIVATE KEY-----")
        || data.starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
}

#[allow(deprecated)] // Detect existing Ed25519 keys using their public key type.
fn native_ssh_identity(data: &[u8]) -> Option<age::ssh::Identity> {
    if !data.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----") {
        return None;
    }
    let identity = age::ssh::Identity::from_buffer(data, None).ok()?;
    if let age::ssh::Identity::Unencrypted(_) = &identity
        && let Ok(age::ssh::Recipient::SshEd25519(..)) =
            age::ssh::Recipient::try_from(identity.clone())
    {
        return Some(identity);
    }
    None
}

fn allowed_plugin(plugin: &str) -> Result<()> {
    anyhow::ensure!(
        env::var("SEC_AGE_PLUGINS")
            .unwrap_or_default()
            .split(',')
            .any(|name| name == plugin),
        "age plugin {plugin:?} requires approval in SEC_AGE_PLUGINS. Verify the plugin, then add its name to the comma-separated allowlist if you trust it"
    );
    Ok(())
}

fn check_identity_plugins(data: &[u8]) -> Result<()> {
    for (number, line) in crate::common::utf8(data)?.lines().enumerate() {
        if line.starts_with("AGE-PLUGIN-") {
            let plugin: age::plugin::Identity = line
                .parse()
                .map_err(|_| anyhow!("invalid age plugin identity on line {}. Check the key file exported by the plugin", number + 1))?;
            allowed_plugin(plugin.plugin())?;
        }
    }
    Ok(())
}

fn parse_identity(path: &Path, data: &[u8]) -> Result<IdentityFile<TerminalCallbacks>> {
    check_identity_plugins(data).with_context(|| format!("check age identity file {path:?}"))?;
    IdentityFile::from_buffer(BufReader::new(data))
        .map(|file| file.with_callbacks(TerminalCallbacks))
        .with_context(|| format!("parse age identity file {path:?}. Check that it contains private age identities and that SEC_IDENTITY points to the correct file"))
}

#[derive(Clone)]
struct TerminalCallbacks;

impl age::Callbacks for TerminalCallbacks {
    fn display_message(&self, message: &str) {
        let _ = writeln!(std::io::stderr(), "age plugin: {message:?}");
    }

    fn confirm(&self, message: &str, yes: &str, no: Option<&str>) -> Option<bool> {
        let (mut input, mut output) = crate::common::terminal().ok()?;
        write!(
            output,
            "{message:?} ({yes:?}/{:?}) [y/N] ",
            no.unwrap_or("no")
        )
        .ok()?;
        output.flush().ok()?;
        let mut answer = String::new();
        input.read_line(&mut answer).ok()?;
        Some(matches!(
            answer.trim().to_ascii_lowercase().as_str(),
            "y" | "yes"
        ))
    }

    fn request_public_string(&self, description: &str) -> Option<String> {
        let (mut input, mut output) = crate::common::terminal().ok()?;
        write!(output, "{description:?} ").ok()?;
        output.flush().ok()?;
        let mut answer = String::new();
        input.read_line(&mut answer).ok()?;
        Some(answer.trim_end_matches(['\r', '\n']).into())
    }

    fn request_passphrase(&self, description: &str) -> Option<age::secrecy::SecretString> {
        crate::common::terminal().ok()?;
        rpassword::prompt_password(format!("{description:?} "))
            .ok()
            .map(Into::into)
    }
}

pub fn decryption() -> Result<Decryption> {
    let mut identities: Vec<Box<dyn Identity + Send + Sync>> = Vec::new();
    let mut external_paths = Vec::new();
    let mut buffered = false;
    for path in identity_paths()? {
        let data = identity_data(&path)?;
        if legacy_identity(&data) {
            // Keep the bounded, complete-before-output behavior for SSH and protected keys.
            buffered = true;
            if let Some(identity) = native_ssh_identity(&data) {
                identities.push(Box::new(identity));
            } else {
                external_paths.push(path);
            }
        } else {
            identities.extend(
                parse_identity(&path, &data)?.into_identities()
                    .map_err(|_| anyhow!("cannot load age identities from {path:?}. Check any required age plugin is installed and available on PATH"))?,
            );
        }
    }
    anyhow::ensure!(
        !external_paths.is_empty() || !identities.is_empty(),
        "configured identity files contain no private identities. Run `sec identity --all` to find the files and check their contents locally"
    );
    Ok(Decryption {
        identities,
        external_paths,
        buffered,
    })
}

pub fn read_recipients(data: &str, values: &mut Vec<String>) -> Result<()> {
    for (number, line) in data.lines().map(str::trim).enumerate() {
        if !line.is_empty() && !line.starts_with('#') {
            validate_recipient(line)
                .with_context(|| format!("invalid recipient on line {}", number + 1))?;
            values.push(line.to_owned());
        }
    }
    Ok(())
}

pub fn public_recipients() -> Result<Vec<String>> {
    let mut values = Vec::new();
    if let Ok(value) = env::var("SEC_RECIPIENT")
        && !value.is_empty()
    {
        read_recipients(&value, &mut values).context("parse SEC_RECIPIENT")?;
        return nonempty(values).context("check SEC_RECIPIENT");
    }
    if let Some(config) = config_dir() {
        let path = config.join("recipient");
        if let Some(value) = configured_file(
            platform::open_read(&path),
            format_args!("recipient file {path:?}"),
        )? {
            read_recipient_data(&value, &mut values)
                .with_context(|| format!("parse recipient file {path:?}"))?;
            return nonempty(values).with_context(|| format!("check recipient file {path:?}"));
        }
    }
    let paths = identity_paths()?;
    let path = &paths[0];
    let data = identity_data(path)?;
    if data.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----")
        || data.starts_with(b"-----BEGIN RSA PRIVATE KEY-----")
        || data.starts_with(b"-----BEGIN PRIVATE KEY-----")
        || data.starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    {
        let binary =
            which::which("ssh-keygen").context("deriving a recipient from an SSH key requires ssh-keygen. Install OpenSSH and make ssh-keygen available on PATH")?;
        let public = crate::common::run(
            Command::new(binary).args(["-y", "-f"]).arg(path),
            None,
            crate::common::CONFIG,
        )
        .with_context(|| format!("derive a public SSH recipient from identity {path:?}"))?;
        read_recipient_data(&public, &mut values)
            .context("parse the public recipient returned by ssh-keygen")?;
        return nonempty(values).context("check the public recipient returned by ssh-keygen");
    }
    let mut output = Vec::new();
    parse_identity(path, &data)?
        .write_recipients_file(&mut output)
        .map_err(|_| anyhow!("cannot derive public recipients from identity {path:?}. Set SEC_RECIPIENT to the corresponding public recipient if you already have it"))?;
    read_recipient_data(&output, &mut values)
        .with_context(|| format!("parse public recipients derived from {path:?}"))?;
    nonempty(values).with_context(|| format!("check public recipients derived from {path:?}"))
}

fn read_recipient_data(data: &[u8], values: &mut Vec<String>) -> Result<()> {
    read_recipients(crate::common::utf8(data)?, values)
}

fn nonempty(values: Vec<String>) -> Result<Vec<String>> {
    if values.is_empty() {
        bail!(
            "recipient configuration is empty. Supply at least one public age recipient or supported SSH public key"
        );
    }
    Ok(values)
}

fn parse_plugin_recipient(value: &str) -> Option<age::plugin::Recipient> {
    let recipient = value.parse::<age::plugin::Recipient>().ok()?;
    // The native PQ prefix is reserved even when the key is malformed.
    (recipient.plugin() != "pq").then_some(recipient)
}

#[allow(deprecated)] // Existing classic and SSH recipients remain supported.
pub fn parse_recipient(value: &str) -> Result<Box<dyn Recipient + Send>> {
    let mut fields = value.split_ascii_whitespace();
    if fields.next() == Some("ssh-ed25519") {
        let invalid =
            "invalid ssh-ed25519 public recipient. Supply the complete OpenSSH public key line";
        // An SSH Ed25519 public key encodes a 51-byte blob in 68 Base64 characters.
        let key = fields
            .next()
            .filter(|key| key.len() == 68)
            .context(invalid)?;
        let recipient = format!("ssh-ed25519 {key}")
            .parse::<age::ssh::Recipient>()
            .map_err(|_| anyhow!("{invalid}"))?;
        return Ok(Box::new(recipient));
    }
    if let Ok(recipient) = value.parse::<age::pq::Recipient>() {
        return Ok(Box::new(recipient));
    }
    if let Ok(recipient) = value.parse::<age::x25519::Recipient>() {
        return Ok(Box::new(recipient));
    }
    if let Ok(recipient) = value.parse::<age::tag::Recipient>() {
        return Ok(Box::new(recipient));
    }
    if let Ok(recipient) = value.parse::<age::tagpq::Recipient>() {
        return Ok(Box::new(recipient));
    }
    if let Some(recipient) = parse_plugin_recipient(value) {
        allowed_plugin(recipient.plugin())?;
        return Ok(Box::new(age::plugin::RecipientPluginV1::new(
            recipient.plugin(),
            std::slice::from_ref(&recipient),
            &[],
            TerminalCallbacks,
        )?));
    }
    bail!(
        "invalid or unsupported public recipient. Check that you supplied a public age recipient or a supported ssh-ed25519 or ssh-rsa public key"
    )
}

pub fn ssh_recipient(value: &str) -> bool {
    matches!(
        value.split_ascii_whitespace().next(),
        Some("ssh-ed25519" | "ssh-rsa")
    )
}

pub fn validate_recipient(value: &str) -> Result<()> {
    if ssh_recipient(value) {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let mut fields = value.split_ascii_whitespace();
        let format = fields.next().unwrap();
        let encoded = fields
            .next()
            .context("missing SSH public key data. Use the complete public key line")?;
        let contents = STANDARD.decode(encoded).map_err(|_| {
            anyhow!("SSH public key data is not valid Base64. Copy the complete public key line")
        })?;
        let prefix = (format.len() as u32).to_be_bytes();
        anyhow::ensure!(
            contents.starts_with(&prefix)
                && contents.get(4..4 + format.len()) == Some(format.as_bytes())
                && contents.len() > 4 + format.len(),
            "SSH public key data does not match its key type. Copy the complete public key line"
        );
    } else if parse_plugin_recipient(value).is_none() {
        // Policy validation only parses plugin recipients.
        parse_recipient(value)?;
    }
    Ok(())
}

fn recipient_list_file(value: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    // Long native recipients and comma lists can exceed a filesystem component.
    if value
        .split(['/', '\\'])
        .any(|component| component.encode_utf16().count() > 255)
    {
        return Ok(None);
    }
    // This value can be key material rather than a path. Keep it out of file diagnostics.
    let file =
        platform::open_read(Path::new(value)).map_err(|error| std::io::Error::from(error.kind()));
    configured_file(file, "recipient file referenced by SEC_RECIPIENTS")
}

pub fn recipients() -> Result<Vec<String>> {
    let mut values = Vec::new();
    let mut explicit = false;
    if let Some(path) = setting("SEC_RECIPIENTS_FILE") {
        explicit = true;
        let entries = configured_file(platform::open_read(&path), format_args!("SEC_RECIPIENTS_FILE at {path:?}"))?
            .with_context(|| format!("SEC_RECIPIENTS_FILE points to missing file {path:?}. Set it to an existing public recipient list"))?;
        read_recipient_data(&entries, &mut values)
            .with_context(|| format!("parse SEC_RECIPIENTS_FILE at {path:?}"))?;
    }
    if let Ok(value) = env::var("SEC_RECIPIENTS")
        && !value.is_empty()
    {
        explicit = true;
        if let Some(entries) = recipient_list_file(&value)? {
            read_recipient_data(&entries, &mut values)
                .context("parse recipient file referenced by SEC_RECIPIENTS")?;
        } else {
            for (index, item) in value
                .split(',')
                .map(str::trim)
                .enumerate()
                .filter(|(_, item)| !item.is_empty())
            {
                let source = || format!("SEC_RECIPIENTS item {}", index + 1);
                if let Some(entries) = recipient_list_file(item)? {
                    read_recipient_data(&entries, &mut values).with_context(source)?;
                } else {
                    read_recipients(item, &mut values).with_context(|| {
                        format!(
                            "{}. Use a public recipient or the path to an existing recipient list",
                            source()
                        )
                    })?;
                }
            }
        }
    }
    if explicit {
        nonempty(values).context("check SEC_RECIPIENTS and SEC_RECIPIENTS_FILE")
    } else {
        public_recipients().context("select a default encryption recipient. For explicit recipients, set SEC_RECIPIENTS_FILE or SEC_RECIPIENTS")
    }
}

pub fn legacy_self() -> Result<Option<PathBuf>> {
    if setting("SEC_RECIPIENT").is_some()
        || setting("SEC_RECIPIENTS").is_some()
        || setting("SEC_RECIPIENTS_FILE").is_some()
        || config_dir().is_some_and(|dir| dir.join("recipient").exists())
    {
        return Ok(None);
    }
    let path = identity_paths()?.remove(0);
    let data = identity_data(&path)?;
    if data.starts_with(b"age-encryption.org/v1\n")
        || data.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
    {
        Ok(Some(path))
    } else {
        Ok(None)
    }
}
