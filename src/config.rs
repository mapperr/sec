use std::{
    env,
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::OnceLock,
};

use age::{
    Callbacks, DecryptError, Decryptor, Identity, IdentityFile, Recipient, armor::ArmoredReader,
};
use age_core::format::{FileKey, Stanza};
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
    pub identities: Identities,
    pub buffered: bool,
}

pub type Identities = Vec<Box<dyn Identity + Send + Sync>>;

pub struct Encryption {
    pub recipients: Vec<Box<dyn Recipient + Send>>,
    pub buffered: bool,
}

impl Encryption {
    pub fn from_recipients(values: &[String]) -> Result<Self> {
        let recipients = values
            .iter()
            .map(|value| parse_recipient(value))
            .collect::<Result<_>>()?;
        Ok(Self {
            recipients,
            buffered: values.iter().any(|value| ssh_recipient(value)),
        })
    }
}

fn ssh_identity(data: &[u8]) -> bool {
    data.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----")
        || data.starts_with(b"-----BEGIN RSA PRIVATE KEY-----")
        || data.starts_with(b"-----BEGIN PRIVATE KEY-----")
        || encrypted_pkcs8(data)
}

fn encrypted_pkcs8(data: &[u8]) -> bool {
    data.starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
}

fn protected_pem(data: &[u8]) -> bool {
    encrypted_pkcs8(data)
        || (data.starts_with(b"-----BEGIN RSA PRIVATE KEY-----")
            && data
                .split(|&byte| byte == b'\n')
                .take_while(|line| !line.trim_ascii().is_empty())
                .any(|line| line.starts_with(b"DEK-Info:")))
}

fn parse_ssh_identity(path: &Path, data: &[u8]) -> Result<age::ssh::Identity> {
    let identity = if data.starts_with(b"-----BEGIN PRIVATE KEY-----") {
        crate::ssh::pkcs8_identity(data)
    } else {
        age::ssh::Identity::from_buffer(data, None).map_err(Into::into)
    };
    identity
        .with_context(|| format!("read SSH identity {path:?}. Use an RSA or Ed25519 private key"))
}

#[allow(deprecated)] // Existing SSH keys remain supported.
fn ssh_public(path: &Path, identity: age::ssh::Identity) -> Result<age::ssh::Recipient> {
    age::ssh::Recipient::try_from(identity)
        .map_err(|error| anyhow!("cannot derive an SSH recipient from {path:?} ({error:?})"))
}

#[allow(deprecated)] // Read the public blob used to select a matching SSH stanza.
fn ssh_stanza(recipient: &age::ssh::Recipient) -> SshStanza {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    use sha2::{Digest, Sha256};
    let (tag, key) = match recipient {
        age::ssh::Recipient::SshRsa(blob, _) => ("ssh-rsa", blob),
        age::ssh::Recipient::SshEd25519(blob, _) => ("ssh-ed25519", blob),
    };
    SshStanza {
        tag,
        fingerprint: STANDARD_NO_PAD.encode(&Sha256::digest(key)[..4]),
        public: recipient.to_string(),
    }
}

struct SshStanza {
    tag: &'static str,
    fingerprint: String,
    public: String,
}

enum ProtectedKey {
    Age(Zeroizing<Vec<u8>>),
    Ssh(age::ssh::EncryptedKey),
    Pem(Zeroizing<Vec<u8>>),
    Invalid(anyhow::Error),
}

struct ProtectedIdentity {
    path: PathBuf,
    key: ProtectedKey,
    ssh_stanza: Option<SshStanza>,
    unlocked: OnceLock<Result<Identities, DecryptError>>,
}

impl ProtectedIdentity {
    fn new(path: PathBuf, key: ProtectedKey, ssh_stanza: Option<SshStanza>) -> Self {
        Self {
            path,
            key,
            ssh_stanza,
            unlocked: OnceLock::new(),
        }
    }

    fn unlock(&self) -> Result<Identities> {
        let identity = match &self.key {
            ProtectedKey::Age(data) => {
                return load_age_identities(unlock_age_file(&self.path, data)?, &self.path);
            }
            ProtectedKey::Ssh(key) => key.decrypt(identity_passphrase(&self.path)?)?.into(),
            ProtectedKey::Pem(data) => {
                crate::ssh::encrypted_pem_identity(data, identity_passphrase(&self.path)?)?
            }
            ProtectedKey::Invalid(error) => bail!("{error:#}"),
        };
        if let Some(expected) = &self.ssh_stanza {
            anyhow::ensure!(
                ssh_public(&self.path, identity.clone())?.to_string() == expected.public,
                "the SSH private key does not match its public key",
            );
        }
        Ok(vec![Box::new(identity)])
    }
}

impl Identity for ProtectedIdentity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        self.unwrap_stanzas(std::slice::from_ref(stanza))
    }

    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, DecryptError>> {
        if let Some(expected) = &self.ssh_stanza
            && !stanzas.iter().any(|stanza| {
                stanza.tag == expected.tag && stanza.args.first() == Some(&expected.fingerprint)
            })
        {
            return None;
        }
        if let ProtectedKey::Pem(data) = &self.key
            && !stanzas.iter().any(|stanza| {
                stanza.tag == "ssh-rsa" || (encrypted_pkcs8(data) && stanza.tag == "ssh-ed25519")
            })
        {
            return None;
        }
        match self.unlocked.get_or_init(|| {
            self.unlock().map_err(|error| {
                DecryptError::Io(io::Error::other(format!(
                    "unlock identity {:?}: {error:#}",
                    self.path
                )))
            })
        }) {
            Ok(identities) => identities
                .iter()
                .find_map(|identity| identity.unwrap_stanzas(stanzas)),
            Err(error) => Some(Err(error.clone())),
        }
    }
}

fn pem_decryption(path: PathBuf, data: Zeroizing<Vec<u8>>) -> Result<ProtectedIdentity> {
    let mut public = path.as_os_str().to_os_string();
    public.push(".pub");
    let public = PathBuf::from(public);
    let stanza = configured_file(
        platform::open_read(&public),
        format_args!("SSH public key {public:?}"),
    )?
    .map(|data| {
        ssh_public_line(crate::common::utf8(&data)?.trim())
            .map(|recipient| ssh_stanza(&recipient))
            .with_context(|| format!("parse the SSH public key {public:?}"))
    })
    .transpose()?;
    Ok(ProtectedIdentity::new(
        path,
        ProtectedKey::Pem(data),
        stanza,
    ))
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

fn load_age_identities(file: IdentityFile<TerminalCallbacks>, path: &Path) -> Result<Identities> {
    file.into_identities()
        .with_context(|| format!("load age identities from {path:?}"))
}

fn identity_passphrase(path: &Path) -> Result<age::secrecy::SecretString> {
    TerminalCallbacks
        .request_passphrase(&format!("Enter passphrase for identity {path:?}:"))
        .context("reading an identity passphrase requires an interactive terminal")
}

fn unlock_age_file(path: &Path, data: &[u8]) -> Result<IdentityFile<TerminalCallbacks>> {
    let decryptor = Decryptor::new_buffered(ArmoredReader::new(data))
        .with_context(|| format!("read protected age identity {path:?}"))?;
    anyhow::ensure!(
        decryptor.is_scrypt(),
        "age identity {path:?} must be encrypted with a passphrase"
    );
    let identity = age::scrypt::Identity::new(identity_passphrase(path)?);
    let plaintext = decryptor
        .decrypt(std::iter::once(&identity as &dyn Identity))
        .with_context(|| {
            format!("unlock protected age identity {path:?}. Check the passphrase and key file")
        })?;
    parse_identity(
        path,
        &bounded(plaintext).with_context(|| format!("read unlocked identity {path:?}"))?,
    )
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
    let mut identities = Identities::new();
    let mut protected = Identities::new();
    let mut buffered = false;
    for path in identity_paths()? {
        let data = identity_data(&path)?;
        if crate::crypto::starts_encrypted(&data) {
            buffered = true;
            protected.push(Box::new(ProtectedIdentity::new(
                path,
                ProtectedKey::Age(data),
                None,
            )));
        } else if ssh_identity(&data) {
            buffered = true;
            if protected_pem(&data) {
                protected.push(Box::new(pem_decryption(path, data)?));
                continue;
            }
            match parse_ssh_identity(&path, &data) {
                Ok(identity @ age::ssh::Identity::Unencrypted(_)) => {
                    identities.push(Box::new(identity))
                }
                Ok(age::ssh::Identity::Encrypted(key)) => {
                    let public = ssh_public(&path, age::ssh::Identity::Encrypted(key.clone()))?;
                    protected.push(Box::new(ProtectedIdentity::new(
                        path,
                        ProtectedKey::Ssh(key),
                        Some(ssh_stanza(&public)),
                    )));
                }
                Ok(age::ssh::Identity::Unsupported(kind)) => {
                    let error = anyhow!(
                        "unsupported SSH identity {path:?} ({kind:?}). Use an RSA or Ed25519 private key"
                    );
                    protected.push(Box::new(ProtectedIdentity::new(
                        path,
                        ProtectedKey::Invalid(error),
                        None,
                    )));
                }
                Err(error) => protected.push(Box::new(ProtectedIdentity::new(
                    path,
                    ProtectedKey::Invalid(error),
                    None,
                ))),
            }
        } else {
            identities.extend(load_age_identities(parse_identity(&path, &data)?, &path)?);
        }
    }
    // Try available identities before requesting a passphrase.
    identities.extend(protected);
    anyhow::ensure!(
        !identities.is_empty(),
        "configured identity files contain no private identities. Run `sec identity --all` to find the files and check their contents locally"
    );
    Ok(Decryption {
        identities,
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

fn configured_public_recipients() -> Result<Option<Vec<String>>> {
    let mut values = Vec::new();
    if let Ok(value) = env::var("SEC_RECIPIENT")
        && !value.is_empty()
    {
        read_recipients(&value, &mut values).context("parse SEC_RECIPIENT")?;
        return nonempty(values).map(Some).context("check SEC_RECIPIENT");
    }
    if let Some(config) = config_dir() {
        let path = config.join("recipient");
        if let Some(value) = configured_file(
            platform::open_read(&path),
            format_args!("recipient file {path:?}"),
        )? {
            read_recipient_data(&value, &mut values)
                .with_context(|| format!("parse recipient file {path:?}"))?;
            return nonempty(values)
                .map(Some)
                .with_context(|| format!("check recipient file {path:?}"));
        }
    }
    Ok(None)
}

fn identity_public_recipients(path: &Path, data: &[u8]) -> Result<Vec<String>> {
    if ssh_identity(data) {
        let identity = if protected_pem(data) {
            crate::ssh::encrypted_pem_identity(data, identity_passphrase(path)?)
                .with_context(|| format!("unlock SSH identity {path:?}"))?
        } else {
            parse_ssh_identity(path, data)?
        };
        return Ok(vec![ssh_public(path, identity)?.to_string()]);
    }
    let file = if crate::crypto::starts_encrypted(data) {
        unlock_age_file(path, data)?
    } else {
        parse_identity(path, data)?
    };
    let mut output = Vec::new();
    file
        .write_recipients_file(&mut output)
        .map_err(|_| anyhow!("cannot derive public recipients from identity {path:?}. Set SEC_RECIPIENT to the corresponding public recipient if you already have it"))?;
    let mut values = Vec::new();
    read_recipient_data(&output, &mut values)
        .with_context(|| format!("parse public recipients derived from {path:?}"))?;
    nonempty(values).with_context(|| format!("check public recipients derived from {path:?}"))
}

pub fn public_recipients() -> Result<Vec<String>> {
    if let Some(values) = configured_public_recipients()? {
        return Ok(values);
    }
    let path = identity_paths()?.remove(0);
    identity_public_recipients(&path, &identity_data(&path)?)
}

pub fn self_encryption() -> Result<Encryption> {
    if let Some(values) = configured_public_recipients()? {
        return Encryption::from_recipients(&values);
    }
    let path = identity_paths()?.remove(0);
    let data = identity_data(&path)?;
    if crate::crypto::starts_encrypted(&data) {
        let recipients = unlock_age_file(&path, &data)?
            .to_recipients()
            .with_context(|| format!("derive encryption recipients from {path:?}"))?;
        return Ok(Encryption {
            recipients,
            buffered: true,
        });
    }
    Encryption::from_recipients(&identity_public_recipients(&path, &data)?)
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
    if ssh_recipient(value) {
        return Ok(Box::new(ssh_public_line(value)?));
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

fn ssh_recipient(value: &str) -> bool {
    matches!(
        value.split_ascii_whitespace().next(),
        Some("ssh-ed25519" | "ssh-rsa")
    )
}

#[allow(deprecated)] // Existing SSH public keys remain supported.
fn ssh_public_line(value: &str) -> Result<age::ssh::Recipient> {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    };
    let mut fields = value.split_ascii_whitespace();
    let kind = fields
        .next()
        .filter(|kind| matches!(*kind, "ssh-rsa" | "ssh-ed25519"))
        .context("expected an ssh-rsa or ssh-ed25519 public key")?;
    let encoded = fields
        .next()
        .context("missing SSH public key data. Use the complete public key line")?;
    let decoded = STANDARD
        .decode(encoded)
        .context("invalid SSH public key Base64")?;
    if kind == "ssh-ed25519" {
        anyhow::ensure!(decoded.len() == 51, "invalid ssh-ed25519 public key length");
    }
    format!("{kind} {}", STANDARD_NO_PAD.encode(decoded))
        .parse::<age::ssh::Recipient>()
        .map_err(|error| {
            anyhow!(
                "invalid {kind} public key ({error:?}). Supply the complete OpenSSH public key line"
            )
        })
}

pub fn validate_recipient(value: &str) -> Result<()> {
    if parse_plugin_recipient(value).is_none() {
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

pub fn encryption() -> Result<Encryption> {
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
        Encryption::from_recipients(
            &nonempty(values).context("check SEC_RECIPIENTS and SEC_RECIPIENTS_FILE")?,
        )
    } else {
        self_encryption().context("select a default encryption recipient. For explicit recipients, set SEC_RECIPIENTS_FILE or SEC_RECIPIENTS")
    }
}
