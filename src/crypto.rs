use std::io::{self, BufRead, BufReader, Cursor, ErrorKind, Read, Write};

use age::{
    DecryptError, Decryptor, Encryptor, Identity, Recipient,
    armor::{ArmoredReader, ArmoredWriter, Format},
};
use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

const ARMOR: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----\n";
const BINARY: &[u8] = b"age-encryption.org/v1\n";
const ALREADY_ENCRYPTED: &str = "input is already age-encrypted. Provide the original plaintext to encrypt, or use `sec d` to decrypt";

fn starts_encrypted(prefix: &[u8]) -> bool {
    prefix.starts_with(ARMOR)
        || prefix.starts_with(BINARY)
        || prefix.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----\r\n")
}

pub fn encrypt(
    mut input: impl Read,
    output: impl Write,
    recipients: &[Box<dyn Recipient + Send>],
    armor: bool,
) -> Result<()> {
    let mut prefix = Zeroizing::new(Vec::new());
    input
        .by_ref()
        .take((ARMOR.len() + 1) as u64)
        .read_to_end(&mut prefix)
        .context("read the start of the plaintext input")?;
    if starts_encrypted(&prefix) {
        bail!("{ALREADY_ENCRYPTED}");
    }
    let format = if armor {
        Format::AsciiArmor
    } else {
        Format::Binary
    };
    let encryptor = Encryptor::with_recipients(
        recipients
            .iter()
            .map(|recipient| recipient.as_ref() as &dyn Recipient),
    )
    .context("prepare age encryption for the configured recipients")?;
    let output = ArmoredWriter::wrap_output(output, format).context("start writing age output")?;
    let mut encrypted = encryptor
        .wrap_output(output)
        .context("write the age header")?;
    io::copy(
        &mut Cursor::new(prefix.as_slice()).chain(input),
        &mut encrypted,
    )
    .context("read plaintext and write encrypted output")?;
    encrypted
        .finish()
        .context("finish encrypting the age payload")?
        .finish()
        .context("finish writing age output")?
        .flush()
        .context("flush encrypted output")?;
    Ok(())
}

fn decrypt_payload(
    input: impl BufRead,
    identities: &[Box<dyn Identity + Send + Sync>],
) -> Result<impl Read> {
    let decryptor = Decryptor::new_buffered(ArmoredReader::new(input)).map_err(|error| {
        let message = match &error {
            DecryptError::InvalidHeader | DecryptError::UnknownFormat =>
                "read age header. Check that the input is an intact binary or ASCII-armored age file",
            DecryptError::Io(cause) if matches!(cause.kind(), ErrorKind::InvalidData | ErrorKind::UnexpectedEof) =>
                "read age header. Check for damaged armor, a truncated file, or plaintext input",
            _ => "read age header",
        };
        anyhow::Error::new(error).context(message)
    })?;
    decryptor.decrypt(identities.iter().map(|identity| identity.as_ref() as &dyn Identity))
        .map_err(|error| {
            let message = match error {
                DecryptError::NoMatchingKeys => "no configured identity matches the ciphertext. Run `sec identity --all` and set SEC_IDENTITY to the matching private key file",
                DecryptError::InvalidMac => "verify age header integrity. Restore a verified copy of the ciphertext",
                _ => "unlock the age payload with the configured identities",
            };
            anyhow::Error::new(error).context(message)
        })
}

pub fn decrypt(
    input: impl Read,
    mut output: impl Write,
    identities: &[Box<dyn Identity + Send + Sync>],
) -> Result<()> {
    let mut plaintext = decrypt_payload(BufReader::new(input), identities)?;
    io::copy(&mut plaintext, &mut output).context("decrypt age payload and write plaintext")?;
    output.flush().context("flush decrypted output")?;
    Ok(())
}

pub fn decrypt_data(cipher: &[u8], maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
    decrypt_bounded(cipher, &crate::config::decryption()?, maximum)
}

fn decrypt_bounded(
    cipher: &[u8],
    selection: &crate::config::Decryption,
    maximum: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let plaintext = match decrypt_payload(cipher, &selection.identities) {
        Err(error)
            if !selection.external_paths.is_empty()
                && matches!(
                    error.downcast_ref::<DecryptError>(),
                    Some(DecryptError::NoMatchingKeys)
                ) =>
        {
            return Ok(Zeroizing::new(external_decrypt(
                cipher.to_vec(),
                &selection.external_paths,
                maximum,
            )?));
        }
        result => result?,
    };
    let mut result = Zeroizing::new(Vec::new());
    plaintext
        .take(maximum as u64 + 1)
        .read_to_end(&mut result)
        .context("read decrypted age payload. If integrity verification failed, restore a verified copy of the ciphertext")?;
    anyhow::ensure!(
        result.len() <= maximum,
        "decrypted secret exceeds the limit of {maximum} bytes for this operation"
    );
    Ok(result)
}

pub fn validate_cipher(bytes: &[u8]) -> Result<()> {
    let decoded = crate::common::bounded(ArmoredReader::new(bytes), crate::common::CIPHER)
        .context("read age ciphertext or ASCII armor")?;
    anyhow::ensure!(
        decoded.starts_with(BINARY),
        "expected binary or ASCII-armored age ciphertext. Check the file format and source"
    );
    let header = &decoded[..decoded.len().min(2 * 1024 * 1024)];
    let end = header.windows(5).position(|seq| seq == b"\n--- ").context(
        "age header is missing its footer. Check whether the file was truncated or damaged",
    )?;
    let footer = header[end + 5..]
        .iter()
        .position(|&byte| byte == b'\n')
        .context("incomplete age header footer. Check whether the file was truncated or damaged")?;
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    anyhow::ensure!(
        header[BINARY.len()..].starts_with(b"-> ")
            && STANDARD_NO_PAD
                .decode(&header[end + 5..end + 5 + footer])
                .map_err(|_| anyhow::anyhow!("age header footer contains invalid Base64"))?
                .len()
                == 32
            && decoded.len() - (end + 6 + footer) >= 32,
        "invalid or incomplete age ciphertext. Restore a verified copy of the encrypted file"
    );
    Decryptor::new_buffered(decoded.as_slice()).context("validate age header")?;
    Ok(())
}

fn external() -> Result<(std::process::Command, tempfile::TempDir)> {
    use crate::common as c;
    use std::{env, process::Command};
    let program = which::which("age").context("this key or identity format requires Go age 1.2.1 or newer. Install a released version and make `age` available on PATH")?;
    let version = c::run(Command::new(&program).arg("--version"), None, 256)
        .context("check the Go age version with `age --version`")?;
    let version = c::utf8(&version)?.trim();
    anyhow::ensure!(
        version != "(devel)",
        "Go age at {program:?} reports (devel). Select a released Go age 1.2.1 or newer on PATH for this key or identity format"
    );
    let digits = version
        .trim_start_matches('v')
        .split('.')
        .map(str::parse::<u32>)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("Go age at {program:?} must report a numeric release with `age --version`. Select Go age 1.2.1 or newer on PATH"))?;
    anyhow::ensure!(
        matches!(digits.as_slice(), [major, minor, patch] if (*major, *minor, *patch) >= (1,2,1)),
        "the selected age executable {program:?} must report Go age 1.2.1 or newer. Check `age --version` and PATH"
    );
    let directory = c::workspace(None)?;
    let mut helpers = vec!["pinentry".to_owned()];
    for name in env::var("SEC_AGE_PLUGINS")
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
    {
        anyhow::ensure!(
            name.bytes().all(|byte| byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || b"+._-".contains(&byte)),
            "invalid plugin name in SEC_AGE_PLUGINS. Use comma-separated plugin names without the age-plugin- prefix"
        );
        helpers.push(format!("age-plugin-{name}"));
    }
    helpers.sort();
    helpers.dedup();
    for helper in helpers {
        let Ok(path) = which::which(&helper) else {
            continue;
        };
        let name = path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("invalid helper executable"))?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&path, directory.path().join(name))
            .with_context(|| format!("prepare age helper {helper:?} in the private workspace"))?;
        #[cfg(windows)]
        std::fs::copy(&path, directory.path().join(name))
            .with_context(|| format!("prepare age helper {helper:?} in the private workspace"))?;
    }
    let mut command = Command::new(program);
    command.env("PATH", directory.path());
    Ok((command, directory))
}

fn external_decrypt(
    input: Vec<u8>,
    paths: &[std::path::PathBuf],
    maximum: usize,
) -> Result<Vec<u8>> {
    let (mut command, _helpers) = external()?;
    command.arg("-d");
    for path in paths {
        command.arg("-i").arg(path);
    }
    crate::common::run(&mut command, Some(input), maximum)
        .context("decrypt with Go age. Check the helper's diagnostics and the identities listed by `sec identity --all`")
}

pub fn encrypt_to(
    mut input: impl Read,
    mut output: impl Write,
    keys: &[String],
    legacy: Option<&std::path::Path>,
    armor: bool,
) -> Result<()> {
    let uses_rsa = keys
        .iter()
        .any(|key| key.split_ascii_whitespace().next() == Some("ssh-rsa"));
    anyhow::ensure!(
        !uses_rsa
            || !keys
                .iter()
                .any(|key| matches!(key.rsplit_once('1'), Some(("age1pq" | "age1tagpq", _)))),
        "age encryption cannot combine post-quantum recipients with ssh-rsa recipients"
    );
    if legacy.is_none() && !uses_rsa {
        let parsed = keys
            .iter()
            .map(|key| crate::config::parse_recipient(key))
            .collect::<Result<Vec<_>>>()?;
        if keys.iter().any(|key| crate::config::ssh_recipient(key)) {
            let plaintext = Zeroizing::new(
                crate::common::bounded(input, crate::common::SECRET)
                    .context("read plaintext for SSH recipient encryption")?,
            );
            let mut encrypted = Vec::new();
            encrypt(plaintext.as_slice(), &mut encrypted, &parsed, armor)?;
            anyhow::ensure!(
                encrypted.len() <= crate::common::CIPHER,
                "SSH ciphertext exceeds the limit of {} bytes",
                crate::common::CIPHER
            );
            return output
                .write_all(&encrypted)
                .context("write encrypted output");
        }
        return encrypt(input, output, &parsed, armor);
    }
    let (mut command, helpers) = external()?;
    if armor {
        command.arg("-a");
    }
    if let Some(identity) = legacy {
        command.args(["-e", "-i"]).arg(identity);
    } else {
        let file = helpers.path().join("recipients");
        crate::common::write_new(&file, (keys.join("\n") + "\n").as_bytes())?;
        command.arg("-R").arg(file);
    }
    let plaintext = crate::common::bounded(&mut input, crate::common::SECRET)
        .context("read plaintext for Go age")?;
    anyhow::ensure!(!starts_encrypted(&plaintext), "{ALREADY_ENCRYPTED}");
    let encrypted = crate::common::run(&mut command, Some(plaintext), crate::common::CIPHER)
        .context("encrypt with Go age. Check the helper's diagnostics and the configured recipients or identity")?;
    output
        .write_all(&encrypted)
        .context("write encrypted output")?;
    Ok(())
}

pub fn encrypt_keys(
    input: &[u8],
    keys: &[String],
    legacy: Option<&std::path::Path>,
    armor: bool,
) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    encrypt_to(input, &mut output, keys, legacy, armor)?;
    Ok(output)
}

pub fn decrypt_from(
    input: impl Read,
    mut output: impl Write,
    selection: &crate::config::Decryption,
) -> Result<()> {
    if selection.buffered {
        let input = crate::common::bounded(input, crate::common::CIPHER)
            .context("read ciphertext for decryption with compatibility identities")?;
        let plaintext = decrypt_bounded(&input, selection, crate::common::SECRET)?;
        output
            .write_all(&plaintext)
            .context("write decrypted output")?;
        return Ok(());
    }
    decrypt(input, output, &selection.identities)
}
