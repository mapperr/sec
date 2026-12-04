use std::{
    cell::Cell,
    collections::HashSet,
    io::{self, BufRead, BufReader, Cursor, ErrorKind, Read, Write},
};

use age::{
    DecryptError, Decryptor, EncryptError, Encryptor, Identity, Recipient,
    armor::{ArmoredReader, ArmoredWriter, Format},
};
use age_core::format::{FileKey, Stanza};
use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

use crate::config::{Decryption, Encryption, Identities};

const ARMOR: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----\n";
const BINARY: &[u8] = b"age-encryption.org/v1\n";
const ALREADY_ENCRYPTED: &str = "input is already age-encrypted. Provide the original plaintext to encrypt, or use `sec d` to decrypt";
const CLASSIC_STANZAS: &[&str] = &[
    "X25519",
    "ssh-rsa",
    "ssh-ed25519",
    "p256tag",
    "p256tagv2",
    "piv-p256",
    "tpm-ecc",
    "tlock",
    "ledger-k256",
    "gpg-v1",
    "resign-pkesk-v1",
];

pub fn starts_encrypted(prefix: &[u8]) -> bool {
    prefix.starts_with(ARMOR)
        || prefix.starts_with(BINARY)
        || prefix.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----\r\n")
}

fn warn_classic(classic: bool) {
    if classic && crate::common::var("SEC_NO_WARNINGS").is_none() {
        let _ = writeln!(
            io::stderr(),
            "sec: warning: this file uses classic age recipients and could be decrypted by a future quantum computer"
        );
    }
}

struct ObservedRecipient<'a> {
    recipient: &'a dyn Recipient,
    classic: &'a Cell<bool>,
}

impl Recipient for ObservedRecipient<'_> {
    fn wrap_file_key(&self, key: &FileKey) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError> {
        let (stanzas, labels) = self.recipient.wrap_file_key(key)?;
        if stanzas
            .iter()
            .any(|stanza| CLASSIC_STANZAS.contains(&stanza.tag.as_str()))
        {
            self.classic.set(true);
        }
        Ok((stanzas, labels))
    }
}

fn encrypt_payload(
    mut input: impl Read,
    output: impl Write,
    recipients: &[Box<dyn Recipient + Send>],
    armor: bool,
) -> Result<bool> {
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
    let classic = Cell::new(false);
    let observed: Vec<_> = recipients
        .iter()
        .map(|recipient| ObservedRecipient {
            recipient: recipient.as_ref(),
            classic: &classic,
        })
        .collect();
    let encryptor =
        Encryptor::with_recipients(observed.iter().map(|recipient| recipient as &dyn Recipient))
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
    Ok(classic.get())
}

fn decrypt_payload(
    input: impl BufRead,
    identities: &[Box<dyn Identity + Send + Sync>],
) -> Result<(impl Read, bool)> {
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
    let classic = CLASSIC_STANZAS
        .iter()
        .any(|tag| decryptor.has_recipient_stanza_tag(tag) == Some(true));
    let plaintext = decryptor.decrypt(identities.iter().map(|identity| identity.as_ref() as &dyn Identity))
        .map_err(|error| {
            let message = match error {
                DecryptError::NoMatchingKeys => "no configured identity matches the ciphertext. Run `sec identity --all` and set SEC_IDENTITY to the matching private key file",
                DecryptError::InvalidMac => "verify age header integrity. Restore a verified copy of the ciphertext",
                _ => "unlock the age payload with the configured identities",
            };
            anyhow::Error::new(error).context(message)
        })?;
    Ok((plaintext, classic))
}

pub fn decrypt_data(cipher: &[u8], maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
    let (plaintext, classic) =
        decrypt_bounded(cipher, &crate::config::decryption()?.identities, maximum)?;
    warn_classic(classic);
    Ok(plaintext)
}

fn decrypt_bounded(
    cipher: &[u8],
    identities: &Identities,
    maximum: usize,
) -> Result<(Zeroizing<Vec<u8>>, bool)> {
    let (plaintext, classic) = decrypt_payload(cipher, identities)?;
    let mut result = Zeroizing::new(Vec::new());
    plaintext
        .take(maximum as u64 + 1)
        .read_to_end(&mut result)
        .context("read decrypted age payload. If integrity verification failed, restore a verified copy of the ciphertext")?;
    anyhow::ensure!(
        result.len() <= maximum,
        "decrypted secret exceeds the limit of {maximum} bytes for this operation"
    );
    Ok((result, classic))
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

pub fn encrypt_to(
    input: impl Read,
    mut output: impl Write,
    selection: &Encryption,
    armor: bool,
) -> Result<()> {
    let classic = if selection.buffered {
        let plaintext = Zeroizing::new(
            crate::common::bounded(input, crate::common::SECRET)
                .context("read plaintext for SSH or protected-identity encryption")?,
        );
        let mut encrypted = Vec::new();
        let classic = encrypt_payload(
            plaintext.as_slice(),
            &mut encrypted,
            &selection.recipients,
            armor,
        )?;
        anyhow::ensure!(
            encrypted.len() <= crate::common::CIPHER,
            "ciphertext exceeds the limit of {} bytes",
            crate::common::CIPHER
        );
        output
            .write_all(&encrypted)
            .context("write encrypted output")?;
        output.flush().context("flush encrypted output")?;
        classic
    } else {
        encrypt_payload(input, output, &selection.recipients, armor)?
    };
    warn_classic(classic);
    Ok(())
}

pub fn encrypt_keys(input: &[u8], selection: &Encryption, armor: bool) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    encrypt_to(input, &mut output, selection, armor)?;
    Ok(output)
}

pub fn decrypt_from(
    input: impl Read,
    mut output: impl Write,
    selection: &Decryption,
) -> Result<()> {
    let classic = if selection.buffered {
        let input = crate::common::bounded(input, crate::common::CIPHER)
            .context("read ciphertext for decryption with SSH or protected identities")?;
        let (plaintext, classic) =
            decrypt_bounded(&input, &selection.identities, crate::common::SECRET)?;
        output
            .write_all(&plaintext)
            .context("write decrypted output")?;
        classic
    } else {
        let (mut plaintext, classic) =
            decrypt_payload(BufReader::new(input), &selection.identities)?;
        io::copy(&mut plaintext, &mut output).context("decrypt age payload and write plaintext")?;
        classic
    };
    output.flush().context("flush decrypted output")?;
    warn_classic(classic);
    Ok(())
}
