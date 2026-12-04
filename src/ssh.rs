use age::{
    secrecy::{ExposeSecret, SecretString},
    ssh::Identity,
};
use anyhow::{Context, Result, anyhow, bail};
use cbc::cipher::{BlockCipherDecrypt, BlockModeDecrypt, KeyInit, KeyIvInit, block_padding::Pkcs7};
use md5::{Digest, Md5};
use rsa::{
    PrivateKey,
    pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey, LineEnding},
    pkcs8::{DecodePrivateKey, EncryptedPrivateKeyInfoRef, der::Decode},
};
use ssh_key::private::{Ed25519Keypair, KeypairData};
use zeroize::Zeroizing;

fn rsa_identity(key: &PrivateKey) -> Result<Identity> {
    let pem = key
        .to_pkcs1_pem(LineEnding::LF)
        .context("encode the RSA identity")?;
    Identity::from_buffer(pem.as_bytes(), None).context("import the RSA identity into age")
}

pub fn pkcs8_identity(data: &[u8]) -> Result<Identity> {
    let pem = pem::parse(data).map_err(|_| anyhow!("invalid PKCS#8 private key"))?;
    pkcs8_der(&Zeroizing::new(pem.into_contents()))
}

fn pkcs8_der(data: &[u8]) -> Result<Identity> {
    if let Ok(key) = PrivateKey::from_pkcs8_der(data) {
        return rsa_identity(&key);
    }
    if let Ok(key) = ed25519_dalek::SigningKey::from_pkcs8_der(data) {
        let keypair = Zeroizing::new(key.to_keypair_bytes());
        let pem = Ed25519Keypair::from_bytes(&keypair)
            .and_then(|key| ssh_key::PrivateKey::new(KeypairData::Ed25519(key), ""))
            .and_then(|key| key.to_openssh(ssh_key::LineEnding::LF))
            .map_err(|error| anyhow!("encode the Ed25519 identity as an OpenSSH key: {error}"))?;
        return Identity::from_buffer(pem.as_bytes(), None)
            .context("import the Ed25519 identity into age");
    }
    bail!("invalid or unsupported PKCS#8 identity. Use an RSA or Ed25519 private key")
}

// OpenSSL's legacy PEM encoding derives its key with EVP_BytesToKey and one MD5 iteration.
fn decrypt_pem<C: BlockCipherDecrypt + KeyInit>(
    body: &mut [u8],
    iv: &[u8],
    passphrase: &SecretString,
) -> Result<usize> {
    let salt = iv.get(..8).context("invalid PEM initialization vector")?;
    let mut key = Zeroizing::new(vec![0; C::key_size()]);
    let mut previous = Zeroizing::new([0; 16]);
    for (index, block) in key.chunks_mut(16).enumerate() {
        let mut digest = Md5::new();
        if index != 0 {
            digest.update(previous.as_slice());
        }
        digest.update(passphrase.expose_secret().as_bytes());
        digest.update(salt);
        digest.finalize_into((&mut *previous).into());
        block.copy_from_slice(&previous[..block.len()]);
    }
    cbc::Decryptor::<C>::new_from_slices(&key, iv)
        .map_err(|_| anyhow!("invalid PEM initialization vector"))?
        .decrypt_padded::<Pkcs7>(body)
        .map(|plaintext| plaintext.len())
        .map_err(|_| anyhow!("incorrect passphrase or damaged PEM identity"))
}

pub fn encrypted_pem_identity(data: &[u8], passphrase: SecretString) -> Result<Identity> {
    let pem = pem::parse(data).map_err(|_| anyhow!("invalid encrypted PEM identity"))?;
    if pem.tag() == "ENCRYPTED PRIVATE KEY" {
        let encrypted = EncryptedPrivateKeyInfoRef::from_der(pem.contents())
            .context("read encrypted PKCS#8 identity")?;
        let key = encrypted
            .decrypt(passphrase.expose_secret())
            .context("incorrect passphrase or damaged PKCS#8 identity")?;
        return pkcs8_der(key.as_bytes());
    }
    let (cipher, iv) = pem
        .headers()
        .get("DEK-Info")
        .and_then(|header| header.split_once(','))
        .context("encrypted RSA PEM identity has invalid DEK-Info")?;
    let iv = data_encoding::HEXUPPER_PERMISSIVE
        .decode(iv.as_bytes())
        .context("invalid PEM initialization vector")?;
    let mut body = Zeroizing::new(pem.contents().to_vec());
    let size = match cipher {
        "AES-128-CBC" => decrypt_pem::<aes::Aes128>(&mut body, &iv, &passphrase),
        "AES-192-CBC" => decrypt_pem::<aes::Aes192>(&mut body, &iv, &passphrase),
        "AES-256-CBC" => decrypt_pem::<aes::Aes256>(&mut body, &iv, &passphrase),
        "DES-CBC" => decrypt_pem::<des::Des>(&mut body, &iv, &passphrase),
        "DES-EDE3-CBC" => decrypt_pem::<des::TdesEde3>(&mut body, &iv, &passphrase),
        _ => bail!("unsupported encryption scheme in RSA PEM identity"),
    }?;
    let key = PrivateKey::from_pkcs1_der(&body[..size])
        .map_err(|_| anyhow!("incorrect passphrase or damaged PEM identity"))?;
    rsa_identity(&key)
}
