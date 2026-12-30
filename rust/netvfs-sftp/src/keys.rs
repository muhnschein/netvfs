// SPDX-License-Identifier: LGPL-2.1-or-later
//! SSH key tools: generate an Ed25519 key, import Ed25519 and ECDSA keys from OpenSSH (bcrypt-encrypted or not),
//! PKCS#8 (PBES2-encrypted or not) and SEC1 files, describe a stored key.
//! RSA, DSA, security keys, certificates, `PuTTY` files and PEM files with legacy (MD5) encryption are refused, by
//! armour where it names them, else right after decoding; no private-key operation runs on a refused key. So is a
//! key whose passphrase protection would take minutes (or more memory than a phone has) to open, before the
//! passphrase is asked for.

use data_encoding::{BASE64, BASE64_MIME};
use netvfs_vfs::{ErrorName, Status};
use pkcs8::der::asn1::OctetStringRef;
use pkcs8::der::{Decode, Reader, SliceReader};
use pkcs8::pkcs5::{EncryptionScheme, pbes2};
use russh::keys::ssh_key::{Kdf, LineEnding};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey};
use zeroize::Zeroizing;

/// Comment of the public line.
pub const PUBLIC_KEY_COMMENT: &str = "sailfish-backup";
/// Prefix of a key stored as the account secret.
pub const KEY_SECRET_PREFIX: &[u8] = b"netvfs-key-v1:";
/// Larger key files are not keys (a 16384-bit RSA key in PEM is about 12 KiB).
pub const MAX_KEY_FILE: usize = 64 * 1024;

const OPENSSH_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PKCS8_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PKCS8_ENCRYPTED_BEGIN: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
const SEC1_BEGIN: &str = "-----BEGIN EC PRIVATE KEY-----";
const RSA_BEGIN: &str = "-----BEGIN RSA PRIVATE KEY-----";
const PUBLIC_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const SSH2_PUBLIC_BEGIN: &str = "---- BEGIN SSH2 PUBLIC KEY ----";
const DSA_BEGIN: &str = "-----BEGIN DSA PRIVATE KEY-----";
const DSA_OID: &str = "1.2.840.10040.4.1";

/// Most bcrypt rounds of an encrypted OpenSSH key (`ssh-keygen -a`; 24
/// unless asked for more).
pub const MAX_BCRYPT_ROUNDS: u32 = 1024;
/// Most PBKDF2 iterations of an encrypted PKCS#8 key (openssl: 2048).
pub const MAX_PBKDF2_ITERATIONS: u32 = 1_000_000;
/// Most memory of scrypt for an encrypted PKCS#8 key, 128 · r · N bytes
/// (openssl: 16 MiB).
pub const MAX_SCRYPT_MEMORY: u64 = 64 * 1024 * 1024;
/// Most scrypt parallelism p (openssl: 1); each multiplies the time.
pub const MAX_SCRYPT_PARALLELISM: u16 = 4;
/// Detail of the `Unsupported` refusal of a key over these caps.
pub const TOO_COSTLY_DETAIL: &str = "too costly";
/// Detail of the refusal of a public key or certificate file.
pub const PUBLIC_KEY_DETAIL: &str = "public key";
/// Detail of the refusal of a `PuTTY` key file.
pub const PUTTY_KEY_DETAIL: &str = "putty key";
/// Detail of the refusal of a file that is no key.
pub const NOT_A_KEY_DETAIL: &str = "not a key";

/// `SshKeyMaterial`: the private key unencrypted in OpenSSH format, its
/// algorithm, the public line and the fingerprint.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyMaterial {
    /// Unencrypted, OpenSSH format; wiped when this goes.
    pub private_key: Zeroizing<Vec<u8>>,
    /// `ssh-ed25519`, `ecdsa-sha2-nistp256`, ...
    pub algorithm: String,
    /// `<algorithm> <base64> sailfish-backup`.
    pub public_line: String,
    /// `SHA256:` and unpadded base64, as `ssh-keygen -lf` prints it.
    pub fingerprint: String,
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyMaterial")
            .field("algorithm", &self.algorithm)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

fn not_a_key() -> Status {
    Status::unsupported("The file is not a private key in OpenSSH or PEM format")
        .with_detail(NOT_A_KEY_DETAIL)
}

fn public_key_refused() -> Status {
    Status::unsupported("This is a public key; choose the private key file").with_detail(PUBLIC_KEY_DETAIL)
}

fn putty_key_refused() -> Status {
    Status::unsupported("PuTTY keys are not supported; export the key in OpenSSH format")
        .with_detail(PUTTY_KEY_DETAIL)
}

fn unusable() -> Status {
    Status::unsupported("The file is not a key this app can use (Ed25519 or ECDSA in OpenSSH or PEM format)")
}

fn rsa_refused() -> Status {
    Status::unsupported("RSA keys are not supported; generate a new key, or use an Ed25519 or ECDSA key")
}

fn dsa_refused() -> Status {
    Status::unsupported("DSA keys are not supported; generate a new key, or use an Ed25519 or ECDSA key")
}

fn legacy_encryption_refused() -> Status {
    Status::unsupported("Keys encrypted in the legacy PEM format are not supported; generate a new key")
}

fn encryption_refused() -> Status {
    Status::unsupported(
        "The key's encryption is not supported; re-encrypt it with ssh-keygen -p, or generate a new key",
    )
}

fn security_key_refused() -> Status {
    Status::unsupported("Security-key (FIDO) keys are not supported")
}

fn certificate_refused() -> Status {
    Status::unsupported("SSH certificates are not supported; choose a private key file")
        .with_detail(PUBLIC_KEY_DETAIL)
}

fn type_refused(key_type: &str) -> Status {
    Status::unsupported(format!(
        "Key type {key_type} is not supported; generate a new key, or use an Ed25519 or ECDSA key"
    ))
}

fn too_costly() -> Status {
    Status::unsupported(
        "Opening this key would take too long; protect it with fewer rounds, or generate a new key",
    )
    .with_detail(TOO_COSTLY_DETAIL)
}

fn check_bcrypt_cost(kdf: &Kdf) -> Result<(), Status> {
    match kdf {
        Kdf::Bcrypt { rounds, .. } if *rounds > MAX_BCRYPT_ROUNDS => Err(too_costly()),
        Kdf::None | Kdf::Bcrypt { .. } => Ok(()),
        _ => Err(unusable()),
    }
}

fn pkcs8_encrypted_der(text: &str) -> Result<Vec<u8>, Status> {
    let body: String = text
        .lines()
        .skip_while(|l| *l != PKCS8_ENCRYPTED_BEGIN)
        .skip(1)
        .take_while(|l| !l.starts_with("-----END "))
        .collect();
    BASE64_MIME.decode(body.as_bytes()).map_err(|_not_base64| unusable())
}

fn is_encrypted_key_info(der: &[u8]) -> bool {
    let Ok(mut reader) = SliceReader::new(der) else {
        return false;
    };
    let read = reader.sequence(|r| {
        pkcs8::AlgorithmIdentifierRef::decode(r)?;
        <&OctetStringRef>::decode(r).map(drop)
    });
    read.is_ok() && reader.finish().is_ok()
}

fn check_pkcs8_cost(der: &[u8]) -> Result<(), Status> {
    let info = pkcs8::EncryptedPrivateKeyInfoRef::from_der(der)
        .map_err(|_unreadable| if is_encrypted_key_info(der) { encryption_refused() } else { unusable() })?;
    let EncryptionScheme::Pbes2(parameters) = info.encryption_algorithm else {
        return Err(encryption_refused());
    };
    let within = match parameters.kdf {
        pbes2::Kdf::Pbkdf2(p) => p.iteration_count <= MAX_PBKDF2_ITERATIONS,
        pbes2::Kdf::Scrypt(p) => {
            let memory = 128u64.saturating_mul(u64::from(p.block_size)).saturating_mul(p.cost_parameter);
            memory <= MAX_SCRYPT_MEMORY && p.parallelization <= MAX_SCRYPT_PARALLELISM
        }
        _ => false,
    };
    if within { Ok(()) } else { Err(too_costly()) }
}

fn passphrase_needed() -> Status {
    Status::new(ErrorName::AuthFailed, "The key is protected by a passphrase")
}

fn wrong_passphrase() -> Status {
    Status::new(ErrorName::AuthFailed, "The passphrase is not correct")
}

/// Only Ed25519 and ECDSA on the NIST curves.
///
/// # Errors
/// `Unsupported`, naming what is refused.
pub fn check_algorithm(algorithm: &Algorithm) -> Result<(), Status> {
    match algorithm {
        Algorithm::Ed25519
        | Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 | EcdsaCurve::NistP384 | EcdsaCurve::NistP521 } => {
            Ok(())
        }
        Algorithm::Rsa { .. } => Err(rsa_refused()),
        Algorithm::Dsa => Err(dsa_refused()),
        Algorithm::SkEcdsaSha2NistP256 | Algorithm::SkEd25519 => Err(security_key_refused()),
        other => Err(type_refused(other.as_str())),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Armour {
    OpenSsh,
    Pkcs8,
    Pkcs8Encrypted,
    Sec1,
}

fn armour(text: &str) -> Result<Armour, Status> {
    let trimmed = text.trim_start();
    if trimmed.starts_with("PuTTY-User-Key-File-") {
        return Err(putty_key_refused());
    }
    if trimmed.starts_with(SSH2_PUBLIC_BEGIN) {
        return Err(public_key_refused());
    }
    let Some(begin) = text.lines().map(str::trim).find(|l| l.starts_with("-----BEGIN ")) else {
        return Err(public_line_refusal(trimmed).unwrap_or_else(not_a_key));
    };
    match begin {
        OPENSSH_BEGIN => Ok(Armour::OpenSsh),
        RSA_BEGIN => Err(rsa_refused()),
        DSA_BEGIN => Err(dsa_refused()),
        _ if text.lines().any(|l| l.trim() == "Proc-Type: 4,ENCRYPTED") => Err(legacy_encryption_refused()),
        PKCS8_BEGIN => Ok(Armour::Pkcs8),
        PKCS8_ENCRYPTED_BEGIN => Ok(Armour::Pkcs8Encrypted),
        SEC1_BEGIN => Ok(Armour::Sec1),
        PUBLIC_BEGIN => Err(public_key_refused()),
        _ => Err(not_a_key()),
    }
}

fn public_line_refusal(text: &str) -> Option<Status> {
    let mut fields = text.split_ascii_whitespace();
    let key_type = fields.next()?;
    if !fields.next()?.starts_with("AAAA") {
        return None;
    }
    if key_type.ends_with("-cert-v01@openssh.com") {
        return Some(certificate_refused());
    }
    Some(public_key_refused())
}

/// The private key in `file`, decrypted with `passphrase` if encrypted.
///
/// # Errors
/// `Unsupported` for refused files and keys; `AuthFailed` for a missing or wrong passphrase.
pub fn read_private_key(file: &[u8], passphrase: &[u8]) -> Result<PrivateKey, Status> {
    if file.len() > MAX_KEY_FILE {
        return Err(not_a_key());
    }
    let text = std::str::from_utf8(file).map_err(|_not_text| not_a_key())?.trim();
    let key = match armour(text)? {
        Armour::OpenSsh => {
            let key = PrivateKey::from_openssh(text).map_err(|_undecodable| unusable())?;
            check_algorithm(&key.algorithm())?;
            if key.is_encrypted() {
                check_bcrypt_cost(key.kdf())?;
                if passphrase.is_empty() {
                    return Err(passphrase_needed());
                }
                key.decrypt(passphrase).map_err(|e| match e {
                    russh::keys::ssh_key::Error::Crypto => wrong_passphrase(),
                    _ => unusable(),
                })?
            } else {
                key
            }
        }
        Armour::Pkcs8Encrypted => {
            let der = pkcs8_encrypted_der(text)?;
            check_pkcs8_cost(&der)?;
            if passphrase.is_empty() {
                return Err(passphrase_needed());
            }
            russh::keys::pkcs8::decode_pkcs8(&der, Some(passphrase)).map_err(|e| match e {
                russh::keys::Error::Pkcs8(pkcs8::Error::EncryptedPrivateKey(
                    pkcs8::pkcs5::Error::UnsupportedAlgorithm { .. },
                )) => encryption_refused(),
                russh::keys::Error::Pkcs8(_) => wrong_passphrase(),
                other => decoding_failure(&other),
            })?
        }
        Armour::Pkcs8 | Armour::Sec1 => {
            russh::keys::decode_secret_key(text, None).map_err(|e| decoding_failure(&e))?
        }
    };
    check_algorithm(&key.algorithm())?;
    Ok(key)
}

fn decoding_failure(e: &russh::keys::Error) -> Status {
    match e {
        russh::keys::Error::UnknownAlgorithm(oid) if oid.to_string() == DSA_OID => dsa_refused(),
        russh::keys::Error::UnknownAlgorithm(oid) => type_refused(&oid.to_string()),
        _ => unusable(),
    }
}

/// The material of an accepted, decrypted key.
///
/// # Errors
/// `Internal` when the key cannot be written out (not for keys this module read or made).
pub fn material(key: &PrivateKey) -> Result<KeyMaterial, Status> {
    let mut plain = key.clone();
    plain.set_comment("");
    let private_key =
        plain.to_openssh(LineEnding::LF).map_err(|_e| Status::internal("Cannot export the private key"))?;
    let public = key.public_key();
    let blob = public.to_bytes().map_err(|_e| Status::internal("Cannot export the public key"))?;
    let algorithm = public.algorithm().as_str().to_owned();
    Ok(KeyMaterial {
        private_key: Zeroizing::new(private_key.as_bytes().to_vec()),
        public_line: format!("{algorithm} {} {PUBLIC_KEY_COMMENT}", BASE64.encode(&blob)),
        fingerprint: fingerprint(public),
        algorithm,
    })
}

/// `SHA256:` and unpadded base64, as `ssh-keygen -lf` prints it.
#[must_use]
pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// A new Ed25519 key.
///
/// # Errors
/// `Internal` when the system has no randomness to give.
pub fn generate() -> Result<KeyMaterial, Status> {
    let key = PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519)
        .map_err(|_e| Status::internal("Key generation failed"))?;
    material(&key)
}

/// Imports a private key file.
///
/// # Errors
/// As [`read_private_key`].
pub fn import(file: &[u8], passphrase: &[u8]) -> Result<KeyMaterial, Status> {
    material(&read_private_key(file, passphrase)?)
}

/// The material of a stored (unencrypted) key.
///
/// # Errors
/// As [`read_private_key`] without a passphrase.
pub fn describe(private_key: &[u8]) -> Result<KeyMaterial, Status> {
    import(private_key, b"")
}

/// Whether `secret` is a key secret (`netvfs-key-v1:`), valid or not.
#[must_use]
pub fn is_key_secret(secret: &[u8]) -> bool {
    secret.starts_with(KEY_SECRET_PREFIX)
}

/// The private key of a key secret: canonical, padded base64 of at least
/// one byte after the prefix; `None` otherwise.
#[must_use]
pub fn decode_key_secret(secret: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let encoded = secret.strip_prefix(KEY_SECRET_PREFIX)?;
    let decoded = Zeroizing::new(BASE64.decode(encoded).ok()?);
    if decoded.is_empty() {
        return None;
    }
    Some(decoded)
}

/// The key secret of `private_key`.
#[must_use]
pub fn encode_key_secret(private_key: &[u8]) -> Zeroizing<Vec<u8>> {
    let length = KEY_SECRET_PREFIX.len().saturating_add(BASE64.encode_len(private_key.len()));
    let mut secret = Zeroizing::new(vec![0; length]);
    let (prefix, encoded) = secret.split_at_mut(KEY_SECRET_PREFIX.len());
    prefix.copy_from_slice(KEY_SECRET_PREFIX);
    BASE64.encode_mut(private_key, encoded);
    secret
}

#[cfg(test)]
mod tests;
