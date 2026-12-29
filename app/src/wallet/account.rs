use std::fmt;
use std::sync::OnceLock;

use bip39::{Language, Mnemonic};
use libsecp256k1::curve::ECMultGenContext;
use libsecp256k1::{Message, PublicKey, SecretKey};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sys::Account;
use zeroize::Zeroizing;

const SECRET_BYTES: usize = 32;
const RANDOM_ATTEMPTS: usize = 8;
const ENGLISH: Language = Language::English;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum AccountKind {
    PrivateKey,
    Mnemonic,
    Password,
    Random,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct PublicIdentity {
    pub address: String,
    pub public_key: String,
}

pub(super) struct ImportedAccount {
    pub kind: AccountKind,
    pub address: String,
    pub public_key: String,
    pub password_looks_like_mnemonic: bool,
    secret: Zeroizing<[u8; SECRET_BYTES]>,
}

impl ImportedAccount {
    pub(super) fn secret(&self) -> &[u8; SECRET_BYTES] {
        &self.secret
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AccountError {
    InvalidPrivateKey,
    InvalidMnemonicChecksum,
    PasswordTooShort,
    UnsupportedPasswordCharacters,
    RandomUnavailable,
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPrivateKey => "Invalid private key",
            Self::InvalidMnemonicChecksum => "Invalid mnemonic checksum",
            Self::PasswordTooShort => "The import password must contain at least six characters",
            Self::UnsupportedPasswordCharacters => {
                "The import password contains unsupported characters"
            }
            Self::RandomUnavailable => "Operating system randomness is unavailable",
        })
    }
}

impl std::error::Error for AccountError {}

/// Derive the public identity across MoneyNex's full valid secp256k1 scalar range.
fn signing_context() -> &'static ECMultGenContext {
    static CONTEXT: OnceLock<Box<ECMultGenContext>> = OnceLock::new();
    CONTEXT.get_or_init(ECMultGenContext::new_boxed)
}

pub(super) fn public_identity(secret: &[u8; SECRET_BYTES]) -> Result<PublicIdentity, AccountError> {
    let mut key = SecretKey::parse(secret).map_err(|_| AccountError::InvalidPrivateKey)?;
    let public_key =
        PublicKey::from_secret_key_with_context(&key, signing_context()).serialize_compressed();
    key.clear();
    let address = Account::get_address_by_public_key(public_key);
    Ok(PublicIdentity {
        address: Account::to_readable(&address),
        public_key: hex::encode(public_key),
    })
}

/// Sign a protocol-provided transaction digest with a previously validated
/// wallet scalar. Legacy sys::Account construction has a narrower input
/// policy; the transaction verifier uses the full secp256k1 key range.
pub(super) fn sign_transaction_digest(
    secret: &[u8; SECRET_BYTES],
    digest: &field::Hash,
    address: &field::Address,
) -> Result<field::Sign, AccountError> {
    let mut key = SecretKey::parse(secret).map_err(|_| AccountError::InvalidPrivateKey)?;
    let context = signing_context();
    let public_key = PublicKey::from_secret_key_with_context(&key, context).serialize_compressed();
    if field::Address::from(Account::get_address_by_public_key(public_key)) != *address {
        key.clear();
        return Err(AccountError::InvalidPrivateKey);
    }
    let (signature, _) =
        libsecp256k1::sign_with_context(&Message::parse(digest.as_array()), &key, context);
    key.clear();
    Ok(field::Sign {
        publickey: field::Fixed::from(public_key),
        signature: field::Fixed::from(signature.serialize()),
    })
}

pub(super) fn parse_import(input: &Zeroizing<String>) -> Result<ImportedAccount, AccountError> {
    let hex = Zeroizing::new(
        input
            .chars()
            .filter(|&ch| !js_whitespace(ch))
            .collect::<String>(),
    );
    let raw_key = hex
        .strip_prefix("0x")
        .or_else(|| hex.strip_prefix("0X"))
        .unwrap_or(&hex);
    let mut secret = Zeroizing::new([0; SECRET_BYTES]);
    if raw_key.len() == SECRET_BYTES * 2 && raw_key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        hex::decode_to_slice(raw_key, &mut *secret).map_err(|_| AccountError::InvalidPrivateKey)?;
        return make_account(secret, AccountKind::PrivateKey, false);
    }

    let words = Zeroizing::new(
        input
            .split(js_whitespace)
            .filter(|word| !word.is_empty())
            .map(str::to_lowercase)
            .collect::<Vec<_>>(),
    );
    let english_words = words
        .iter()
        .filter(|word| ENGLISH.find_word(word).is_some())
        .count();
    if matches!(words.len(), 12 | 15 | 18 | 21 | 24) && english_words == words.len() {
        let phrase = Zeroizing::new(words.join(" "));
        let mnemonic = Mnemonic::parse_in_normalized(ENGLISH, &phrase)
            .map_err(|_| AccountError::InvalidMnemonicChecksum)?;
        let seed = Zeroizing::new(mnemonic.to_seed_normalized(""));
        secret.copy_from_slice(&seed[..SECRET_BYTES]);
        return make_account(secret, AccountKind::Mnemonic, false);
    }

    let password = input.trim_matches(js_whitespace);
    if !password.chars().all(password_character) {
        return Err(AccountError::UnsupportedPasswordCharacters);
    }
    if password.encode_utf16().count() < 6 {
        return Err(AccountError::PasswordTooShort);
    }
    let password_looks_like_mnemonic =
        (11..=25).contains(&words.len()) && english_words >= words.len() - words.len() / 4;
    let mut digest = Sha256::new();
    digest.update(password.as_bytes());
    // Finalize directly into the wrapper that will be owned by the account.
    digest.finalize_into((&mut *secret).into());
    make_account(secret, AccountKind::Password, password_looks_like_mnemonic)
}

pub(super) fn generate_account() -> Result<ImportedAccount, AccountError> {
    generate_account_with(|bytes| {
        getrandom::fill(bytes).map_err(|_| AccountError::RandomUnavailable)
    })
}

fn generate_account_with(
    mut fill: impl FnMut(&mut [u8; SECRET_BYTES]) -> Result<(), AccountError>,
) -> Result<ImportedAccount, AccountError> {
    for _ in 0..RANDOM_ATTEMPTS {
        let mut secret = Zeroizing::new([0; SECRET_BYTES]);
        fill(&mut secret)?;
        match make_account(secret, AccountKind::Random, false) {
            Err(AccountError::InvalidPrivateKey) => {}
            other => return other,
        }
    }
    Err(AccountError::RandomUnavailable)
}

fn make_account(
    secret: Zeroizing<[u8; SECRET_BYTES]>,
    kind: AccountKind,
    password_looks_like_mnemonic: bool,
) -> Result<ImportedAccount, AccountError> {
    let PublicIdentity {
        address,
        public_key,
    } = public_identity(&secret)?;
    Ok(ImportedAccount {
        kind,
        address,
        public_key,
        password_looks_like_mnemonic,
        secret,
    })
}

// ECMAScript WhiteSpace and LineTerminator (the set used by both trim and \s).
fn js_whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\u{0009}'..='\u{000d}' | ' ' | '\u{00a0}' | '\u{1680}' |
        '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' |
        '\u{205f}' | '\u{3000}' | '\u{feff}'
    )
}

fn password_character(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || js_whitespace(ch) || "~!@#$%^&*_+-=,.:;".contains(ch)
}

#[cfg(test)]
mod tests;
