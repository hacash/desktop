mod account;
pub(crate) mod commands;
mod prompt;
pub(crate) mod tx;
mod vault;

pub(crate) use prompt::{child_main, ARGUMENT};

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
// Several P2 codes are introduced ahead of their emitting modules; the allow
// is removed once the whole pipeline lands (T11).
#[allow(dead_code)]
pub(crate) enum Error {
    Cancelled,
    Locked,
    Busy,
    ExpiredPreview,
    VaultInUse,
    DestinationExists,
    AuthenticationFailed,
    InvalidFile,
    UnsupportedFormat,
    InvalidAccount,
    InvalidLabel,
    InvalidPassword,
    InvalidMnemonicChecksum,
    PasswordTooShort,
    UnsupportedPasswordCharacters,
    DuplicateAccount,
    TooManyAccounts,
    RandomUnavailable,
    NativeUnavailable,
    NotFound,
    Stale,
    Forbidden,
    IoFailed,
    DurabilityUnknown,
    // P2 transaction pipeline error codes (WALLET-P2-PLAN.md §7.2).
    ChainMismatch,
    TxFormat,
    UnsupportedAction,
    TxTooLarge,
    TxNotSigned,
    TxExpired,
    DraftConflict,
    DraftNotFound,
    DuplicateDraft,
    UnsignedMismatch,
    DuplicateSignature,
    MissingSignature,
    NonSignerAccount,
    InsufficientBalance,
    FeeChanged,
    SourceUnavailable,
    ResultUnknown,
    HandoffConflict,
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "wallet operation failed: {self:?}")
    }
}

impl std::error::Error for Error {}

impl From<account::AccountError> for Error {
    fn from(error: account::AccountError) -> Self {
        use account::AccountError;
        match error {
            AccountError::InvalidPrivateKey => Self::InvalidAccount,
            AccountError::InvalidMnemonicChecksum => Self::InvalidMnemonicChecksum,
            AccountError::PasswordTooShort => Self::PasswordTooShort,
            AccountError::UnsupportedPasswordCharacters => Self::UnsupportedPasswordCharacters,
            AccountError::RandomUnavailable => Self::RandomUnavailable,
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Serialize)]
pub(crate) struct PublicAccount {
    id: String,
    address: String,
    label: String,
    kind: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WalletSnapshot {
    status: &'static str,
    accounts: Vec<PublicAccount>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_revision: Option<String>,
}
