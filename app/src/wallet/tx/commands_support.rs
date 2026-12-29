//! Command-layer helpers for the P2 watch transaction commands
//! (WALLET-P2-PLAN.md §7.2 `main` row; task T04 second half).
//!
//! This is the only transaction module allowed to touch the host clock, the
//! random source, the filesystem beyond the journal, or Tauri: the pure
//! pipeline modules (`profile`, `review`, `handoff`, `draft`, `journal`)
//! stay clock-free and side-effect-free, and the `#[tauri::command]`
//! wrappers in `wallet::commands` only perform window authorization, the
//! blocking hop and the native save picker.
//!
//! Responsibilities here:
//! - DTO contracts shared with `ui/src/wallet.ts` (`DraftParams`,
//!   `DraftCreated`, `TxListFilter`, `TxListReport`, `TxDetail`);
//! - the single `PolicyError -> wallet::Error` mapping used by every tx
//!   command;
//! - `watch_draft_create` core: payer resolution against the watch store,
//!   §3.2 amount/fee policy at the IPC's zhu-string scale, balance policy
//!   with the explicit Unverified outcome, build + independent re-review,
//!   hash/review-id computation and journaled draft creation;
//! - `watch_tx_export` core: v1 shell serialization of the stored unsigned
//!   bytes, atomic no-clobber file write with the P1 durability pattern and
//!   the §7.1 `Draft -> AwaitingSignature` transition on success only;
//! - `watch_tx_list` core: journal listing mapped onto the UI DTO plus the
//!   per-account contact list (distinct recipients, most recent first).
//!
//! Balance seam (§4.2/§3.2): the `watch_balance` path (T03, task
//! p2/d1-source) owns the per-address cached balance and records every
//! provenance-stamped read into [`BALANCE_CACHE`]. [`cached_balance`] then
//! answers draft creation with the freshest covered value; without a fresh
//! entry every draft is still created with `balanceUnverified: true` (the
//! §4.3 "unknown balance may still save a draft" path) and the
//! broadcast-time balance check is never bypassed by it.
//!
//! `SourceRegistry` persists the user's choices in node-sources.json. The
//! payment gateway requires an explicitly selected and verified local Next
//! endpoint. The HTTP transport cannot start a separate chain.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use base::types::TxProtocol as _;
use field::{AddrOrPtr, Amount, UNIT_ZHU};
use serde::{Deserialize, Serialize};
use tauri::Manager;

use crate::locale::Locale;
use crate::wallet::tx::{draft, handoff, journal, profile, review, submit};
use crate::wallet::{vault, Error, PublicAccount, Result};

/// The only window allowed to call the watch transaction commands (§7.2).
pub(crate) const MAIN_WINDOW: &str = "main";

/// Distinct recipients kept in the `contacts` envelope (§4.3 local contacts).
const CONTACTS_MAX: usize = 20;

/// Attempts to allocate an unused 16-byte draft id before giving up. A
/// collision is astronomically unlikely; several in a row means the random
/// source is broken, and giving up is the honest outcome.
const DRAFT_ID_ATTEMPTS: usize = 8;

/// Character cap for a zhu decimal string: u128 needs at most 39 digits,
/// anything longer cannot parse and is rejected before `str::parse`.
const ZHU_MAX_CHARS: usize = 40;

// --- window authorization ----------------------------------------------------

/// Label-level mirror of the P1 `authorize` gate: the command wrappers pass
/// `window.label()` here. Kept as a free function over plain strings because
/// a `WebviewWindow` cannot be constructed in unit tests, while the
/// authorization reject path must be testable (§7.2: test real rejections).
pub(crate) fn authorize_window(label: &str, expected: &str) -> Result<()> {
    if label == expected {
        Ok(())
    } else {
        Err(Error::Forbidden)
    }
}

/// The main-window wallet data root (the directory `main.rs` hands to
/// `WatchState::new`'s parent). The journal is stored independently of the
/// watch list under `<data root>/tx-journal/` (§5.2).
pub(crate) fn app_data_dir(app: &tauri::AppHandle) -> Result<PathBuf> {
    app.path().app_data_dir().map_err(|_| Error::IoFailed)
}

/// Host clock, only ever called from the command layer (§3.1: the pure
/// modules take `now_unix` as a parameter). A clock before the Unix epoch is
/// treated as a failure: `0` is rejected downstream like any other absurd
/// construction time.
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|delta| delta.as_secs())
        .unwrap_or(0)
}

// --- policy error mapping ----------------------------------------------------

/// The single `PolicyError -> Error` mapping for every transaction command
/// (§7.2 machine codes). The frozen policy codes that have no dedicated
/// wallet code collapse as follows, each documented at its arm:
/// - `FeeOverCap` is a rejected form value (§3.2: over the local cap never
///   signs), NOT a fee-rate change: `FeeChanged` stays reserved for the
///   submit wave's "node fee differs from the draft" conflict, so this maps
///   to `TxFormat` like the other invalid inputs;
/// - `TimeFuture`/`TimeStale` both stop new signing (§3.1.5) and share the
///   wallet's `TxExpired` code;
/// - `SelfTransfer` mirrors `draft::create_draft`, which already rejects
///   recipient == payer with `DraftConflict`;
/// - `AddressPolicy` is a malformed/unacceptable address, the domain of
///   `InvalidAccount`;
/// - `Internal` marks an invariant violation while handling an already
///   validated shape; the wallet's generic operational failure is `IoFailed`.
pub(crate) fn map_policy_error(error: profile::PolicyError) -> Error {
    use profile::PolicyError as Policy;
    match error {
        Policy::AmountFormat(_) => Error::TxFormat,
        Policy::AmountOverflow => Error::TxFormat,
        Policy::AmountNotPositive => Error::TxFormat,
        Policy::FeeOverCap => Error::TxFormat,
        Policy::TxTooLarge => Error::TxTooLarge,
        Policy::TimestampRange => Error::TxFormat,
        Policy::TimeFuture => Error::TxExpired,
        Policy::TimeStale => Error::TxExpired,
        Policy::ChainMismatch => Error::ChainMismatch,
        Policy::AddressPolicy(_) => Error::InvalidAccount,
        Policy::SelfTransfer => Error::DraftConflict,
        Policy::ActionShape(_) => Error::UnsupportedAction,
        Policy::UnsupportedAction(_) => Error::UnsupportedAction,
        Policy::TxFormat(_) => Error::TxFormat,
        Policy::UnsignedMismatch(_) => Error::UnsignedMismatch,
        Policy::DuplicateSignature => Error::DuplicateSignature,
        Policy::UnknownSigner(_) => Error::NonSignerAccount,
        Policy::SignatureInvalid(_) => Error::TxFormat,
        Policy::InsufficientBalance => Error::InsufficientBalance,
        Policy::Internal(_) => Error::IoFailed,
    }
}

// --- IPC DTOs (kept in sync with ui/src/wallet.ts) ---------------------------

/// §4.3/§5.2 draft creation input. The UI contract carries amounts as
/// decimal strings in ZHU (`125000000` = 1.25 HAC, 1 HAC = 10^8 zhu, §3.2);
/// `timestamp_sec` is optional and defaults to the host clock.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DraftParams {
    #[serde(default)]
    pub(crate) profile: Option<String>,
    #[serde(default)]
    pub(crate) fee_payer: Option<String>,
    /// Watch account id when the UI knows it; always equal to `address` for
    /// watch accounts (id == address). Validated for agreement when present.
    #[serde(default)]
    pub(crate) account_id: Option<String>,
    /// Payer address; must resolve to a known watch account.
    pub(crate) address: String,
    pub(crate) recipient: String,
    pub(crate) amount_zhu: String,
    pub(crate) fee_zhu: String,
    #[serde(default)]
    pub(crate) timestamp_sec: Option<u64>,
}

/// §5.2/§7.2 `watch_draft_create` result.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DraftCreated {
    pub(crate) draft_id: String,
    pub(crate) unsigned_hex: String,
    pub(crate) review_id: String,
    /// First 12 hex chars of `review_id` (§5.1 short code).
    pub(crate) review_short_code: String,
    pub(crate) chain_id: String,
    pub(crate) genesis_hash: String,
    /// True when the draft was created WITHOUT a verified balance (the
    /// §4.3 "a draft may be saved with an unknown balance, shown as unverified" path). Until the node wave's
    /// balance cache is plumbed into [`cached_balance`] this is always true.
    /// Never bypasses the broadcast-time balance check (§3.2).
    pub(crate) balance_unverified: bool,
}

/// UI lifecycle status spellings of `ui/src/wallet.ts` (`TxStatus` union).
/// `PartiallySigned`/`ReadyToBroadcast` carry the journal's semantic names
/// but serialize to the contract's short forms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum TxStatusDto {
    Draft,
    #[serde(rename = "awaitingSignature")]
    AwaitingSignature,
    #[serde(rename = "partial")]
    PartiallySigned,
    #[serde(rename = "ready")]
    ReadyToBroadcast,
    Submitting,
    Submitted,
    Unknown,
    Confirmed,
    Rejected,
    Replaced,
    Archived,
}

impl From<journal::TxStatus> for TxStatusDto {
    fn from(status: journal::TxStatus) -> Self {
        match status {
            journal::TxStatus::Draft => Self::Draft,
            journal::TxStatus::AwaitingSignature => Self::AwaitingSignature,
            journal::TxStatus::PartiallySigned => Self::PartiallySigned,
            journal::TxStatus::ReadyToBroadcast => Self::ReadyToBroadcast,
            journal::TxStatus::Submitting => Self::Submitting,
            journal::TxStatus::Submitted => Self::Submitted,
            journal::TxStatus::Unknown => Self::Unknown,
            journal::TxStatus::Confirmed => Self::Confirmed,
            journal::TxStatus::Rejected => Self::Rejected,
            journal::TxStatus::Replaced => Self::Replaced,
            journal::TxStatus::Archived => Self::Archived,
        }
    }
}

/// Parse the UI status spelling of the list filter (the `TxStatus` union of
/// `ui/src/wallet.ts`). Unknown spellings are a rejected request.
pub(crate) fn parse_dto_status(spelling: &str) -> Result<journal::TxStatus> {
    let status = match spelling {
        "draft" => journal::TxStatus::Draft,
        "awaitingSignature" => journal::TxStatus::AwaitingSignature,
        "partial" => journal::TxStatus::PartiallySigned,
        "ready" => journal::TxStatus::ReadyToBroadcast,
        "submitting" => journal::TxStatus::Submitting,
        "submitted" => journal::TxStatus::Submitted,
        "unknown" => journal::TxStatus::Unknown,
        "confirmed" => journal::TxStatus::Confirmed,
        "rejected" => journal::TxStatus::Rejected,
        "replaced" => journal::TxStatus::Replaced,
        "archived" => journal::TxStatus::Archived,
        _ => return Err(Error::TxFormat),
    };
    Ok(status)
}

/// One lifecycle event with its evidence source (§7.1).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TxStatusEvent {
    pub(crate) status: TxStatusDto,
    pub(crate) at: u64,
    /// Evidence source label: `local`, `node:<sourceId>` or `chain`.
    pub(crate) source: String,
    pub(crate) note: Option<String>,
}

/// §7.2 `watch_tx_list` row (the UI `TxRecord` plus journal evidence).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TxDetail {
    pub(crate) profile: String,
    pub(crate) fee_payer: String,
    pub(crate) confirmation_stale: bool,
    pub(crate) included_block_hash: Option<String>,
    pub(crate) draft_id: String,
    pub(crate) parent_draft_id: Option<String>,
    pub(crate) account: String,
    pub(crate) recipient: String,
    pub(crate) amount_zhu: String,
    pub(crate) fee_zhu: String,
    pub(crate) status: TxStatusDto,
    pub(crate) created_at: u64,
    pub(crate) tx_id: String,
    pub(crate) tx_hash: String,
    pub(crate) review_short_code: String,
    /// Filled by the submit/lookup wave; always null until then.
    pub(crate) stable: Option<bool>,
    pub(crate) confirmations: Option<u64>,
    pub(crate) included_height: Option<u64>,
    pub(crate) last_error: Option<String>,
    pub(crate) unsigned_hex: String,
    pub(crate) review_id: String,
    pub(crate) history: Vec<TxStatusEvent>,
}

/// `watch_tx_list` request filter; `None` fields match everything.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TxListFilter {
    pub(crate) account: Option<String>,
    pub(crate) statuses: Option<Vec<String>>,
}

/// §7.2 `watch_tx_list` payload with the local contact list (§4.3).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TxListReport {
    pub(crate) damaged: Vec<DamagedDto>,
    pub(crate) records: Vec<TxDetail>,
    /// Distinct recipients of the listed records, most recent first, capped
    /// at [`CONTACTS_MAX`].
    pub(crate) contacts: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DamagedDto {
    draft_id: String,
    reason: String,
}

// --- watch_draft_create ------------------------------------------------------

/// Payer resolution against the watch store (§4.3: the payer only comes from
/// the observation list; unknown accounts are rejected, never invented).
pub(crate) fn resolve_payer(accounts: &[PublicAccount], params: &DraftParams) -> Result<String> {
    let address = vault::checked_address(&params.address)?;
    if !accounts.iter().any(|account| account.address == address) {
        return Err(Error::NotFound);
    }
    if let Some(id) = params.account_id.as_deref().map(str::trim) {
        if !id.is_empty() && vault::checked_address(id)? != address {
            return Err(Error::InvalidAccount);
        }
    }
    Ok(address)
}

/// §3.2 amount policy at the IPC's zhu-string scale: plain ASCII digits
/// only (no sign, whitespace, exponent or separators), bounded length, no
/// overflow, zero rejected. Failures reuse the exact [`profile::PolicyError`]
/// variants of [`profile::parse_amount_decimal`] so the single error mapping
/// applies unchanged.
pub(crate) fn parse_zhu_decimal(text: &str) -> std::result::Result<u128, profile::PolicyError> {
    if text.is_empty()
        || text.len() > ZHU_MAX_CHARS
        || !text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(profile::PolicyError::AmountFormat(text.to_string()));
    }
    let zhu: u128 = text
        .parse()
        .map_err(|_| profile::PolicyError::AmountOverflow)?;
    if zhu == 0 {
        return Err(profile::PolicyError::AmountNotPositive);
    }
    Ok(zhu)
}

/// Exact `zhu -> Amount` (§3.2: the wire value is canonical, never a float
/// or a rounded decimal). The round-trip check documents the invariant that
/// the zhu-scale unit can represent every u128 zhu value exactly.
fn amount_of_zhu(zhu: u128) -> std::result::Result<Amount, profile::PolicyError> {
    let amount = Amount::coin_u128(zhu, UNIT_ZHU);
    let back = amount
        .to_zhu_u128_exact()
        .map_err(|_| profile::PolicyError::Internal("zhu amount failed exact conversion".into()))?;
    if back != zhu {
        return Err(profile::PolicyError::Internal(
            "zhu amount did not round-trip".into(),
        ));
    }
    Ok(amount)
}

/// Balance cache seam (§4.2/§3.2): the node wave's `watch_balance` command
/// owns the per-address cached balance and its proven height. This read side
/// answers with the FRESHEST entry only (see [`cached_balance_is_fresh`] for
/// the exact rule); `None` keeps every such draft explicitly `Unverified`
/// instead of inventing a zero or a stale value.
fn cached_balance(address: &str) -> Option<(u128, Option<u64>)> {
    fresh_cached_balance(address)
}

pub(crate) fn chain_profile(name: &str) -> Result<profile::ChainProfile> {
    enabled_profile(
        name,
        profile::mainnet_enabled(),
        cfg!(test) || transport::SPONSORED,
    )
}

fn enabled_profile(name: &str, mainnet: bool, fixture: bool) -> Result<profile::ChainProfile> {
    match name {
        profile::MAINNET if mainnet => Ok(profile::ChainProfile::mainnet()),
        profile::PROFILE_HAC_V1 if fixture => Ok(profile::ChainProfile::devkit_test()),
        profile::PROFILE_SPONSORED_V1 if fixture => {
            Ok(profile::ChainProfile::devkit_test_sponsored())
        }
        _ => Err(Error::UnsupportedFormat),
    }
}

/// `watch_draft_create` core (§3.1/§3.2/§5.2): resolve the payer, run the
/// §3.2 amount/fee/balance policy, build the unsigned transaction, review it
/// independently, compute the identity hashes and journal the draft under a
/// fresh random id. `now_unix` is the host clock reading taken once for the
/// whole command (§3.1.5 policy window + record creation time).
#[cfg(test)]
pub(crate) fn draft_create(
    accounts: &[PublicAccount],
    params: &DraftParams,
    data_dir: &Path,
    now_unix: u64,
) -> Result<DraftCreated> {
    draft_create_with_gateway(accounts, params, data_dir, now_unix, None)
}

pub(crate) fn draft_create_with_gateway(
    accounts: &[PublicAccount],
    params: &DraftParams,
    data_dir: &Path,
    now_unix: u64,
    gateway: Option<&dyn submit::TxGateway>,
) -> Result<DraftCreated> {
    let profile = chain_profile(params.profile.as_deref().unwrap_or(profile::PROFILE_HAC_V1))?;
    let payer = resolve_payer(accounts, params)?;
    let sponsored = profile.name == profile::PROFILE_SPONSORED_V1;
    let fee_payer = if sponsored {
        let address =
            vault::checked_address(params.fee_payer.as_deref().ok_or(Error::InvalidAccount)?)?;
        if !accounts.iter().any(|account| account.address == address) {
            return Err(Error::NotFound);
        }
        address
    } else {
        if params
            .fee_payer
            .as_ref()
            .is_some_and(|value| !value.is_empty() && value != &payer)
        {
            return Err(Error::InvalidAccount);
        }
        payer.clone()
    };
    let recipient = vault::checked_address(&params.recipient)?;
    let amount_zhu = parse_zhu_decimal(&params.amount_zhu).map_err(map_policy_error)?;
    let fee_zhu = parse_zhu_decimal(&params.fee_zhu).map_err(map_policy_error)?;
    let amount = amount_of_zhu(amount_zhu).map_err(map_policy_error)?;
    let fee = amount_of_zhu(fee_zhu).map_err(map_policy_error)?;
    // §3.2 absolute local fee cap (the parse_fee_decimal rule at zhu scale);
    // files and inputs can never raise it.
    if fee > profile.max_fee {
        return Err(map_policy_error(profile::PolicyError::FeeOverCap));
    }
    // §3.2 P2a balance policy: amount + fee against the CURRENT balance when
    // one is cached; an unknown balance is the explicit Unverified outcome.
    let (balance, fee_balance, source_id) = match gateway {
        Some(gateway) => {
            let read = || {
                let snapshot = gateway.snapshot().ok()?;
                if !snapshot.synced
                    || snapshot.chain_id != profile.chain_id
                    || snapshot.genesis_hash != profile.genesis_hash
                {
                    return None;
                }
                let get = |address: &str| {
                    gateway
                        .balance(address)
                        .ok()
                        .filter(|report| {
                            report.address == address
                                && report.height == Some(snapshot.tip_height)
                                && matches!(
                                    report.state,
                                    submit::BalanceState::Value | submit::BalanceState::Zero
                                )
                        })
                        .map(|report| (report.amount_zhu, report.height))
                };
                let payer_balance = get(&payer);
                let fee_balance = if sponsored {
                    get(&fee_payer)
                } else {
                    payer_balance
                };
                let current = gateway.snapshot().ok()?;
                if !submit::same_chain_head(&snapshot, &current) {
                    return None;
                }
                Some((payer_balance, fee_balance, Some(snapshot.source_id)))
            };
            read().unwrap_or((None, None, None))
        }
        None => (cached_balance(&payer), cached_balance(&fee_payer), None),
    };
    let balance_unverified = if sponsored {
        let check = profile::check_sponsored_balances(
            amount_zhu,
            fee_zhu,
            balance.map(|(zhu, _)| zhu),
            fee_balance.map(|(zhu, _)| zhu),
        );
        if check.any_shortfall() {
            return Err(Error::InsufficientBalance);
        }
        !check.fully_covered()
    } else {
        let spend = profile::check_spend(amount_zhu, fee_zhu, balance.map(|(zhu, _)| zhu))
            .map_err(map_policy_error)?;
        matches!(spend, profile::SpendCheck::Unverified)
    };

    let payer_address =
        field::Address::from_readable(&payer, sdk::mainnet_address_policy().context())
            .map_err(|_| Error::InvalidAccount)?;
    let recipient_address =
        field::Address::from_readable(&recipient, sdk::mainnet_address_policy().context())
            .map_err(|_| Error::InvalidAccount)?;
    let timestamp = params.timestamp_sec.unwrap_or(now_unix);
    let bytes = if sponsored {
        profile::build_hac_sponsored_unsigned(
            &profile,
            &profile::SponsoredParams {
                sender: payer_address,
                fee_payer: field::Address::from_readable(
                    &fee_payer,
                    sdk::mainnet_address_policy().context(),
                )
                .map_err(|_| Error::InvalidAccount)?,
                recipient: recipient_address,
                amount,
                fee,
                timestamp,
            },
            now_unix,
        )
    } else {
        profile::build_hac_v1_unsigned(
            &profile,
            &profile::UnsignedParams {
                payer: payer_address,
                recipient: recipient_address,
                amount,
                fee,
                timestamp,
            },
            now_unix,
        )
    }
    .map_err(map_policy_error)?;
    // Independent re-review of what we built (§3.1.3): the same code the
    // offline machine will run. `complete == false` is the expected unsigned
    // outcome and never an error.
    let reviewed =
        review::review_for_profile(&profile, &bytes, now_unix).map_err(map_policy_error)?;
    // Canonical unsigned bytes and the §5.1 review fingerprint, recomputed
    // from the actual bytes (§3.3: never adopted from a claim).
    let unsigned = {
        let tx = sdk::decode_transaction(&bytes, sdk::mainnet_address_policy().context())
            .map_err(|_| Error::TxFormat)?;
        review::unsigned_bytes_of(&tx)
    };
    let review_id = handoff::compute_review_id(
        profile.name,
        profile.chain_id,
        &profile.genesis_hash,
        &unsigned,
    );

    let journal = journal::Journal::open(data_dir)?;
    // Allocate a fresh 16-byte draft id (§3.3) and publish the record; a
    // collision (duplicate id on disk) regenerates, everything else fails.
    // Facts and input are rebuilt per attempt because the pure draft module
    // takes them by value.
    let mut created = None;
    for _ in 0..DRAFT_ID_ATTEMPTS {
        let draft_id = hex::encode(vault::random_array::<16>()?);
        let facts = draft::DraftFacts {
            created_at: now_unix,
            unsigned_bytes_hex: hex::encode(&unsigned),
            review_id_hex: hex::encode(review_id),
            tx_id: hex::encode(reviewed.id()),
            tx_hash: hex::encode(reviewed.hash()),
            source_id: source_id.clone(),
            balance_height: balance.and_then(|(_, height)| height),
        };
        let input = draft::DraftInput {
            account: payer.clone(),
            recipient: recipient.clone(),
            amount_zhu,
            fee_zhu,
            timestamp,
            profile: profile.name.to_string(),
            chain_id: profile.chain_id,
            genesis_hash: hex::encode(profile.genesis_hash),
        };
        match journal.create(draft::create_draft(input, draft_id, facts)?) {
            Ok(record) => {
                created = Some(record);
                break;
            }
            Err(Error::DuplicateDraft) => continue,
            Err(error) => return Err(error),
        }
    }
    let record = created.ok_or(Error::DuplicateDraft)?;
    Ok(DraftCreated {
        draft_id: record.draft_id.clone(),
        unsigned_hex: record.unsigned_bytes_hex.clone(),
        review_id: record.review_id_hex.clone(),
        review_short_code: record.review_id_hex[..12].to_string(),
        chain_id: record.chain_id.to_string(),
        genesis_hash: record.genesis_hash.clone(),
        balance_unverified,
    })
}

// --- watch_tx_export ---------------------------------------------------------

/// `watch_tx_export` core (§5.1/§5.2.1/§7.1): serialize the stored unsigned
/// bytes as a bound v1 shell, publish the file atomically (no-clobber,
/// fsync'd, same-dir tempfile) and only then move `Draft ->
/// AwaitingSignature`. Export failure keeps the draft untouched; re-exports
/// from `AwaitingSignature` reproduce the exact same bytes and add no
/// duplicate history entry. Any other status is rejected.
pub(crate) fn tx_export(
    data_dir: &Path,
    draft_id: &str,
    destination: &Path,
    now_unix: u64,
) -> Result<()> {
    let journal = journal::Journal::open(data_dir)?;
    let record = journal.get(draft_id)?;
    let shell = export_shell(&journal, &record)?;
    if !destination
        .to_string_lossy()
        .ends_with(handoff::suffix_for(shell.stage))
    {
        return Err(Error::InvalidFile);
    }
    write_export_atomic(destination, &shell.to_shell_bytes()?)?;
    mark_exported(&journal, &record, now_unix)
}

pub(crate) fn tx_export_hex(data_dir: &Path, draft_id: &str, now_unix: u64) -> Result<String> {
    let journal = journal::Journal::open(data_dir)?;
    let record = journal.get(draft_id)?;
    let shell = export_shell(&journal, &record)?;
    mark_exported(&journal, &record, now_unix)?;
    Ok(hex::encode(shell.tx_bytes))
}

pub(crate) fn export_stage(data_dir: &Path, draft_id: &str) -> Result<handoff::Stage> {
    let journal = journal::Journal::open(data_dir)?;
    let record = journal.get(draft_id)?;
    Ok(export_shell(&journal, &record)?.stage)
}

fn export_shell(
    journal: &journal::Journal,
    record: &journal::DraftRecord,
) -> Result<handoff::TxShell> {
    let unsigned = hex::decode(&record.unsigned_bytes_hex).map_err(|_| Error::InvalidFile)?;
    let (stage, bytes) = match record.status {
        journal::TxStatus::Draft | journal::TxStatus::AwaitingSignature => {
            (handoff::Stage::Unsigned, unsigned.clone())
        }
        journal::TxStatus::PartiallySigned => (
            handoff::Stage::Partial,
            journal.load_signed(record.signed_bytes.as_ref().ok_or(Error::TxNotSigned)?)?,
        ),
        journal::TxStatus::ReadyToBroadcast
        | journal::TxStatus::Submitting
        | journal::TxStatus::Submitted
        | journal::TxStatus::Unknown
        | journal::TxStatus::Confirmed
        | journal::TxStatus::Rejected => (
            handoff::Stage::Signed,
            journal.load_signed(record.signed_bytes.as_ref().ok_or(Error::TxNotSigned)?)?,
        ),
        _ => return Err(Error::DraftConflict),
    };
    let profile = chain_profile(&record.profile)?;
    let reviewed = review::review_for_history(&profile, &bytes).map_err(map_policy_error)?;
    if reviewed.unsigned_bytes() != unsigned
        || hex::encode(reviewed.id()) != record.tx_id
        || hex::encode(reviewed.hash()) != record.tx_hash
    {
        return Err(Error::UnsignedMismatch);
    }
    if (stage == handoff::Stage::Signed) != reviewed.complete()
        || (stage == handoff::Stage::Unsigned) != reviewed.signatures().is_empty()
    {
        return Err(Error::MissingSignature);
    }
    let genesis = hex::decode(&record.genesis_hash)
        .map_err(|_| Error::InvalidFile)?
        .try_into()
        .map_err(|_| Error::InvalidFile)?;
    let draft_bytes = hex::decode(&record.draft_id)
        .map_err(|_| Error::InvalidFile)?
        .try_into()
        .map_err(|_| Error::InvalidFile)?;
    if record.chain_id != profile.chain_id || genesis != profile.genesis_hash {
        return Err(Error::ChainMismatch);
    }
    Ok(handoff::TxShell {
        profile: record.profile.clone(),
        stage,
        chain_id: record.chain_id,
        genesis_hash: genesis,
        draft_id: Some(draft_bytes),
        tx_bytes: bytes,
    })
}

fn mark_exported(
    journal: &journal::Journal,
    record: &journal::DraftRecord,
    now: u64,
) -> Result<()> {
    if record.status == journal::TxStatus::Draft {
        journal.transition(
            &record.draft_id,
            journal::TxStatus::AwaitingSignature,
            now,
            journal::Evidence::FileExported,
        )?;
    }
    Ok(())
}

pub(crate) fn handoff_save_picker(
    draft_id: &str,
    stage: handoff::Stage,
    locale: Locale,
) -> Result<PathBuf> {
    let suffix = handoff::suffix_for(stage);
    let extension = suffix.trim_start_matches('.');
    let title = match stage {
        handoff::Stage::Unsigned => locale.choose("导出未签交易", "Export unsigned transaction"),
        handoff::Stage::Partial => {
            locale.choose("导出部分签名交易", "Export partially signed transaction")
        }
        handoff::Stage::Signed => locale.choose("导出已签交易", "Export signed transaction"),
    };
    let dialog = rfd::FileDialog::new()
        .set_title(title)
        .add_filter(extension, &[extension])
        .set_file_name(format!("{draft_id}{suffix}"));
    let mut path = dialog.save_file().ok_or(Error::Cancelled)?;
    if path.extension().is_none() {
        path.set_extension(extension);
    }
    if path.extension().and_then(|value| value.to_str()) != Some(extension) {
        return Err(Error::InvalidFile);
    }
    Ok(path)
}

fn write_export_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or(Error::IoFailed)?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".txexport-")
        .suffix(".tmp")
        .rand_bytes(8)
        .tempfile_in(parent)
        .map_err(|_| Error::IoFailed)?;
    temporary
        .write_all(bytes)
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|_| Error::IoFailed)?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| match error.error.kind() {
            io::ErrorKind::AlreadyExists => Error::DestinationExists,
            _ => Error::IoFailed,
        })?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| Error::DurabilityUnknown)?;
    #[cfg(not(unix))]
    let _ = std::fs::metadata(parent);
    Ok(())
}

// --- watch_tx_list -----------------------------------------------------------

/// `watch_tx_list` core (§7.2): journal listing mapped onto the UI DTO plus
/// the contact envelope. `confirmations`/`included_height` stay null until
/// the submit wave fills them; `last_error` carries the most recent rejected
/// submission attempt's reason, if any.
pub(crate) fn tx_list(data_dir: &Path, filter: TxListFilter) -> Result<TxListReport> {
    let journal = journal::Journal::open(data_dir)?;
    let statuses = filter
        .statuses
        .map(|spellings| {
            spellings
                .iter()
                .map(|spelling| parse_dto_status(spelling))
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?;
    let account = filter
        .account
        .as_deref()
        .map(vault::checked_address)
        .transpose()?;
    let records = journal.list(&journal::ListFilter {
        statuses,
        account,
        chain_id: None,
    })?;
    let contacts = contacts_of(&records);
    let damaged = journal
        .damaged()?
        .into_iter()
        .map(|entry| DamagedDto {
            draft_id: entry.draft_id,
            reason: entry.reason,
        })
        .collect();
    let confirms = super::confirm::ConfirmStore::open(data_dir)?;
    let records = records
        .iter()
        .map(|record| {
            let mut detail = detail_of(record);
            if record.status == journal::TxStatus::Confirmed {
                match confirms.get(&record.draft_id) {
                    Ok(Some(state)) => {
                        if !state.confirmation_stale() {
                            detail.confirmations = state.confirmations;
                            detail.stable = Some(state.stable);
                        }
                        detail.included_height =
                            state.inclusion.as_ref().map(|inclusion| inclusion.height);
                        detail.included_block_hash = state
                            .inclusion
                            .as_ref()
                            .map(|inclusion| inclusion.block_hash.clone());
                        detail.confirmation_stale = state.confirmation_stale();
                    }
                    _ => {
                        let inclusion = super::confirm::inclusion_from_history(record);
                        detail.included_height = inclusion.as_ref().map(|item| item.height);
                        detail.included_block_hash = inclusion.map(|item| item.block_hash);
                        detail.confirmation_stale = true;
                    }
                }
            }
            detail
        })
        .collect();
    Ok(TxListReport {
        records,
        contacts,
        damaged,
    })
}

/// Distinct recipients of the listed records, most recent first (§4.3
/// local contacts), capped at [`CONTACTS_MAX`]. Records arrive in the
/// journal's deterministic (created_at, draft_id) order, so newest-last
/// iteration yields newest-first contacts deterministically.
fn contacts_of(records: &[journal::DraftRecord]) -> Vec<String> {
    let mut contacts: Vec<String> = Vec::new();
    for record in records.iter().rev() {
        let recipient = record_recipient(record);
        if !recipient.is_empty() && !contacts.contains(&recipient) {
            contacts.push(recipient);
            if contacts.len() >= CONTACTS_MAX {
                break;
            }
        }
    }
    contacts
}

/// Recipient of a stored hac-v1 draft: the direct address of its single
/// `TransferHacTo` action, decoded from the stored unsigned bytes. Records
/// are written only from reviewed builds, so a decode failure is a corrupt
/// record rather than a listing blocker; the recipient then stays empty.
fn record_recipient(record: &journal::DraftRecord) -> String {
    let Ok(bytes) = hex::decode(&record.unsigned_bytes_hex) else {
        return String::new();
    };
    let Ok(tx) = sdk::decode_transaction(&bytes, sdk::mainnet_address_policy().context()) else {
        return String::new();
    };
    for action in tx.actions() {
        let recipient = match action {
            sdk::SdkAction::TransferHacTo(transfer) => &transfer.to,
            sdk::SdkAction::TransferHacFromTo(transfer) => &transfer.to,
            _ => continue,
        };
        if let AddrOrPtr::Addr(address) = recipient {
            return address.to_readable();
        }
    }
    String::new()
}

fn last_error_of(record: &journal::DraftRecord) -> Option<String> {
    record
        .attempts
        .iter()
        .rev()
        .find_map(|attempt| match &attempt.outcome {
            journal::AttemptOutcome::Rejected(reason) => Some(reason.clone()),
            _ => None,
        })
}

fn evidence_source(evidence: &journal::Evidence) -> String {
    match evidence {
        journal::Evidence::NodeResponse { source_id } => format!("node:{source_id}"),
        journal::Evidence::ChainObserved { .. } | journal::Evidence::Reorg => "chain".to_string(),
        _ => "local".to_string(),
    }
}

fn evidence_note(evidence: &journal::Evidence) -> Option<String> {
    match evidence {
        journal::Evidence::Other(note) => Some(note.clone()),
        _ => None,
    }
}

/// The creation event is not a journal `StatusChange`; the history view
/// prepends it so the timeline always starts at `draft`.
fn history_of(record: &journal::DraftRecord) -> Vec<TxStatusEvent> {
    let mut events = Vec::with_capacity(record.history.len() + 1);
    events.push(TxStatusEvent {
        status: TxStatusDto::Draft,
        at: record.created_at,
        source: "local".to_string(),
        note: None,
    });
    for change in &record.history {
        events.push(TxStatusEvent {
            status: TxStatusDto::from(change.to),
            at: change.at,
            source: evidence_source(&change.evidence),
            note: evidence_note(&change.evidence),
        });
    }
    events
}

fn detail_of(record: &journal::DraftRecord) -> TxDetail {
    let fee_payer = hex::decode(&record.unsigned_bytes_hex)
        .ok()
        .and_then(|bytes| {
            sdk::decode_transaction(&bytes, sdk::mainnet_address_policy().context()).ok()
        })
        .map(|tx| tx.main().to_readable())
        .unwrap_or_default();
    TxDetail {
        profile: record.profile.clone(),
        fee_payer,
        confirmation_stale: false,
        included_block_hash: None,
        draft_id: record.draft_id.clone(),
        parent_draft_id: record.parent_draft_id.clone(),
        account: record.account.clone(),
        recipient: record_recipient(record),
        amount_zhu: record.amount_zhu.to_string(),
        fee_zhu: record.fee_zhu.to_string(),
        status: TxStatusDto::from(record.status),
        created_at: record.created_at,
        tx_id: record.tx_id.clone(),
        tx_hash: record.tx_hash.clone(),
        review_short_code: record.review_id_hex[..12].to_string(),
        stable: None,
        confirmations: None,
        included_height: None,
        last_error: last_error_of(record),
        unsigned_hex: record.unsigned_bytes_hex.clone(),
        review_id: record.review_id_hex.clone(),
        history: history_of(record),
    }
}

// ===========================================================================
// Node sources and balances. Only wallet_source_save accepts endpoints.
// No implicit startup, no fallback to a public node.
// ===========================================================================

/// Bounded read of the persisted registry (§5.1 discipline applied to local
/// config: ordinary file, size-capped, single read).
const SOURCE_REGISTRY_MAX_BYTES: usize = 64 * 1024;
const SOURCE_REGISTRY_FILE: &str = "node-sources.json";
const SOURCE_REGISTRY_VERSION: u32 = 1;
/// Wallet HTTP sources: TCP connect timeout.
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Wallet HTTP sources: total request timeout.
pub(super) const TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Wallet HTTP sources: response body cap.
pub(super) const MAX_BODY_BYTES: usize = 1024 * 1024;

pub(crate) const KIND_NEXT: &str = "next-http";
pub(crate) const KIND_LEGACY_READONLY: &str = "legacy-http-readonly";
/// One persisted source row. `id` is the decimal form of the wallet-minted
/// source id; handoff files never carry one (§4.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredSource {
    id: String,
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    label: String,
    #[serde(rename = "createdAt")]
    created_at: u64,
}

/// Versioned on-disk shape: `{version, sources: [{id, kind, label,
/// createdAt}], activeId}`. Only user-confirmed sources are ever written.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredRegistry {
    version: u32,
    sources: Vec<StoredSource>,
    #[serde(rename = "activeId")]
    active_id: Option<String>,
}

impl StoredRegistry {
    fn empty() -> Self {
        Self {
            version: SOURCE_REGISTRY_VERSION,
            sources: Vec::new(),
            active_id: None,
        }
    }
}

/// Select by saved id or by explicit endpoint and kind. Both routes go
/// through the same permission dialog before any HTTP request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SourceSaveConfig {
    #[serde(default)]
    pub(crate) kind: Option<String>,
    #[serde(default)]
    pub(crate) url: Option<String>,
    #[serde(default)]
    pub(crate) locale: Option<Locale>,
    /// Existing configured source id.
    #[serde(default)]
    pub(crate) id: Option<String>,
    /// Label for the newly created source.
    #[serde(default)]
    pub(crate) label: Option<String>,
}

impl StoredRegistry {
    /// Prepare a private candidate copy. No IO, activation or fallback.
    fn select(&mut self, config: &SourceSaveConfig) -> Result<StoredSource> {
        if config.url.is_some()
            && !matches!(
                config.kind.as_deref(),
                Some(KIND_LEGACY_READONLY | KIND_NEXT)
            )
        {
            return Err(Error::UnsupportedFormat);
        }

        let existing = match config.id.as_deref() {
            Some(id) => {
                if config.url.is_some() || config.kind.is_some() {
                    return Err(Error::UnsupportedFormat);
                }
                Some(
                    self.sources
                        .iter()
                        .find(|entry| entry.id == id)
                        .cloned()
                        .ok_or(Error::NotFound)?,
                )
            }
            None => None,
        };
        let mut selected = if let Some(existing) = existing {
            existing
        } else {
            let kind = config.kind.as_deref().ok_or(Error::UnsupportedFormat)?;
            let url = match kind {
                KIND_LEGACY_READONLY | KIND_NEXT => Some(validate_legacy_url(
                    config.url.as_deref().ok_or(Error::UnsupportedFormat)?,
                )?),
                _ => return Err(Error::UnsupportedFormat),
            };
            if let Some(existing) = self
                .sources
                .iter()
                .find(|entry| entry.kind == kind && entry.url == url)
            {
                existing.clone()
            } else {
                let next_id = self
                    .sources
                    .iter()
                    .filter_map(|entry| parse_source_id(&entry.id).ok())
                    .max()
                    .unwrap_or(0)
                    .checked_add(1)
                    .ok_or(Error::IoFailed)?;
                let label = match config.label.as_deref() {
                    Some(text) => vault::checked_label(text.to_owned())?,
                    None => kind.to_owned(),
                };
                let selected = StoredSource {
                    id: next_id.to_string(),
                    kind: kind.into(),
                    url,
                    label,
                    created_at: unix_now(),
                };
                self.sources.push(selected.clone());
                selected
            }
        };
        match selected.kind.as_str() {
            KIND_NEXT | KIND_LEGACY_READONLY => {
                selected.url = Some(validate_legacy_url(
                    selected.url.as_deref().ok_or(Error::UnsupportedFormat)?,
                )?);
            }
            _ => return Err(Error::UnsupportedFormat),
        }
        self.active_id = Some(selected.id.clone());
        Ok(selected)
    }
}

/// One registry row as seen by the UI (`ui/src/wallet.ts` `SourceEntry`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SourceEntryDto {
    pub(crate) url: Option<String>,
    pub(crate) id: String,
    pub(crate) kind: String,
    pub(crate) label: String,
    pub(crate) created_at: u64,
}

/// §4.2 `snapshot()` DTO (`ui/src/wallet.ts` `SourceStatus`): identity,
/// tip, sync and capabilities of the selected source at one generation.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SourceStatusDto {
    pub(crate) chain_identity_verified: bool,
    pub(crate) source_id: String,
    pub(crate) generation: u64,
    pub(crate) chain_id: String,
    pub(crate) genesis_hash: String,
    pub(crate) tip_height: Option<u64>,
    pub(crate) tip_hash: Option<String>,
    pub(crate) tip_time: Option<u64>,
    pub(crate) synced: bool,
    pub(crate) capabilities: Vec<&'static str>,
}

/// `wallet_source_status` / `wallet_source_save` response
/// (`ui/src/wallet.ts` `SourceStatusReport`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SourceStatusReportDto {
    pub(crate) sources: Vec<SourceEntryDto>,
    pub(crate) active_id: Option<String>,
    pub(crate) snapshot: Option<SourceStatusDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AssetBalance {
    serial: String,
    amount: String,
    decimal: Option<u8>,
    ticket: Option<String>,
    name: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Holdings {
    satoshi: String,
    diamond_count: u64,
    diamonds: String,
    assets: Vec<AssetBalance>,
}
impl Holdings {
    fn decode(row: &serde_json::Value) -> Option<Self> {
        let v: Self = serde_json::from_value(row.clone()).ok()?;
        v.satoshi.parse::<u64>().ok()?;
        for asset in &v.assets {
            asset.serial.parse::<u64>().ok()?;
            asset.amount.parse::<u64>().ok()?;
        }
        Some(v)
    }
}
/// `watch_balance` response (`ui/src/wallet.ts` `BalanceReport`): exact zhu
/// amount with provenance; `state` is `value | zero | stale | unknown` and
/// a silent zero never exists (§4.2).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BalanceReportDto {
    pub(crate) holdings: Option<Holdings>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) wire_amount: Option<String>,
    /// Digits after the decimal point in zhu, retained for Next balances.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) zhu_fraction: Option<String>,
    pub(crate) address: String,
    pub(crate) amount_zhu: String,
    pub(crate) state: &'static str,
    pub(crate) height: Option<u64>,
    pub(crate) read_at: Option<u64>,
}

pub(crate) const BALANCE_STATE_VALUE: &str = "value";
pub(crate) const BALANCE_STATE_ZERO: &str = "zero";
pub(crate) const BALANCE_STATE_STALE: &str = "stale";
pub(crate) const BALANCE_STATE_UNKNOWN: &str = "unknown";

// --- balance cache -----------------------------------------------------------

/// One cached balance with its provenance stamp (§4.2: every request
/// captures source_id + generation + chain identity; failures keep the
/// previous value and mark it stale).
#[derive(Debug, Clone)]
struct CachedBalance {
    source_id: String,
    generation: u64,
    /// Height of the read view the value covers.
    height: u64,
    read_at: u64,
    amount_zhu: u128,
    state: &'static str,
}

/// The latest capture seen on the active source. Any newer capture (another
/// balance read, a status refresh, a submit attempt) moves the generation
/// and thereby expires older entries.
#[derive(Debug, Clone)]
struct LatestCapture {
    source_id: String,
    generation: u64,
    tip_height: u64,
}

#[derive(Default)]
struct BalanceCacheState {
    latest: Option<LatestCapture>,
    entries: BTreeMap<String, CachedBalance>,
}

/// Process-global balance cache. It lives here rather than in the managed
/// source state because `draft_create` (a free function without Tauri state)
/// must read it through [`cached_balance`]; the managed `SourceRegistryState`
/// wrapper in `wallet::commands` writes it on every `watch_balance`.
static BALANCE_CACHE: Mutex<BalanceCacheState> = Mutex::new(BalanceCacheState {
    latest: None,
    entries: BTreeMap::new(),
});

fn cache_lock() -> std::sync::MutexGuard<'static, BalanceCacheState> {
    BALANCE_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A failed read keeps the previous value and marks it stale (§4.2); with no
/// previous value there is nothing to show, which is exactly `unknown`.
fn cache_mark_failure(address: &str) {
    let mut cache = cache_lock();
    if let Some(entry) = cache.entries.get_mut(address) {
        if entry.state == BALANCE_STATE_VALUE || entry.state == BALANCE_STATE_ZERO {
            entry.state = BALANCE_STATE_STALE;
        }
    }
}

/// Freshness rule (documented in docs/status/d1-source.md): an entry is
/// fresh iff it belongs to the CURRENT capture generation of the CURRENT
/// source (`same source id + same generation`) and its covering height is
/// not behind that generation's recorded tip (`height not behind current
/// tip`). Value and zero are the only displayable fresh states; stale and
/// unknown never flow into draft balance checks.
fn cached_balance_is_fresh(entry: &CachedBalance, latest: &LatestCapture) -> bool {
    entry.source_id == latest.source_id
        && entry.generation == latest.generation
        && entry.height >= latest.tip_height
        && (entry.state == BALANCE_STATE_VALUE || entry.state == BALANCE_STATE_ZERO)
}

/// The draft-time read side of the cache: the covered zhu amount plus its
/// proven height when a fresh entry exists, `None` otherwise.
fn fresh_cached_balance(address: &str) -> Option<(u128, Option<u64>)> {
    let cache = cache_lock();
    let entry = cache.entries.get(address)?;
    let latest = cache.latest.as_ref()?;
    if cached_balance_is_fresh(entry, latest) {
        Some((entry.amount_zhu, Some(entry.height)))
    } else {
        None
    }
}

/// The UI-facing view of the cache for one address (stale keeps the old
/// value; a missing entry is the explicit unknown).
fn cached_balance_dto(address: &str) -> BalanceReportDto {
    let cache = cache_lock();
    match cache.entries.get(address) {
        Some(entry) => BalanceReportDto {
            holdings: None,
            wire_amount: None,
            zhu_fraction: None,
            address: address.to_owned(),
            amount_zhu: entry.amount_zhu.to_string(),
            state: if cache
                .latest
                .as_ref()
                .is_some_and(|latest| cached_balance_is_fresh(entry, latest))
            {
                entry.state
            } else {
                BALANCE_STATE_STALE
            },
            height: Some(entry.height),
            read_at: Some(entry.read_at),
        },
        None => BalanceReportDto {
            holdings: None,
            wire_amount: None,
            zhu_fraction: None,
            address: address.to_owned(),
            amount_zhu: "0".to_owned(),
            state: BALANCE_STATE_UNKNOWN,
            height: None,
            read_at: None,
        },
    }
}

fn balance_cache_reset() {
    *cache_lock() = BalanceCacheState::default();
}

/// Minimum acceptable total fee for `size` bytes under a
/// `shuo_per_billing_byte` purity floor: `ceil(purity * size / 10^8)` zhu
/// (1 zhu = 10^8 shuo, `field::UNIT_SHUO` = 10^-16 HAC). Rounding up keeps
/// the gate exact in shuo terms: the node admits when
/// `fee_shuo / size >= purity`, i.e. `fee_shuo >= purity * size`.
fn floor_fee_zhu(floor_purity: u64, signed_size: usize) -> Option<u128> {
    const SHUO_PER_ZHU: u128 = 100_000_000;
    let total_shuo = u128::from(floor_purity).checked_mul(signed_size as u128)?;
    Some(total_shuo.div_ceil(SHUO_PER_ZHU))
}

// --- source registry ---------------------------------------------------------

#[path = "transport.rs"]
mod transport;
pub(crate) use transport::SPONSORED;

// Legacy HTTP is always read-only. Only a verified local Next node can
// be used by the opt-in candidate transaction gateway.
#[path = "next_gateway.rs"]
mod next_gateway;
#[derive(Clone)]
struct HttpSource {
    next: bool,
    v2: std::sync::Arc<std::sync::atomic::AtomicBool>,
    source_id: String,
    url: String,
    agent: ureq::Agent,
    balances: BTreeMap<String, BalanceReportDto>,
}

pub(crate) fn validate_legacy_url(text: &str) -> Result<String> {
    let url = text
        .trim()
        .parse::<ureq::http::Uri>()
        .map_err(|_| Error::UnsupportedFormat)?;
    if !matches!(url.scheme_str(), Some("http" | "https"))
        || url
            .authority()
            .is_none_or(|auth| auth.as_str().contains('@') || auth.port_u16().is_none())
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || text.contains('#')
        || text.len() > 1024
    {
        return Err(Error::UnsupportedFormat);
    }
    Ok(text.trim().trim_end_matches('/').to_owned())
}

fn next_balance_parts(amount: &Amount) -> (Option<u128>, Option<String>) {
    let whole = amount.to_zhu_u128().ok();
    let tail = amount
        .to_unit_string("zhu")
        .split_once('.')
        .map(|(_, digits)| digits.to_owned());
    (whole, tail)
}

#[test]
fn next_balance_preserves_precision_below_one_zhu() {
    for (wire, whole, fraction) in [
        ("51185038931838771364:233", 5118503893183, Some("8771364")),
        ("1:237", 0, Some("001")),
        ("1:248", 100000000, None),
    ] {
        let parts = next_balance_parts(&Amount::from(wire).unwrap());
        assert_eq!(parts, (Some(whole), fraction.map(String::from)));
    }
}

impl HttpSource {
    fn new(source_id: String, url: &str, next: bool) -> Result<Self> {
        let config = ureq::Agent::config_builder()
            .http_status_as_error(!next)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(TOTAL_TIMEOUT))
            .max_redirects(0)
            .proxy(None)
            .build();
        Ok(Self {
            source_id,
            next,
            v2: Default::default(),
            url: validate_legacy_url(url)?,
            agent: ureq::Agent::new_with_config(config),
            balances: BTreeMap::new(),
        })
    }

    fn get(&self, path: &str) -> Result<serde_json::Value> {
        let bytes = if self.next {
            crate::next_read::get(|| self.read_once(path))?
        } else {
            self.read_once(path)?
        };
        serde_json::from_slice(&bytes).map_err(|_| Error::SourceUnavailable)
    }

    fn endpoint(&self, path: &str) -> String {
        crate::next_read::endpoint(
            &self.url,
            path,
            self.v2.load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    fn read_once(&self, path: &str) -> Result<Vec<u8>> {
        use std::io::Read as _;
        let mut response = self
            .agent
            .get(self.endpoint(path))
            .call()
            .map_err(|_| Error::SourceUnavailable)?;
        let status = response.status().as_u16();
        if status != 200 && !(self.next && matches!(status, 404 | 503)) {
            return Err(Error::SourceUnavailable);
        }
        let mut bytes = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take(MAX_BODY_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::IoFailed)?;
        if bytes.len() > MAX_BODY_BYTES {
            return Err(Error::SourceUnavailable);
        }
        if status != 200 {
            let v: serde_json::Value =
                serde_json::from_slice(&bytes).map_err(|_| Error::SourceUnavailable)?;
            if !(status == 404 && v["ret"] == 1 && v["code"] == "transaction_not_found"
                || status == 503 && crate::next_read::transient(&v))
            {
                return Err(Error::SourceUnavailable);
            }
        }
        Ok(bytes)
    }

    fn snapshot(&self) -> Result<SourceStatusDto> {
        let value = self.get("/status")?;
        let chain = value
            .get("chain_id")
            .and_then(|value| value.as_u64())
            .and_then(|value| u32::try_from(value).ok())
            .ok_or(Error::SourceUnavailable)?;
        let height = value
            .get("height")
            .and_then(|value| value.as_u64())
            .ok_or(Error::SourceUnavailable)?;
        if self.next {
            if chain != crate::next_read::MAINNET_CHAIN_ID
                || value["ret"] != 0
                || value["stable_height"].as_u64().is_none_or(|h| h > height)
            {
                return Err(Error::SourceUnavailable);
            }
            self.v2.store(
                crate::next_read::supports_v2(&value),
                std::sync::atomic::Ordering::Relaxed,
            );
            let genesis = self.get("/block?height=0")?;
            if genesis["ret"] != 0
                || genesis["height"] != 0
                || genesis["hash"] != crate::next_read::genesis_hex()
            {
                return Err(Error::SourceUnavailable);
            }
            let tip = self.get(&format!("/block?height={height}"))?;
            let hash = tip["hash"]
                .as_str()
                .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or(Error::SourceUnavailable)?;
            if tip["ret"] != 0
                || tip["height"] != height
                || (height == 0 && hash != crate::next_read::genesis_hex())
            {
                return Err(Error::SourceUnavailable);
            }
            return Ok(SourceStatusDto {
                chain_identity_verified: true,
                source_id: self.source_id.clone(),
                generation: 0,
                chain_id: chain.to_string(),
                genesis_hash: crate::next_read::genesis_hex().into(),
                tip_height: Some(height),
                tip_hash: Some(hash.into()),
                tip_time: tip["timestamp"].as_u64(),
                synced: value["sync"] == "synced",
                capabilities: if self.can_pay() {
                    vec!["balance", "assets", "fee_quote", "lookup", "submit"]
                } else {
                    vec!["balance", "assets"]
                },
            });
        }
        if value.get("ret").is_some() && value["ret"] != 0 {
            return Err(Error::SourceUnavailable);
        }
        Ok(SourceStatusDto {
            chain_identity_verified: false,
            source_id: self.source_id.clone(),
            generation: 0,
            chain_id: chain.to_string(),
            genesis_hash: String::new(),
            tip_height: Some(height),
            tip_hash: None,
            tip_time: None,
            synced: false,
            capabilities: vec!["balance"],
        })
    }

    fn balance(&mut self, address: &str, now: u64, explicit: bool) -> BalanceReportDto {
        if explicit {
            let response = if self.next {
                self.snapshot()
                    .and_then(|_| {
                        self.get(&format!(
                        "/balance?address={address}&unit=fin&include=diamonds,assets,asset_meta"
                    ))
                    })
                    .and_then(|v| {
                        if v["list"][0]["address"] != address || v["height"].as_u64().is_none() {
                            return Err(Error::SourceUnavailable);
                        }
                        Ok(v)
                    })
            } else {
                self.get(&format!(
                    "/query/balance?address={address}&coinkind=h&unit=fin"
                ))
            };
            if let Ok(value) = response {
                let wire = value
                    .get("ret")
                    .and_then(|ret| ret.as_i64())
                    .filter(|ret| *ret == 0)
                    .and_then(|_| value.get("list").and_then(|list| list.as_array()))
                    .filter(|list| list.len() == 1)
                    .and_then(|list| list[0].get("hacash"))
                    .and_then(|wire| wire.as_str());
                if let Some(amount) = wire
                    .and_then(|wire| Amount::from(wire).ok())
                    .filter(|amount| !amount.is_negative())
                {
                    // The full balance is (whole, fraction). Every permitted debit
                    // is (integer, 0), so comparison of whole units alone gives
                    // the same sufficiency decision. A debit leaves the tail intact.
                    let (whole, zhu_fraction) = if self.next {
                        next_balance_parts(&amount)
                    } else {
                        (amount.to_zhu_u128_exact().ok(), None)
                    };
                    let report = BalanceReportDto {
                        zhu_fraction,
                        holdings: if self.next {
                            Holdings::decode(&value["list"][0])
                        } else {
                            None
                        },
                        wire_amount: Some(amount.to_fin_string()),
                        address: address.into(),
                        amount_zhu: whole.map(|v| v.to_string()).unwrap_or_default(),
                        state: match whole {
                            Some(0) if amount.is_zero() => BALANCE_STATE_ZERO,
                            Some(_) => BALANCE_STATE_VALUE,
                            None => BALANCE_STATE_UNKNOWN,
                        },
                        height: value["height"].as_u64(),
                        read_at: Some(now),
                    };
                    self.balances.insert(address.into(), report.clone());
                    return report;
                }
            }
            if let Some(previous) = self.balances.get_mut(address) {
                previous.state = BALANCE_STATE_STALE;
            }
        }
        self.balances
            .get(address)
            .cloned()
            .unwrap_or(BalanceReportDto {
                holdings: None,
                wire_amount: None,
                zhu_fraction: None,
                address: address.into(),
                amount_zhu: String::new(),
                state: BALANCE_STATE_UNKNOWN,
                height: None,
                read_at: None,
            })
    }
}

pub(crate) struct SourceRegistry {
    file: PathBuf,
    state: Mutex<RegistryState>,
    operation: Mutex<()>,
}

struct RegistryState {
    stored: StoredRegistry,
    active: Option<transport::Connection>,
}

impl SourceRegistry {
    /// Load saved choices without connecting to them. A damaged or
    /// foreign-version registry stays untouched until the next explicit save.
    pub(crate) fn new(root: &Path) -> Self {
        let file = root.join(SOURCE_REGISTRY_FILE);
        let stored = load_stored_registry(&file);
        Self {
            file,
            state: Mutex::new(RegistryState {
                stored,
                active: None,
            }),
            operation: Mutex::new(()),
        }
    }

    pub(crate) fn operation(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.operation.try_lock().map_err(|_| Error::Busy)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, RegistryState>> {
        self.state.lock().map_err(|_| Error::IoFailed)
    }

    /// §7.2 `wallet_source_status`: the persisted list plus a live §4.2
    /// snapshot when a source is started. The capture bumps the source
    /// generation, which is precisely the "a newer capture expires older
    /// balance entries" behavior of the cache.
    pub(crate) fn status_report(&self) -> Result<SourceStatusReportDto> {
        let state = self.lock()?;
        let sources = transport::entries(&state.stored);
        let snapshot = match &state.active {
            Some(active) => active.status()?,
            None => None,
        };
        if snapshot.is_none() {
            let mut cache = cache_lock();
            cache.latest = None;
        }
        Ok(SourceStatusReportDto {
            sources,
            active_id: state.stored.active_id.clone(),
            snapshot,
        })
    }

    #[cfg(test)]
    pub(crate) fn save(&self, config: &SourceSaveConfig) -> Result<SourceStatusReportDto> {
        self.save_confirmed(config, |_, _| Ok(()))
    }

    /// Resolve the exact endpoint before asking for consent, including on
    /// saved-id selection. Keep the operation lease, never the state lock,
    /// while the native dialog is open. Cancellation leaves storage intact.
    pub(crate) fn save_confirmed(
        &self,
        config: &SourceSaveConfig,
        confirm: impl FnOnce(&str, bool) -> Result<()>,
    ) -> Result<SourceStatusReportDto> {
        let _operation = self.operation()?;
        let mut next = self.lock()?.stored.clone();
        let selected = transport::select(&mut next, config)?;
        if let Some(url) = &selected.url {
            confirm(url, selected.kind == KIND_NEXT)?;
        }
        persist_stored_registry(&self.file, &next)?;
        balance_cache_reset();
        {
            let mut state = self.lock()?;
            state.stored = next;
            state.active = None;
        }
        let connection = transport::connect(&self.file, &selected)?;
        let snapshot = connection.status()?;
        let mut state = self.lock()?;
        state.active = Some(connection);
        Ok(SourceStatusReportDto {
            sources: transport::entries(&state.stored),
            active_id: Some(selected.id),
            snapshot,
        })
    }

    /// §7.2 `watch_balance`: resolve the active source, read the exact
    /// balance with its stamp, and update the cache. Failures keep the
    /// previous value and mark it stale; with no previous value the answer
    /// is the explicit unknown (§4.2).
    #[cfg(test)]
    pub(crate) fn watch_balance_explicit(
        &self,
        address: &str,
        now: u64,
        explicit: bool,
    ) -> Result<BalanceReportDto> {
        self.watch_balance_authorized(address, now, explicit, true)
    }

    pub(crate) fn watch_balance_authorized(
        &self,
        address: &str,
        now: u64,
        explicit: bool,
        observed_account: bool,
    ) -> Result<BalanceReportDto> {
        let canonical = vault::checked_address(address)?;
        // The report comes from the CONFIGURED active source only; with no
        // started source there is no fallback read (§4.2 no automatic fallback without authorization)
        // and the cache decides what is shown.
        let mut state = self.lock()?;
        if let Some(active) = state.active.as_mut() {
            return active.read_balance(canonical, now, explicit, observed_account);
        }
        cache_mark_failure(&canonical);
        Ok(cached_balance_dto(&canonical))
    }

    pub(crate) fn supports_sponsorship(&self) -> Result<bool> {
        let state = self.lock()?;
        Ok(state
            .active
            .as_ref()
            .is_some_and(transport::Connection::supports_sponsorship))
    }

    /// §7.2 provider seam: resolve the gateway for a business command.
    /// `requested` must be the configured active source id when present;
    /// unknown ids are `NotFound`, a known-but-inactive id is
    /// `SourceUnavailable`, and with nothing started there is NO fallback
    /// (§4.2 no automatic fallback without authorization).
    pub(crate) fn gateway_for(
        &self,
        requested: Option<&str>,
    ) -> Result<Arc<dyn submit::TxGateway>> {
        let state = self.lock()?;
        state
            .active
            .as_ref()
            .ok_or(Error::SourceUnavailable)?
            .gateway(&state.stored, requested)
    }

    pub(crate) fn shutdown(&self) {
        if let Ok(mut state) = self.lock() {
            state.active = None;
        }
    }
}

fn parse_source_id(text: &str) -> Result<u64> {
    text.parse::<u64>().map_err(|_| Error::UnsupportedFormat)
}

fn source_entry_dtos(stored: &StoredRegistry) -> Vec<SourceEntryDto> {
    stored
        .sources
        .iter()
        .filter(|entry| matches!(entry.kind.as_str(), KIND_NEXT | KIND_LEGACY_READONLY))
        .map(|entry| SourceEntryDto {
            url: entry.url.clone(),
            id: entry.id.clone(),
            kind: entry.kind.clone(),
            label: entry.label.clone(),
            created_at: entry.created_at,
        })
        .collect()
}

fn load_stored_registry(path: &Path) -> StoredRegistry {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return StoredRegistry::empty();
    };
    if !meta.is_file() || meta.len() > SOURCE_REGISTRY_MAX_BYTES as u64 {
        return StoredRegistry::empty();
    }
    let Ok(bytes) = std::fs::read(path) else {
        return StoredRegistry::empty();
    };
    let Ok(parsed) = serde_json::from_slice::<StoredRegistry>(&bytes) else {
        return StoredRegistry::empty();
    };
    if parsed.version != SOURCE_REGISTRY_VERSION {
        return StoredRegistry::empty();
    }
    parsed
}

/// Atomic config publication: same-dir tempfile, fsync, replace rename,
/// parent fsync (the P1 vault durability pattern with replace semantics —
/// this file is our own config, not a user-picked destination).
fn persist_stored_registry(path: &Path, stored: &StoredRegistry) -> Result<()> {
    let parent = path.parent().ok_or(Error::IoFailed)?;
    std::fs::create_dir_all(parent).map_err(|_| Error::IoFailed)?;
    let bytes = serde_json::to_vec_pretty(stored).map_err(|_| Error::IoFailed)?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".nodesources-")
        .suffix(".tmp")
        .rand_bytes(8)
        .tempfile_in(parent)
        .map_err(|_| Error::IoFailed)?;
    temporary
        .write_all(&bytes)
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|_| Error::IoFailed)?;
    temporary.persist(path).map_err(|_| Error::IoFailed)?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| Error::DurabilityUnknown)?;
    #[cfg(not(unix))]
    let _ = std::fs::metadata(parent);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::account::public_identity;
    use crate::wallet::tx::journal::{DraftRecord, Evidence, Journal, TxStatus};
    use crate::wallet::tx::profile::{
        build_hac_v1_unsigned, parse_fee_decimal, UnsignedParams, DEVKIT_TEST_CHAIN_ID,
        DEVKIT_TEST_GENESIS_HASH, TX_SIGNING_WINDOW_SECS,
    };

    const NOW: u64 = 1_766_300_000;

    fn address_of(seed: u8) -> String {
        public_identity(&[seed; 32]).unwrap().address
    }

    fn watch_of(addresses: &[&str]) -> Vec<PublicAccount> {
        addresses
            .iter()
            .map(|address| PublicAccount {
                id: (*address).to_string(),
                address: (*address).to_string(),
                label: String::new(),
                kind: "watch",
            })
            .collect()
    }

    fn params(payer: &str, recipient: &str) -> DraftParams {
        DraftParams {
            profile: None,
            fee_payer: None,
            account_id: None,
            address: payer.to_string(),
            recipient: recipient.to_string(),
            amount_zhu: "125000000".to_string(), // 1.25 HAC, the §3.2 example
            fee_zhu: "100000".to_string(),       // 0.001 HAC
            timestamp_sec: Some(NOW),
        }
    }

    /// Insert a record with REAL hac-v1 unsigned bytes so the listing's
    /// recipient decode and review-id math run against genuine transactions.
    fn insert_record(
        journal: &Journal,
        draft_id: &str,
        account: &str,
        recipient: &str,
        created_at: u64,
    ) -> DraftRecord {
        let profile = profile::ChainProfile::devkit_test();
        let bytes = build_hac_v1_unsigned(
            &profile,
            &UnsignedParams {
                payer: field::Address::from_readable(
                    account,
                    sdk::mainnet_address_policy().context(),
                )
                .unwrap(),
                recipient: field::Address::from_readable(
                    recipient,
                    sdk::mainnet_address_policy().context(),
                )
                .unwrap(),
                amount: field::Amount::from("1.25").unwrap(),
                fee: field::Amount::from("0.001").unwrap(),
                timestamp: NOW,
            },
            NOW,
        )
        .unwrap();
        let unsigned = {
            let tx =
                sdk::decode_transaction(&bytes, sdk::mainnet_address_policy().context()).unwrap();
            review::unsigned_bytes_of(&tx)
        };
        let review_id = handoff::compute_review_id(
            profile.name,
            profile.chain_id,
            &profile.genesis_hash,
            &unsigned,
        );
        let record = DraftRecord {
            format_version: 2,
            draft_id: draft_id.to_string(),
            parent_draft_id: None,
            account: account.to_string(),
            profile: profile.name.to_string(),
            chain_id: profile.chain_id,
            genesis_hash: hex::encode(profile.genesis_hash),
            unsigned_bytes_hex: hex::encode(&unsigned),
            review_id_hex: hex::encode(review_id),
            tx_id: hex::encode([7u8; 32]),
            tx_hash: hex::encode([8u8; 32]),
            amount_zhu: 125_000_000,
            fee_zhu: 100_000,
            source_id: None,
            balance_height: None,
            created_at,
            status: TxStatus::Draft,
            history: Vec::new(),
            attempts: Vec::new(),
            signed_bytes: None,
        };
        journal.create(record).unwrap()
    }

    // --- policy error mapping -------------------------------------------------

    /// Every variant is mapped explicitly (no wildcard arm, so a future
    /// variant fails to compile until it is mapped on purpose).
    #[test]
    fn policy_error_mapping_covers_every_variant_with_frozen_codes() {
        use profile::PolicyError as P;
        let cases: Vec<(P, Error)> = vec![
            (P::AmountFormat("x".into()), Error::TxFormat),
            (P::AmountOverflow, Error::TxFormat),
            (P::AmountNotPositive, Error::TxFormat),
            (P::FeeOverCap, Error::TxFormat),
            (P::TxTooLarge, Error::TxTooLarge),
            (P::TimestampRange, Error::TxFormat),
            (P::TimeFuture, Error::TxExpired),
            (P::TimeStale, Error::TxExpired),
            (P::ChainMismatch, Error::ChainMismatch),
            (P::AddressPolicy("x".into()), Error::InvalidAccount),
            (P::SelfTransfer, Error::DraftConflict),
            (P::ActionShape("x".into()), Error::UnsupportedAction),
            (P::UnsupportedAction("x".into()), Error::UnsupportedAction),
            (P::TxFormat("x".into()), Error::TxFormat),
            (P::UnsignedMismatch("x".into()), Error::UnsignedMismatch),
            (P::DuplicateSignature, Error::DuplicateSignature),
            (P::UnknownSigner("x".into()), Error::NonSignerAccount),
            (P::SignatureInvalid("x".into()), Error::TxFormat),
            (P::InsufficientBalance, Error::InsufficientBalance),
            (P::Internal("x".into()), Error::IoFailed),
        ];
        for (policy, expected) in cases {
            assert_eq!(map_policy_error(policy), expected);
        }
    }

    /// `parse_fee_decimal` (the HAC-scale policy parser) reports over-cap
    /// fees as `FeeOverCap`; the command layer maps that to `TxFormat` (see
    /// the mapping docs for why `FeeChanged` stays reserved).
    #[test]
    fn fee_over_cap_is_fee_over_cap_then_tx_format() {
        let profile = profile::ChainProfile::devkit_test();
        assert_eq!(
            parse_fee_decimal("1.00000001", &profile),
            Err(profile::PolicyError::FeeOverCap)
        );
        assert_eq!(
            map_policy_error(profile::PolicyError::FeeOverCap),
            Error::TxFormat
        );
        // The zhu-scale fee input parses fine (100000001 zhu is a valid
        // u128); the CAP itself is enforced by draft_create, whose end-to-end
        // rejection is asserted in draft_create_rejection_paths.
        assert!(parse_zhu_decimal("100000001").is_ok());
        assert!(parse_fee_decimal("1", &profile).is_ok(), "cap inclusive");
    }

    // --- draft creation -------------------------------------------------------

    #[test]
    fn draft_create_happy_path_journals_and_ids_stay_consistent() {
        let dir = tempfile::tempdir().unwrap();
        let payer = address_of(11);
        let recipient = address_of(12);
        let accounts = watch_of(&[&payer]);

        let created =
            draft_create(&accounts, &params(&payer, &recipient), dir.path(), NOW).unwrap();

        // Draft id shape: 32 lowercase hex chars from 16 random bytes.
        assert_eq!(created.draft_id.len(), 32);
        assert!(created
            .draft_id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
        // Short code is exactly the review id prefix (§5.1).
        assert_eq!(created.review_id.len(), 64);
        assert_eq!(&created.review_id[..12], created.review_short_code);
        assert_eq!(created.chain_id, DEVKIT_TEST_CHAIN_ID.to_string());
        assert_eq!(created.genesis_hash, hex::encode(DEVKIT_TEST_GENESIS_HASH));
        // No balance cache is plumbed yet: explicitly unverified (§4.3).
        assert!(created.balance_unverified);

        // The unsigned bytes re-review under the frozen profile.
        let unsigned = hex::decode(&created.unsigned_hex).unwrap();
        let reviewed =
            review::review_hac_v1(&profile::ChainProfile::devkit_test(), &unsigned, NOW).unwrap();
        assert!(!reviewed.complete(), "unsigned draft has no signatures");
        assert_eq!(reviewed.recipient().to_readable(), recipient);
        assert_eq!(reviewed.chain_id(), DEVKIT_TEST_CHAIN_ID);
        assert_eq!(reviewed.timestamp(), NOW);
        // The stored review id is the §5.1 recomputation, not a claim.
        assert_eq!(
            handoff::compute_review_id(
                "hac-v1",
                DEVKIT_TEST_CHAIN_ID,
                &DEVKIT_TEST_GENESIS_HASH,
                &unsigned
            ),
            reviewed_fingerprint(&created.review_id)
        );
        // The §3.3 protocol hashes come from the same review.
        let journal = Journal::open(dir.path()).unwrap();
        let record = journal.get(&created.draft_id).unwrap();
        assert_eq!(record.status, TxStatus::Draft);
        assert_eq!(record.account, payer);
        assert_eq!(record.amount_zhu, 125_000_000);
        assert_eq!(record.fee_zhu, 100_000);
        assert_eq!(record.unsigned_bytes_hex, created.unsigned_hex);
        assert_eq!(record.review_id_hex, created.review_id);
        assert_eq!(record.tx_id, hex::encode(reviewed.id()));
        assert_eq!(record.tx_hash, hex::encode(reviewed.hash()));
        assert_eq!(record.created_at, NOW);
        assert!(record.history.is_empty() && record.attempts.is_empty());
        assert!(record.source_id.is_none() && record.balance_height.is_none());
    }

    fn reviewed_fingerprint(review_id_hex: &str) -> [u8; 32] {
        hex::decode(review_id_hex).unwrap().try_into().unwrap()
    }

    #[test]
    fn draft_create_uses_host_time_and_explicit_timestamps() {
        let dir = tempfile::tempdir().unwrap();
        let payer = address_of(11);
        let recipient = address_of(12);
        let accounts = watch_of(&[&payer]);

        // Missing timestamp: the host clock reading is used verbatim. The
        // journal handle is scoped: its flock must be released before the
        // next draft_create opens its own journal.
        let mut p = params(&payer, &recipient);
        p.timestamp_sec = None;
        let created = draft_create(&accounts, &p, dir.path(), NOW + 41).unwrap();
        {
            let journal = Journal::open(dir.path()).unwrap();
            let bytes = hex::decode(&created.unsigned_hex).unwrap();
            let reviewed =
                review::review_hac_v1(&profile::ChainProfile::devkit_test(), &bytes, NOW + 41)
                    .unwrap();
            assert_eq!(reviewed.timestamp(), NOW + 41);
            assert_eq!(journal.get(&created.draft_id).unwrap().created_at, NOW + 41);
        }

        // Explicit timestamp inside the +24h window: accepted as-is.
        let mut p = params(&payer, &recipient);
        p.timestamp_sec = Some(NOW + TX_SIGNING_WINDOW_SECS);
        let created = draft_create(&accounts, &p, dir.path(), NOW).unwrap();
        let bytes = hex::decode(&created.unsigned_hex).unwrap();
        let reviewed =
            review::review_hac_v1(&profile::ChainProfile::devkit_test(), &bytes, NOW).unwrap();
        assert_eq!(reviewed.timestamp(), NOW + TX_SIGNING_WINDOW_SECS);
    }

    #[test]
    fn draft_create_rejection_paths() {
        let dir = tempfile::tempdir().unwrap();
        let payer = address_of(11);
        let recipient = address_of(12);
        let other = address_of(13);
        let accounts = watch_of(&[&payer]);

        // Bad amount decimals (format, overflow, zero).
        for bad in ["1.2.3", "", "-1", "1e3", "abc"] {
            let mut p = params(&payer, &recipient);
            p.amount_zhu = bad.to_string();
            assert!(
                matches!(
                    draft_create(&accounts, &p, dir.path(), NOW),
                    Err(Error::TxFormat)
                ),
                "amount {bad:?} must reject as tx_format"
            );
        }
        // Overflow beyond u128 zhu is still a rejected decimal (tx_format).
        let mut p = params(&payer, &recipient);
        p.amount_zhu = "3".repeat(40);
        assert!(matches!(
            draft_create(&accounts, &p, dir.path(), NOW),
            Err(Error::TxFormat)
        ));
        // Zero is not a transfer.
        let mut p = params(&payer, &recipient);
        p.amount_zhu = "0".to_string();
        assert!(matches!(
            draft_create(&accounts, &p, dir.path(), NOW),
            Err(Error::TxFormat)
        ));

        // Fee over the local absolute cap (1 HAC = 100000000 zhu).
        let mut p = params(&payer, &recipient);
        p.fee_zhu = "100000001".to_string();
        assert!(matches!(
            draft_create(&accounts, &p, dir.path(), NOW),
            Err(Error::TxFormat)
        ));

        // Unknown payer account: nothing is created.
        let mut p = params(&recipient, &recipient);
        p.account_id = None;
        assert!(matches!(
            draft_create(&accounts, &p, dir.path(), NOW),
            Err(Error::NotFound)
        ));

        // Account id that does not match the address.
        let mut p = params(&payer, &recipient);
        p.account_id = Some(other.clone());
        assert!(matches!(
            draft_create(&accounts, &p, dir.path(), NOW),
            Err(Error::InvalidAccount)
        ));

        // Malformed recipient.
        let mut p = params(&payer, &recipient);
        p.recipient = "not an address".to_string();
        assert!(matches!(
            draft_create(&accounts, &p, dir.path(), NOW),
            Err(Error::InvalidAccount)
        ));

        // Self-transfer: recipient == payer.
        assert!(matches!(
            draft_create(&accounts, &params(&payer, &payer), dir.path(), NOW),
            Err(Error::DraftConflict)
        ));

        // Timestamp more than 24h ahead: rejected at build (§3.1.5).
        let mut p = params(&payer, &recipient);
        p.timestamp_sec = Some(NOW + TX_SIGNING_WINDOW_SECS + 1);
        assert!(matches!(
            draft_create(&accounts, &p, dir.path(), NOW),
            Err(Error::TxExpired)
        ));

        // Timestamp beyond the wire u40 range.
        let mut p = params(&payer, &recipient);
        p.timestamp_sec = Some((1u64 << 40) + 1);
        assert!(matches!(
            draft_create(&accounts, &p, dir.path(), NOW),
            Err(Error::TxFormat)
        ));

        // Nothing above may have left a record behind.
        let journal = Journal::open(dir.path()).unwrap();
        assert!(journal
            .list(&journal::ListFilter::default())
            .unwrap()
            .is_empty());
    }

    // --- export ----------------------------------------------------------------

    fn known_profiles(profile: &str) -> bool {
        profile == "hac-v1" || profile == "hac-sponsored-v1"
    }

    #[test]
    fn export_roundtrip_binds_draft_id_and_unsigned_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let payer = address_of(11);
        let recipient = address_of(12);
        let accounts = watch_of(&[&payer]);
        let created =
            draft_create(&accounts, &params(&payer, &recipient), dir.path(), NOW).unwrap();

        let out = tempfile::tempdir().unwrap();
        let file = out.path().join(format!("{}.hacunsigned", created.draft_id));
        tx_export(dir.path(), &created.draft_id, &file, NOW + 1).unwrap();

        // §5.2.1: a re-export never changes time or transaction; the same
        // path refuses with a destination conflict instead of overwriting.
        let before = std::fs::read(&file).unwrap();
        assert!(matches!(
            tx_export(dir.path(), &created.draft_id, &file, NOW + 999),
            Err(Error::DestinationExists)
        ));
        assert_eq!(std::fs::read(&file).unwrap(), before);

        let shell = handoff::parse_shell_bytes(&before, &known_profiles).unwrap();
        let unsigned = hex::decode(&created.unsigned_hex).unwrap();
        assert_eq!(shell.tx_bytes, unsigned);
        assert_eq!(shell.stage, handoff::Stage::Unsigned);
        assert_eq!(shell.profile, "hac-v1");
        assert_eq!(shell.chain_id, DEVKIT_TEST_CHAIN_ID);
        assert_eq!(shell.genesis_hash, DEVKIT_TEST_GENESIS_HASH);
        let id_bytes: [u8; 16] = hex::decode(&created.draft_id).unwrap().try_into().unwrap();
        assert_eq!(shell.draft_id, Some(id_bytes), "shell binds the draft id");
        // Serialized shells are deterministic (§5.1 stable key order).
        assert_eq!(shell.to_shell_bytes().unwrap(), before);

        // Success moved the draft to AwaitingSignature with file evidence.
        let journal = Journal::open(dir.path()).unwrap();
        let record = journal.get(&created.draft_id).unwrap();
        assert_eq!(record.status, TxStatus::AwaitingSignature);
        assert_eq!(record.history.len(), 1);
        assert_eq!(record.history[0].evidence, Evidence::FileExported);
        assert_eq!(record.history[0].from, TxStatus::Draft);
        assert_eq!(record.history[0].to, TxStatus::AwaitingSignature);
    }

    #[test]
    fn export_twice_to_the_same_path_is_a_conflict_not_an_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let payer = address_of(11);
        let recipient = address_of(12);
        let accounts = watch_of(&[&payer]);
        let created =
            draft_create(&accounts, &params(&payer, &recipient), dir.path(), NOW).unwrap();

        let out = tempfile::tempdir().unwrap();
        let file = out.path().join(format!("{}.hacunsigned", created.draft_id));
        tx_export(dir.path(), &created.draft_id, &file, NOW).unwrap();
        let first = std::fs::read(&file).unwrap();

        assert!(matches!(
            tx_export(dir.path(), &created.draft_id, &file, NOW + 1),
            Err(Error::DestinationExists)
        ));
        assert_eq!(std::fs::read(&file).unwrap(), first, "no silent overwrite");
        // The draft stays in AwaitingSignature and re-export stays possible
        // to a different path (§5.2.1).
        let other = out.path().join("again.hacunsigned");
        tx_export(dir.path(), &created.draft_id, &other, NOW + 2).unwrap();
        assert_eq!(std::fs::read(&other).unwrap(), first);
    }

    #[cfg(unix)]
    #[test]
    fn export_failure_keeps_the_draft_untouched() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let payer = address_of(11);
        let recipient = address_of(12);
        let accounts = watch_of(&[&payer]);
        let created =
            draft_create(&accounts, &params(&payer, &recipient), dir.path(), NOW).unwrap();

        let out = tempfile::tempdir().unwrap();
        let readonly = out.path().join("readonly");
        std::fs::create_dir(&readonly).unwrap();
        std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o500)).unwrap();
        let file = readonly.join(format!("{}.hacunsigned", created.draft_id));

        assert!(matches!(
            tx_export(dir.path(), &created.draft_id, &file, NOW),
            Err(Error::IoFailed)
        ));
        let journal = Journal::open(dir.path()).unwrap();
        let record = journal.get(&created.draft_id).unwrap();
        assert_eq!(record.status, TxStatus::Draft, "export failure keeps draft");
        assert!(record.history.is_empty());
        std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn export_rejects_unknown_ids_and_statuses_beyond_the_unsigned_stage() {
        let dir = tempfile::tempdir().unwrap();
        let payer = address_of(11);
        let recipient = address_of(12);
        let accounts = watch_of(&[&payer]);
        let created =
            draft_create(&accounts, &params(&payer, &recipient), dir.path(), NOW).unwrap();

        let out = tempfile::tempdir().unwrap();
        let missing = out.path().join("missing.hacunsigned");
        assert!(matches!(
            tx_export(
                dir.path(),
                "0123456789abcdef0123456789abcdef",
                &missing,
                NOW
            ),
            Err(Error::DraftNotFound)
        ));

        // Archived drafts are terminal for export. The journal holds an
        // exclusive flock for its lifetime, so it must be dropped before the
        // command (which opens its own journal) can run.
        {
            let journal = Journal::open(dir.path()).unwrap();
            journal
                .transition(
                    &created.draft_id,
                    TxStatus::AwaitingSignature,
                    NOW,
                    Evidence::FileExported,
                )
                .unwrap();
            journal
                .archive(&created.draft_id, NOW + 1, Evidence::UserConfirmed)
                .unwrap();
        }
        let file = out.path().join("archived.hacunsigned");
        assert!(matches!(
            tx_export(dir.path(), &created.draft_id, &file, NOW + 2),
            Err(Error::DraftConflict)
        ));
        assert!(!file.exists());
    }

    // --- listing ---------------------------------------------------------------

    #[test]
    fn tx_list_maps_records_and_contacts() {
        let dir = tempfile::tempdir().unwrap();
        let payer = address_of(11);
        let payer2 = address_of(21);
        let r1 = address_of(12);
        let r2 = address_of(13);
        {
            let journal = Journal::open(dir.path()).unwrap();
            insert_record(&journal, &"aa".repeat(16), &payer, &r1, 100);
            insert_record(&journal, &"bb".repeat(16), &payer, &r2, 200);
            insert_record(&journal, &"cc".repeat(16), &payer2, &r1, 300);
        }

        let report = tx_list(dir.path(), TxListFilter::default()).unwrap();
        assert_eq!(report.records.len(), 3);
        // Contacts: distinct recipients across the listed records, most
        // recent first.
        assert_eq!(report.contacts, vec![r1.clone(), r2.clone()]);

        // Row shape on a real record.
        let row = report
            .records
            .iter()
            .find(|row| row.draft_id == "aa".repeat(16))
            .unwrap();
        assert_eq!(row.account, payer);
        assert_eq!(row.recipient, r1);
        assert_eq!(row.amount_zhu, "125000000");
        assert_eq!(row.fee_zhu, "100000");
        assert_eq!(row.status, tx_status_dto(TxStatus::Draft));
        assert_eq!(row.created_at, 100);
        let json = serde_json::to_value(row).unwrap();
        assert_eq!(json["txId"], hex::encode([7u8; 32]));
        assert_eq!(json["txHash"], hex::encode([8u8; 32]));
        assert_eq!(&row.review_id[..12], row.review_short_code);
        assert_eq!(row.confirmations, None);
        assert_eq!(row.included_height, None);
        assert_eq!(row.last_error, None);
        assert!(row.parent_draft_id.is_none());
        // History always starts with the creation event.
        assert_eq!(row.history.len(), 1);
        assert_eq!(row.history[0].status, TxStatusDto::Draft);
        assert_eq!(row.history[0].at, 100);
        assert_eq!(row.history[0].source, "local");

        // Account filter (canonical address form).
        let filtered = tx_list(
            dir.path(),
            TxListFilter {
                account: Some(payer.clone()),
                statuses: None,
            },
        )
        .unwrap();
        assert_eq!(filtered.records.len(), 2);
        assert!(filtered.records.iter().all(|row| row.account == payer));
        // Contacts follow the filter (this account's records only).
        assert_eq!(filtered.contacts, vec![r2, r1]);

        // Status filter with the UI spellings.
        let drafts = tx_list(
            dir.path(),
            TxListFilter {
                account: None,
                statuses: Some(vec!["draft".to_string()]),
            },
        )
        .unwrap();
        assert_eq!(drafts.records.len(), 3);
        let confirmed = tx_list(
            dir.path(),
            TxListFilter {
                account: None,
                statuses: Some(vec!["confirmed".to_string()]),
            },
        )
        .unwrap();
        assert!(confirmed.records.is_empty());

        // Unknown status spelling is a rejected request.
        let bad = tx_list(
            dir.path(),
            TxListFilter {
                account: None,
                statuses: Some(vec!["pending".to_string()]),
            },
        );
        assert!(matches!(bad, Err(Error::TxFormat)));

        // Unknown account filter matches nothing.
        let none = tx_list(
            dir.path(),
            TxListFilter {
                account: Some(address_of(99)),
                statuses: None,
            },
        )
        .unwrap();
        assert!(none.records.is_empty() && none.contacts.is_empty());
    }

    fn tx_status_dto(status: TxStatus) -> TxStatusDto {
        TxStatusDto::from(status)
    }

    #[test]
    fn contacts_are_most_recent_first_and_capped() {
        let dir = tempfile::tempdir().unwrap();
        let payer = address_of(11);
        {
            // The journal's flock must be released before tx_list opens its
            // own journal handle.
            let journal = Journal::open(dir.path()).unwrap();
            for index in 0..25u8 {
                let recipient = address_of(30 + index);
                let id = format!("{index:02}{:030}", 0);
                insert_record(&journal, &id, &payer, &recipient, 1000 + u64::from(index));
            }
        }
        let report = tx_list(dir.path(), TxListFilter::default()).unwrap();
        assert_eq!(report.records.len(), 25);
        assert_eq!(report.contacts.len(), 20);
        // Newest recipient first: seed 49 (created 1049) down to seed 30.
        assert_eq!(report.contacts[0], address_of(30 + 24));
        assert_eq!(report.contacts[19], address_of(30 + 5));
        // Distinct, in strictly descending creation order.
        for pair in report.contacts.windows(2) {
            assert_ne!(pair[0], pair[1]);
        }
    }

    #[test]
    fn last_error_comes_from_rejected_attempts_and_history_tracks_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let payer = address_of(11);
        let recipient = address_of(12);
        {
            let journal = Journal::open(dir.path()).unwrap();
            let created = insert_record(&journal, &"dd".repeat(16), &payer, &recipient, 100);
            // Drive to ReadyToBroadcast, then record a rejected attempt.
            journal
                .transition(
                    &created.draft_id,
                    TxStatus::AwaitingSignature,
                    101,
                    Evidence::FileExported,
                )
                .unwrap();
            journal
                .transition(
                    &created.draft_id,
                    TxStatus::PartiallySigned,
                    102,
                    Evidence::SignatureImported,
                )
                .unwrap();
            journal
                .transition(
                    &created.draft_id,
                    TxStatus::ReadyToBroadcast,
                    103,
                    Evidence::SignatureImported,
                )
                .unwrap();
            journal
                .record_attempt(
                    &created.draft_id,
                    journal::SubmitAttempt {
                        at: 104,
                        source_id: "node-n1".to_string(),
                        tx_id: created.tx_id.clone(),
                        slot_sha256: None,
                        bytes_sent_hex: None,
                        outcome: journal::AttemptOutcome::Rejected("insufficient_balance".into()),
                    },
                )
                .unwrap();
        }
        let report = tx_list(dir.path(), TxListFilter::default()).unwrap();
        let row = &report.records[0];
        assert_eq!(row.status, tx_status_dto(TxStatus::ReadyToBroadcast));
        assert_eq!(row.last_error.as_deref(), Some("insufficient_balance"));
        assert_eq!(row.history.len(), 4);
        assert_eq!(row.history[1].status, TxStatusDto::AwaitingSignature);
        assert_eq!(row.history[1].source, "local");
        assert_eq!(row.history[3].status, TxStatusDto::ReadyToBroadcast);
    }

    // --- authorization and helpers ----------------------------------------------

    #[test]
    fn ipc_authorization_rejects_every_window_but_main() {
        assert_eq!(authorize_window("main", MAIN_WINDOW), Ok(()));
        for label in ["offline", "explorer", "", "Main", "main2"] {
            assert!(
                matches!(authorize_window(label, MAIN_WINDOW), Err(Error::Forbidden)),
                "window {label:?} must not call main-window tx commands"
            );
        }
    }

    #[test]
    fn zhu_decimal_parsing_is_strict() {
        for good in ["1", "125000000", "340282366920938463463374607431768211455"] {
            assert!(parse_zhu_decimal(good).is_ok(), "{good:?} accepts");
        }
        // Zero is not a positive amount.
        assert_eq!(
            parse_zhu_decimal("0"),
            Err(profile::PolicyError::AmountNotPositive)
        );
        for bad in [
            "", " 1", "1 ", "1.0", "+1", "-1", "1e3", "0x10", "١٢٣", "abc", "1,1",
        ] {
            assert!(
                matches!(
                    parse_zhu_decimal(bad),
                    Err(profile::PolicyError::AmountFormat(_))
                ),
                "{bad:?} rejects"
            );
        }
        // Beyond u128: overlong digit strings overflow.
        assert_eq!(
            parse_zhu_decimal(&"9".repeat(40)),
            Err(profile::PolicyError::AmountOverflow)
        );
        assert_eq!(
            parse_zhu_decimal(&"1".repeat(41)),
            Err(profile::PolicyError::AmountFormat("1".repeat(41)))
        );
    }

    #[test]
    fn resolve_payer_requires_a_known_watch_account() {
        let payer = address_of(11);
        let accounts = watch_of(&[&payer]);
        let mut p = params(&payer, &address_of(12));
        assert_eq!(resolve_payer(&accounts, &p).unwrap(), payer);
        p.account_id = Some(format!(" {payer} "));
        assert_eq!(resolve_payer(&accounts, &p).unwrap(), payer, "trimmed id");
        p.address = format!(" {payer} ");
        assert_eq!(
            resolve_payer(&accounts, &p).unwrap(),
            payer,
            "trimmed address"
        );
        p.address = address_of(12);
        assert!(matches!(resolve_payer(&accounts, &p), Err(Error::NotFound)));
        let mut p = params(&payer, &address_of(12));
        p.account_id = Some(address_of(12));
        assert!(matches!(
            resolve_payer(&accounts, &p),
            Err(Error::InvalidAccount)
        ));
    }
}

// ===========================================================================
#[cfg(test)]
mod source_tests {
    use super::*;
    /// The balance cache is process-global; every test in this module that
    /// touches it (directly or through a registry save / status capture)
    /// takes this lock so parallel tests cannot interleave resets. It is a
    /// DIFFERENT mutex than BALANCE_CACHE, so holding it never deadlocks a
    /// nested cached_balance read.
    static SOURCE_TEST_SERIAL: Mutex<()> = Mutex::new(());

    pub(super) fn serial() -> std::sync::MutexGuard<'static, ()> {
        SOURCE_TEST_SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn source_of(seed: u8) -> String {
        crate::wallet::account::public_identity(&[seed; 32])
            .unwrap()
            .address
    }

    // --- registry persistence ------------------------------------------------

    #[test]
    fn production_profiles_never_reinterpret_test_requests() {
        for payments in [false, true] {
            for name in [profile::PROFILE_HAC_V1, profile::PROFILE_SPONSORED_V1, ""] {
                assert!(matches!(
                    enabled_profile(name, payments, false),
                    Err(Error::UnsupportedFormat)
                ));
            }
            assert_eq!(
                enabled_profile(profile::MAINNET, payments, false).is_ok(),
                payments
            );
        }
    }

    #[test]
    fn production_registry_rejects_test_sources_and_preserves_saved_ids() {
        let _serial = serial();
        let mut stored: StoredRegistry = serde_json::from_str(r#"{
            "version":1,"activeId":"1","sources":[
                {"id":"1","kind":"embedded-devkit","label":"fixture","createdAt":1},
                {"id":"2","kind":"next-http","url":"http://127.0.0.1:8082","label":"next","createdAt":2},
                {"id":"3","kind":"legacy-http-readonly","url":"http://127.0.0.1:8083","label":"old","createdAt":3}
            ]
        }"#).unwrap();
        let config = |json: &str| serde_json::from_str::<SourceSaveConfig>(json).unwrap();
        let visible = source_entry_dtos(&stored);
        assert_eq!(
            visible
                .iter()
                .map(|row| row.id.as_str())
                .collect::<Vec<_>>(),
            ["2", "3"]
        );
        for request in [
            "{}",
            r#"{"id":"1"}"#,
            r#"{"kind":"embedded-devkit"}"#,
            r#"{"id":"1","kind":"next-http","url":"http://127.0.0.1:8082"}"#,
            r#"{"kind":"foreign"}"#,
        ] {
            assert!(matches!(
                stored.select(&config(request)),
                Err(Error::UnsupportedFormat)
            ));
            assert_eq!(stored.active_id.as_deref(), Some("1"));
            assert_eq!(stored.sources.len(), 3);
        }
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join(SOURCE_REGISTRY_FILE);
        persist_stored_registry(&file, &stored).unwrap();
        let registry = SourceRegistry::new(root.path());
        assert!(registry.status_report().unwrap().snapshot.is_none());
        assert!(matches!(
            registry.gateway_for(None),
            Err(Error::SourceUnavailable)
        ));
        let saved = std::fs::read(&file).unwrap();
        for (id, next, url) in [
            ("2", true, "http://127.0.0.1:8082"),
            ("3", false, "http://127.0.0.1:8083"),
        ] {
            let request = config(&format!(r#"{{"id":"{id}"}}"#));
            let resolved = stored.select(&request).unwrap();
            assert_eq!(resolved.id, id);
            assert_eq!(resolved.url.as_deref(), Some(url));
            let result = registry.save_confirmed(&request, |actual, payment_candidate| {
                assert_eq!((actual, payment_candidate), (url, next));
                Err(Error::Cancelled)
            });
            assert!(matches!(result, Err(Error::Cancelled)));
            assert_eq!(std::fs::read(&file).unwrap(), saved);
            assert!(registry.status_report().unwrap().snapshot.is_none());
        }
        assert!(!root.path().join("wallet-node").exists());
        assert_eq!(stored.sources[0].kind, "embedded-devkit");
    }

    /// Save validation: remote URL shapes and foreign kinds are rejected at
    /// the dedicated configuration command's boundary (§4.2).
    #[test]
    fn save_rejects_urls_and_foreign_kinds() {
        let _serial = serial();
        // A URL must be explicit, credential-free, and include a port.
        assert!(validate_legacy_url("http://node.example.invalid").is_err());
        assert!(validate_legacy_url("ftp://localhost:8081").is_err());
        assert!(validate_legacy_url("http://user@localhost:8081").is_err());
        assert!(validate_legacy_url("http://localhost:8081?x=x").is_err());
        assert!(serde_json::from_str::<SourceSaveConfig>(
            r#"{"id":"1","endpoint":"https://example.invalid"}"#
        )
        .is_err());

        // A hand-edited registry row of a foreign kind is hidden and never
        // startable.
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join(SOURCE_REGISTRY_FILE);
        std::fs::write(
            &file,
            format!(
                r#"{{"version":{},"sources":[{{"id":"1","kind":"remote-url","label":"x","createdAt":1}}],"activeId":null}}"#,
                SOURCE_REGISTRY_VERSION
            ),
        )
        .unwrap();
        let registry = SourceRegistry::new(root.path());
        assert!(registry.status_report().unwrap().sources.is_empty());
        let config = SourceSaveConfig {
            kind: None,
            url: None,
            locale: None,
            id: Some("1".to_owned()),
            label: None,
        };
        assert!(matches!(
            registry.save(&config),
            Err(Error::UnsupportedFormat)
        ));
        assert!(matches!(
            registry.gateway_for(Some("1")),
            Err(Error::SourceUnavailable)
        ));
    }

    /// floor_fee_zhu: exact ceil conversion with overflow safety.
    #[test]
    fn floor_fee_conversion_is_exact_and_safe() {
        assert_eq!(floor_fee_zhu(0, 512), Some(0));
        assert_eq!(floor_fee_zhu(1, 512), Some(1)); // 512 shuo -> 1 zhu (ceil)
        assert_eq!(floor_fee_zhu(99_999_999, 1), Some(1));
        assert_eq!(floor_fee_zhu(100_000_000, 1), Some(1));
        assert_eq!(floor_fee_zhu(100_000_001, 1), Some(2));
        // The largest inputs stay exact: u64 * usize never overflows u128,
        // so the checked path cannot wrap.
        let expected = (u128::from(u64::MAX) * 512).div_ceil(100_000_000);
        assert_eq!(floor_fee_zhu(u64::MAX, 512), Some(expected));
    }

    #[test]
    fn legacy_balance_uses_explicit_read_only_url_and_never_becomes_devkit_gateway() {
        use std::{
            io::{BufRead, BufReader, Write},
            net::TcpListener,
        };
        let _serial = serial();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let addr = source_of(91);
        let expected = format!("GET /query/balance?address={addr}&coinkind=h&unit=fin HTTP/1.1");
        let server = std::thread::spawn(move || {
            for (path, status, body) in [
                (
                    "GET /status HTTP/1.1".to_owned(),
                    "200 OK",
                    r#"{"chain_id":0,"height":123}"#,
                ),
                (
                    expected.clone(),
                    "200 OK",
                    r#"{"ret":0,"list":[{"hacash":"125:246"}]}"#,
                ),
                (expected, "302 Found", ""),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line.trim_end(), path);
                loop {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nLocation: /must-not-follow\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let root = tempfile::tempdir().unwrap();
        let registry = SourceRegistry::new(root.path());
        let report = registry
            .save(&SourceSaveConfig {
                id: None,
                kind: Some(KIND_LEGACY_READONLY.into()),
                url: Some(url),
                label: None,
                locale: None,
            })
            .unwrap();
        let snapshot = report.snapshot.unwrap();
        assert_eq!(snapshot.chain_id, "0");
        assert_eq!(snapshot.tip_height, Some(123));
        assert!(!snapshot.synced);
        assert!(!snapshot.chain_identity_verified);
        assert!(snapshot.genesis_hash.is_empty());
        assert_eq!(snapshot.capabilities, vec!["balance"]);
        assert!(!registry.supports_sponsorship().unwrap());
        assert!(matches!(
            registry.gateway_for(None),
            Err(Error::SourceUnavailable)
        ));
        assert_eq!(
            registry
                .watch_balance_explicit(&addr, 10, false)
                .unwrap()
                .state,
            BALANCE_STATE_UNKNOWN
        );
        let amount = registry.watch_balance_explicit(&addr, 11, true).unwrap();
        assert_eq!(amount.amount_zhu, "125000000");
        assert_eq!(amount.height, None);
        assert_eq!(amount.wire_amount.as_deref(), Some("125:246"));
        let stale = registry.watch_balance_explicit(&addr, 12, true).unwrap();
        assert_eq!(stale.state, BALANCE_STATE_STALE);
        assert_eq!(stale.amount_zhu, "125000000");
        server.join().unwrap();
    }
}
