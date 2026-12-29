//! Submission engine and confirmation tracking (WALLET-P2-PLAN.md §7; tasks
//! T07/T08 core, V09/V10 logic level).
//!
//! Layering decision (documented in docs/status/c2-submit.md): this module
//! is written against a LOCAL gateway trait, [`TxGateway`], a narrow mirror
//! of the pinned `NodeSource` contract that agent a2 is implementing in
//! `node.rs`. `node.rs` is a stub in this worktree, so referencing its
//! (not-yet-existing) types here would break the build and cause merge
//! conflicts. The command layer resolves a `TxGateway` from a provider
//! registry; when the real adapter lands, the command layer either
//! implements `TxGateway for NodeSource` or wraps it in a one-file adapter —
//! no signature here changes. The type shapes follow the pinned contract
//! (`SubmitOutcome::{Accepted{relay}, KnownDuplicate, Rejected, Unknown}`,
//! `LookupReport::{InPool, Confirmed, NotSeen, Unavailable}`,
//! `SourceSnapshot`, `FeeQuote`, balance with provenance, preflight with an
//! explicit unsupported case); `SourceId` is a plain owned `String` until
//! a2's type exists.
//!
//! Engine rules (§7.1); all times are injected parameters — no clock reads:
//! - per transaction identity single-flight (chain id + transaction ID): one send
//!   and one in-flight query per identity across windows (§7.1 mutual exclusion per
//!   transaction identity); cross-process is covered by the journal's directory flock (a
//!   second process cannot even open the journal).
//! - [`SubmitEngine::prepare`] re-verifies EVERYTHING (record status,
//!   unsigned bytes byte-equality, clean review, chain identity, current
//!   fee floor, balance, signatures complete), then persists the attempt
//!   row WITH the actual bytes to send (`AttemptOutcome::NoResponse`
//!   meaning "recorded, send not yet confirmed" — the frozen
//!   `AttemptOutcome` set has no pending variant; recorded gap in
//!   docs/status/a4-journal.md), THEN transitions ReadyToBroadcast →
//!   Submitting, per §7.1 persist the attempt ID and the actual bytes to send before entering Submitting.
//! - [`SubmitEngine::send`] performs EXACTLY ONE `gateway.submit` call per
//!   attempt, under the single-flight guard. Accepted → Submitted (+ `Sent`
//!   attempt row, `NodeResponse` evidence); KnownDuplicate → Submitted +
//!   immediate recheck (not counted as a second transaction); Rejected → Rejected (+ reason; a
//!   defensive "earlier undecided attempts exist" note when history has
//!   undecided rows); gateway error/timeout → Unknown (result unknown); post-
//!   response journal write failure → `ReceiptLost` attempt row + Unknown.
//!   A send is only ever issued for a prepared attempt: the record must be
//!   Submitting AND its last attempt row must carry the persisted bytes.
//! - [`SubmitEngine::recheck`] maps InPool/Confirmed/NotSeen/Unavailable
//!   per §7.1: a lookup that finds nothing must not be marked as failed; a previously confirmed record that
//!   cannot be re-verified gets the "last confirmed, currently unverified" marker in the
//!   confirm side index. DEVIATION (frozen journal edge table): Unknown +
//!   InPool stays Unknown — the merged transition table has no
//!   Unknown→Submitted edge; the pool sighting is recorded in the side
//!   index and the returned outcome, and re-confirmation happens through
//!   the legal Unknown→Confirmed edge once canonical evidence arrives.
//! - [`SubmitEngine::observe_head`] re-verifies a Confirmed record on each
//!   new head: same inclusion block → keep Confirmed (refresh counts);
//!   inclusion provably gone (NotSeen at a covering height, or re-included
//!   at a DIFFERENT block) → Confirmed → Unknown with `Evidence::Reorg`
//!   keeping the old evidence, then — with fresh canonical evidence in
//!   hand — Unknown → Confirmed again. A source whose head is BEHIND the
//!   recorded inclusion never triggers a reorg (a lagging head is not marked as a reorg).
//! - [`SubmitEngine::recover`] (restart): recheck Submitting/Unknown
//!   records first, NEVER auto-resend (look up first after a restart). Submitting records
//!   become Unknown unless the recheck proves pool/chain presence; records
//!   whose last attempt used a different source are skipped (switching sources cancels the old
//!   broadcast confirmation).
//! - [`SubmitEngine::retry_send`] resends the EXACT stored bytes and is
//!   refused unless the caller passes a `LookupReport::NotSeen` from a
//!   trusted+synced source (offer to resend the original only after an explicit not-seen check on a trusted, synced source);
//!   no fee bump, no re-sign, no timestamp change (no automatic fee increase).
//!
//! Confirmation math and the working side index live in [`super::confirm`];
//! the journal's `ChainObserved` history rows stay the durable evidence.

#![allow(dead_code)] // recover/observe_head/retry_send await the polling/UI wave (removed at T11)

use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
};

use base::types::TxSign as _;

use super::super::{Error, Result};
use super::confirm::{
    confirmations_of, inclusion_from_history, ConfirmStore, Inclusion, LookupState, ObserveState,
};
use super::journal::{AttemptOutcome, DraftRecord, Evidence, Journal, SubmitAttempt, TxStatus};
use super::profile::{check_spend, PolicyError, SpendCheck};

/// Local mirror of the pinned NodeSource contract (§4.2). See the module
/// docs for the layering rationale. All methods are synchronous; the
/// command layer runs them inside `spawn_blocking` with the timeouts and
/// response-size limits owned by the future node adapter.
pub(crate) trait TxGateway: Send + Sync {
    /// Stable identifier of the configured source (pinned `id()`).
    fn source_id(&self) -> &str;
    /// Chain identity + tip + sync state (pinned `snapshot()`).
    fn snapshot(&self) -> std::result::Result<SourceSnapshot, TxNodeError>;
    /// Exact balance with provenance (pinned `balance(addr)`).
    fn balance(&self, address: &str) -> std::result::Result<BalanceReport, TxNodeError>;
    /// Fee floor/suggestion for a signed size (pinned `fee_quote`).
    fn fee_quote(&self, signed_size: usize) -> std::result::Result<FeeQuote, TxNodeError>;
    /// Preflight of already-signed bytes (pinned `preflight`).
    fn preflight(&self, signed: &[u8]) -> std::result::Result<PreflightReport, TxNodeError>;
    /// Submit signed bytes (pinned `submit`).
    fn submit(&self, signed: &[u8]) -> std::result::Result<SubmitOutcome, TxNodeError>;
    /// Look a known tx identity up in pool + canonical chain (pinned
    /// `lookup(tx_id)`).
    fn lookup(&self, tx_id: &str) -> std::result::Result<LookupReport, TxNodeError>;
    fn lookup_by_id_and_hash(
        &self,
        tx_id: &str,
        _expected_hash: &str,
    ) -> std::result::Result<LookupReport, TxNodeError> {
        self.lookup(tx_id)
    }
}

/// Pinned `SourceSnapshot` shape with `SourceId` as an owned string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SourceSnapshot {
    pub source_id: String,
    pub generation: u64,
    pub chain_id: u32,
    pub genesis_hash: [u8; 32],
    pub tip_height: u64,
    pub tip_hash: String,
    pub tip_time: u64,
    pub synced: bool,
}

/// Pinned balance report shape (§4.2: exact value with read provenance).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BalanceReport {
    pub address: String,
    pub amount_zhu: u128,
    pub state: BalanceState,
    /// Height the read is proven against; `None` = unproven.
    pub height: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BalanceState {
    Value,
    Zero,
    Stale,
    Unknown,
}

/// Pinned `FeeQuote` shape (§4.2: floor + optional suggestion; an estimate
/// is never a pool floor).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FeeQuote {
    pub floor_zhu: Option<u128>,
    pub suggested_zhu: Option<u128>,
    pub unit: String,
    pub applicable_height: Option<u64>,
}

/// Pinned preflight shape (§4.2/§7.1) plus whether the preflight ran
/// LOCAL-ONLY (bytes never left the process). A remote preflight hands the
/// signed bytes to the remote and requires explicit user consent (§7.1
/// once a remote preflight sends the original … this must be stated clearly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreflightReport {
    pub local_only: bool,
    pub outcome: PreflightOutcome,
    pub base_height: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PreflightOutcome {
    Accepted,
    Rejected {
        classification: String,
    },
    /// §4.2: state clearly when unsupported, and continue only if all other submission conditions pass — an unsupported
    /// preflight does NOT block the send.
    Unsupported,
}

/// Pinned `SubmitOutcome`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SubmitOutcome {
    Accepted { relay: Option<String> },
    KnownDuplicate,
    Forwarded,
    Busy,
    Rejected { reason: String },
    Unknown,
}

/// Pinned `LookupReport`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LookupReport {
    InPool,
    Confirmed {
        stable: bool,
        height: u64,
        block_hash: String,
        head_height: u64,
    },
    NotSeen {
        checked_height: Option<u64>,
    },
    Unavailable {
        reason: String,
    },
}

/// Pinned node-adapter error classes. A gateway error during `send` means
/// result unknown, never failure; during `recheck` it means "unverified".
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TxNodeError {
    Unavailable(String),
    Timeout,
    InvalidResponse(String),
}

impl TxNodeError {
    /// Short machine class for evidence notes and logs (no node payload).
    pub(crate) fn class(&self) -> &'static str {
        match self {
            TxNodeError::Unavailable(_) => "unavailable",
            TxNodeError::Timeout => "timeout",
            TxNodeError::InvalidResponse(_) => "invalid_response",
        }
    }
}

/// Engine-level error: wallet codes plus the payload the §7.2 codes cannot
/// carry (the current fee floor on `FeeChanged`, the shortfall on
/// `InsufficientBalance`). Flattened to `wallet::Error` at the IPC seam
/// until a richer error DTO exists (documented gap).
#[derive(Clone, Debug)]
pub(crate) enum SubmitError {
    Wallet(Error),
    /// Single-flight: one send/query already in flight for this identity.
    Busy,
    /// The record's fee no longer meets the source's current floor; the
    /// actual current floor travels with the error.
    FeeChanged {
        current_floor_zhu: Option<u128>,
    },
    /// amount + fee exceeds the known balance by `shortfall_zhu`.
    InsufficientBalance {
        shortfall_zhu: u128,
    },
    /// Consented preflight rejected the bytes; nothing was sent.
    PreflightRejected {
        classification: String,
    },
    /// Source missing, unsynced, chain-mismatched, or failed.
    SourceUnavailable(String),
}

/// Structural equality: `wallet::Error` has no `PartialEq`, so variants are
/// compared through their `Debug` rendering (stable, payload-inclusive).
impl PartialEq for SubmitError {
    fn eq(&self, other: &Self) -> bool {
        format!("{self:?}") == format!("{other:?}")
    }
}

impl From<Error> for SubmitError {
    fn from(error: Error) -> Self {
        SubmitError::Wallet(error)
    }
}

impl std::fmt::Display for SubmitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SubmitError::Wallet(error) => write!(formatter, "wallet: {error:?}"),
            SubmitError::Busy => write!(formatter, "another send/query is in flight"),
            SubmitError::FeeChanged { .. } => write!(formatter, "current fee floor changed"),
            SubmitError::InsufficientBalance { .. } => write!(formatter, "insufficient balance"),
            SubmitError::PreflightRejected { classification } => {
                write!(formatter, "preflight rejected: {classification}")
            }
            SubmitError::SourceUnavailable(reason) => {
                write!(formatter, "source unavailable: {reason}")
            }
        }
    }
}

impl From<SubmitError> for Error {
    fn from(error: SubmitError) -> Self {
        match error {
            SubmitError::Wallet(error) => error,
            SubmitError::Busy => Error::Busy,
            SubmitError::FeeChanged { .. } => Error::FeeChanged,
            SubmitError::InsufficientBalance { .. } => Error::InsufficientBalance,
            SubmitError::PreflightRejected { .. } => Error::SourceUnavailable,
            SubmitError::SourceUnavailable(_) => Error::SourceUnavailable,
        }
    }
}

/// Map a review/policy rejection onto the pre-declared wallet codes (§7.2
/// list). The human-readable detail string is dropped at this seam (the
/// wallet `Error` enum carries codes only); tests pin the mapping. Also
/// used by the command layer's return-matching path.
pub(crate) fn map_policy(error: PolicyError) -> Error {
    use PolicyError as P;
    match error {
        P::AmountFormat(_)
        | P::AmountOverflow
        | P::AmountNotPositive
        | P::TxFormat(_)
        | P::TimestampRange
        | P::SelfTransfer
        | P::FeeOverCap
        | P::SignatureInvalid(_) => Error::TxFormat,
        P::TimeFuture | P::TimeStale => Error::TxExpired,
        P::TxTooLarge => Error::TxTooLarge,
        P::ChainMismatch => Error::ChainMismatch,
        P::AddressPolicy(_) => Error::InvalidAccount,
        P::ActionShape(_) | P::UnsupportedAction(_) => Error::UnsupportedAction,
        P::UnsignedMismatch(_) => Error::UnsignedMismatch,
        P::DuplicateSignature => Error::DuplicateSignature,
        P::UnknownSigner(_) => Error::NonSignerAccount,
        P::InsufficientBalance => Error::InsufficientBalance,
        P::Internal(_) => Error::IoFailed,
    }
}

/// Per-transaction-identity single-flight (§7.1 mutual exclusion by chain and transaction identity).
/// Reservations are namespaced keys ("send"/"lookup" + chain id + transaction ID);
/// the guard removes its key on drop. Reservations are held only across
/// synchronous code, so a plain mutex map suffices; a poisoned lock falls
/// back to the guard value (the map is advisory — the journal flock is the
/// cross-process authority).
struct SingleFlight {
    held: Mutex<HashSet<String>>,
}

impl SingleFlight {
    fn new() -> Self {
        SingleFlight {
            held: Mutex::new(HashSet::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashSet<String>> {
        match self.held.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn try_acquire(&self, key: String) -> Option<FlightGuard<'_>> {
        let mut held = self.lock();
        if held.contains(&key) {
            return None;
        }
        held.insert(key.clone());
        Some(FlightGuard { flight: self, key })
    }

    fn send_key(chain_id: u32, tx_id: &str) -> String {
        format!("send:{chain_id}:{tx_id}")
    }

    fn lookup_key(chain_id: u32, tx_id: &str) -> String {
        format!("lookup:{chain_id}:{tx_id}")
    }
}

struct FlightGuard<'a> {
    flight: &'a SingleFlight,
    key: String,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        self.flight.lock().remove(&self.key);
    }
}

/// Options for one submission (§7.2: a broadcast passes only the local record ID and confirmation credential).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SubmitOptions {
    /// User consent to hand the signed bytes to the preflight interface
    /// (§7.1). `false` skips the preflight entirely — the engine never
    /// contacts the gateway with the bytes before this ack. The local
    /// embedded preflight cannot broadcast, but the consent hook already
    /// models the remote-preflight rule for the a2 integration.
    pub preflight_ack: bool,
}

/// Everything `send` needs, produced and verified by [`SubmitEngine::prepare`].
#[derive(Clone, Debug)]
pub(crate) struct PreparedSubmission {
    pub draft_id: String,
    pub tx_id: String,
    /// Source generation the confirmation was bound to (§7.1: the final confirmation
    /// binds the source generation and the actual signed bytes). The journal record has no slot for a
    /// generation (frozen format), so the command layer keeps prepare and
    /// send back to back on the SAME resolved gateway; a source switch
    /// surfaces through prepare's chain identity check on the next call.
    pub source_generation: u64,
    pub signed_len: usize,
}

/// Engine-side classification of one finished send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SubmitOutcomeKind {
    Accepted,
    KnownDuplicate,
    Rejected(String),
    /// Result unknown: gateway error/timeout, unusable response, or receipt lost.
    Unknown(String),
}

#[derive(Clone, Debug)]
pub(crate) struct SubmitOutcomeRecorded {
    pub kind: SubmitOutcomeKind,
    pub record: DraftRecord,
    /// Auto-recheck result for the KnownDuplicate path (`None` when the
    /// lookup slot was busy and the recheck was skipped).
    pub followup_lookup: Option<LookupOutcome>,
}

/// Engine-side lookup outcome (mirrors [`LookupReport`] plus what changed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LookupOutcome {
    Pool,
    Confirmed {
        height: u64,
        block_hash: String,
        head_height: u64,
        confirmations: u64,
    },
    NotSeen {
        checked_height: Option<u64>,
    },
    Unavailable {
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LookupOutcomeRecorded {
    pub outcome: LookupOutcome,
    pub record: DraftRecord,
}

/// One restart-recovery result (§7.1 look up first after a restart; never a resend).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecoveryOutcome {
    pub draft_id: String,
    pub before: TxStatus,
    pub after: TxStatus,
    pub outcome: std::result::Result<Option<LookupOutcome>, String>,
}

/// The submission engine: journal handle + confirm side index + per-identity
/// single-flight. Every mutating operation re-reads the affected record
/// under the journal's lock, so concurrent windows see consistent state and
/// a crash between steps always leaves the durable prefix on disk.
pub(crate) struct SubmitEngine {
    journal: Arc<Journal>,
    confirms: ConfirmStore,
    flight: SingleFlight,
    /// Test-only knob simulating a failure to persist the receipt after the gateway accepted
    /// (V09). Always false outside tests.
    receipt_write_fails: AtomicBool,
}

impl SubmitEngine {
    /// Open the engine over one wallet data dir (creates the journal and
    /// the confirmations side index on first use).
    pub(crate) fn open(wallet_data_dir: &std::path::Path) -> Result<SubmitEngine> {
        let journal = Arc::new(Journal::open(wallet_data_dir)?);
        let confirms = ConfirmStore::open(wallet_data_dir)?;
        Ok(SubmitEngine {
            journal,
            confirms,
            flight: SingleFlight::new(),
            receipt_write_fails: AtomicBool::new(false),
        })
    }

    pub(crate) fn journal(&self) -> &Arc<Journal> {
        &self.journal
    }

    pub(crate) fn confirms(&self) -> &ConfirmStore {
        &self.confirms
    }

    #[cfg(test)]
    fn set_receipt_write_fails(&self, fail: bool) {
        self.receipt_write_fails.store(fail, Ordering::SeqCst);
    }

    // ---- prepare ----------------------------------------------------------

    /// Re-verify everything and arm one send (§7.1 ready-to-broadcast row). On success
    /// the attempt row (with the exact bytes) is on disk and the record is
    /// Submitting; the gateway call itself happens in [`SubmitEngine::send`].
    pub(crate) fn prepare(
        &self,
        draft_id: &str,
        snapshot: &SourceSnapshot,
        gateway: &dyn TxGateway,
        now: u64,
        options: &SubmitOptions,
    ) -> std::result::Result<PreparedSubmission, SubmitError> {
        let record = self.journal.get(draft_id)?;
        if record.status != TxStatus::ReadyToBroadcast {
            return Err(SubmitError::Wallet(Error::DraftConflict));
        }
        let signed = self.validate_submission(&record, snapshot, gateway, now, options)?;
        // Persist the attempt + the actual bytes FIRST (NoResponse = "send
        // not yet confirmed"), then enter Submitting (§7.1 order).
        let attempt = SubmitAttempt {
            at: now,
            source_id: gateway.source_id().to_owned(),
            tx_id: record.tx_id.clone(),
            slot_sha256: Some(
                record
                    .signed_bytes
                    .as_ref()
                    .ok_or(Error::TxNotSigned)?
                    .sha256_hex
                    .clone(),
            ),
            bytes_sent_hex: None,
            outcome: AttemptOutcome::NoResponse,
        };
        self.journal.record_attempt(draft_id, attempt)?;
        let record = self.journal.transition(
            draft_id,
            TxStatus::Submitting,
            now,
            Evidence::UserConfirmed,
        )?;
        Ok(PreparedSubmission {
            draft_id: record.draft_id,
            tx_id: record.tx_id,
            source_generation: snapshot.generation,
            signed_len: signed.len(),
        })
    }

    pub(crate) fn validate_submission(
        &self,
        record: &DraftRecord,
        snapshot: &SourceSnapshot,
        gateway: &dyn TxGateway,
        now: u64,
        options: &SubmitOptions,
    ) -> std::result::Result<Vec<u8>, SubmitError> {
        if !snapshot.synced {
            return Err(SubmitError::SourceUnavailable(
                "source is not synced".into(),
            ));
        }
        let slot = record
            .signed_bytes
            .as_ref()
            .ok_or(SubmitError::Wallet(Error::TxNotSigned))?;
        let signed = self.journal.load_signed(slot)?;

        // Signature re-verification: full review re-run over the signed
        // bytes (§7.1 re-verify the original, chain, source, fee, balance, signatures and current status).
        let profile = super::commands_support::chain_profile(&record.profile)?;
        let review = super::review::review_for_history(&profile, &signed).map_err(map_policy)?;
        if review.timestamp() > now {
            return Err(SubmitError::Wallet(Error::TxExpired));
        }
        self.assert_identity(record, &signed)?;
        if record.account != review.sender().to_readable()
            || record.amount_zhu
                != review
                    .amount()
                    .to_zhu_u128_exact()
                    .map_err(|_| Error::InvalidFile)?
            || record.fee_zhu
                != review
                    .fee()
                    .to_zhu_u128_exact()
                    .map_err(|_| Error::InvalidFile)?
        {
            return Err(SubmitError::Wallet(Error::UnsignedMismatch));
        }
        if !review.complete() {
            return Err(SubmitError::Wallet(Error::MissingSignature));
        }
        // Unsigned bytes must be byte-identical to the journaled original,
        // and the review fingerprint recomputed over them must equal the
        // journaled one.
        if review.unsigned_bytes() != decode_hex(&record.unsigned_bytes_hex)? {
            return Err(SubmitError::Wallet(Error::UnsignedMismatch));
        }
        let review_id = super::handoff::compute_review_id(
            profile.name,
            profile.chain_id,
            &profile.genesis_hash,
            review.unsigned_bytes(),
        );
        if hex::encode(review_id) != record.review_id_hex {
            return Err(SubmitError::Wallet(Error::UnsignedMismatch));
        }

        // Chain identity: transaction action, local record, and the live
        // source snapshot must all agree (§7.1 no submission if the identity is unclear or the chain does not match).
        if review.chain_id() != record.chain_id
            || snapshot.chain_id != record.chain_id
            || hex::encode(snapshot.genesis_hash) != record.genesis_hash
            || record.genesis_hash != hex::encode(profile.genesis_hash)
        {
            return Err(SubmitError::Wallet(Error::ChainMismatch));
        }

        // Fee re-quote against the CURRENT floor (§4.2: recompute when the height or length
        // changes; never change a signed fee automatically → a mismatch stops the send).
        let quote = gateway
            .fee_quote(signed.len())
            .map_err(|e| SubmitError::SourceUnavailable(e.class().to_owned()))?;
        if quote.applicable_height != Some(snapshot.tip_height) || quote.floor_zhu.is_none() {
            return Err(SubmitError::SourceUnavailable(
                "current fee floor unavailable".into(),
            ));
        }
        if quote.floor_zhu.is_some_and(|floor| record.fee_zhu < floor) {
            return Err(SubmitError::FeeChanged {
                current_floor_zhu: quote.floor_zhu,
            });
        }

        let known_balance = |address: &str| -> std::result::Result<u128, SubmitError> {
            let report = gateway
                .balance(address)
                .map_err(|e| SubmitError::SourceUnavailable(e.class().to_owned()))?;
            if report.address != address
                || report.height != Some(snapshot.tip_height)
                || !matches!(report.state, BalanceState::Value | BalanceState::Zero)
            {
                return Err(SubmitError::SourceUnavailable(
                    "current exact balance unavailable".into(),
                ));
            }
            Ok(report.amount_zhu)
        };
        let sender = known_balance(&record.account)?;
        let fee_payer = review.main().to_readable();
        if fee_payer != record.account {
            let fee_balance = known_balance(&fee_payer)?;
            let check = super::profile::check_sponsored_balances(
                record.amount_zhu,
                record.fee_zhu,
                Some(sender),
                Some(fee_balance),
            );
            use super::profile::SponsorBalanceSide::ShortBy;
            if let ShortBy(shortfall_zhu) = check.sender {
                return Err(SubmitError::InsufficientBalance { shortfall_zhu });
            }
            if let ShortBy(shortfall_zhu) = check.fee_payer {
                return Err(SubmitError::InsufficientBalance { shortfall_zhu });
            }
        } else {
            match check_spend(record.amount_zhu, record.fee_zhu, Some(sender)) {
                Ok(SpendCheck::Covered) => {}
                Err(PolicyError::InsufficientBalance) => {
                    return Err(SubmitError::InsufficientBalance {
                        shortfall_zhu: record
                            .amount_zhu
                            .saturating_add(record.fee_zhu)
                            .saturating_sub(sender),
                    })
                }
                Err(policy) => return Err(SubmitError::Wallet(map_policy(policy))),
                Ok(SpendCheck::Unverified) => {
                    return Err(SubmitError::SourceUnavailable(
                        "current exact balance unavailable".into(),
                    ))
                }
            }
        }

        // Preflight BEFORE the first send — only with the user's consent
        // (SubmitOptions.preflight_ack). Unsupported preflight does not
        // block (§4.2); a rejection does, and nothing was sent.
        if options.preflight_ack || profile.name == super::profile::MAINNET {
            let report = gateway
                .preflight(&signed)
                .map_err(|e| SubmitError::SourceUnavailable(e.class().to_owned()))?;
            match report.outcome {
                PreflightOutcome::Accepted | PreflightOutcome::Unsupported => {}
                PreflightOutcome::Rejected { classification } => {
                    return Err(SubmitError::PreflightRejected { classification });
                }
            }
        }

        let latest = gateway
            .snapshot()
            .map_err(|error| SubmitError::SourceUnavailable(error.class().into()))?;
        if !same_chain_head(snapshot, &latest) {
            return Err(SubmitError::SourceUnavailable(
                "source or head changed during broadcast checks".into(),
            ));
        }

        Ok(signed)
    }

    // ---- send -------------------------------------------------------------

    /// Send the prepared attempt: exactly one `gateway.submit` call per
    /// attempt, under the per-identity single-flight (§7.1 send only once).
    pub(crate) fn send(
        &self,
        draft_id: &str,
        gateway: &dyn TxGateway,
        now: u64,
    ) -> std::result::Result<SubmitOutcomeRecorded, SubmitError> {
        let record = self.journal.get(draft_id)?;
        if record.status != TxStatus::Submitting {
            return Err(SubmitError::Wallet(Error::DraftConflict));
        }
        // Prepared-proof: the last attempt row must carry the persisted
        // bytes (a send is only ever issued for a prepared attempt).
        if record
            .attempts
            .last()
            .is_none_or(|attempt| attempt.source_id != gateway.source_id())
        {
            return Err(SubmitError::SourceUnavailable(
                "prepared source changed".into(),
            ));
        }
        let attempt = record.attempts.last().ok_or(Error::DraftConflict)?;
        if attempt.outcome != AttemptOutcome::NoResponse {
            return Err(Error::DraftConflict.into());
        }
        let slot = record.signed_bytes.as_ref().ok_or(Error::TxNotSigned)?;
        let signed = self.journal.load_signed(slot)?;
        let bound = match attempt.slot_sha256.as_ref() {
            Some(digest) => digest == &slot.sha256_hex,
            None => attempt
                .bytes_sent_hex
                .as_ref()
                .is_some_and(|legacy| legacy == &hex::encode(&signed)),
        };
        if !bound {
            return Err(Error::UnsignedMismatch.into());
        }
        self.assert_identity(&record, &signed)?;

        let _guard = self
            .flight
            .try_acquire(SingleFlight::send_key(record.chain_id, &record.tx_id))
            .ok_or(SubmitError::Busy)?;

        let outcome = gateway.submit(&signed);
        match outcome {
            Ok(SubmitOutcome::Accepted { relay: _ }) => self.finish_send(
                draft_id,
                gateway,
                now,
                AttemptOutcome::Sent,
                TxStatus::Submitted,
                Evidence::NodeResponse {
                    source_id: gateway.source_id().to_owned(),
                },
            ),
            Ok(SubmitOutcome::KnownDuplicate) => {
                // Known duplicate: look up directly, not counted as a second transaction: accepted-equivalent evidence,
                // then the immediate recheck (best effort when the lookup
                // slot is busy — the record is Submitted either way and the
                // manual recheck remains available).
                let finished = self.finish_send(
                    draft_id,
                    gateway,
                    now,
                    AttemptOutcome::Duplicate,
                    TxStatus::Submitted,
                    Evidence::NodeResponse {
                        source_id: gateway.source_id().to_owned(),
                    },
                )?;
                let followup = self
                    .flight
                    .try_acquire(SingleFlight::lookup_key(
                        finished.record.chain_id,
                        &finished.record.tx_id,
                    ))
                    .and_then(|_lookup_guard| {
                        self.lookup_and_apply(&finished.record, gateway, now)
                            .ok()
                            .map(|recorded| recorded.outcome)
                    });
                Ok(SubmitOutcomeRecorded {
                    kind: SubmitOutcomeKind::KnownDuplicate,
                    followup_lookup: followup,
                    record: self.journal.get(draft_id)?,
                })
            }
            Ok(SubmitOutcome::Rejected { reason }) => {
                // Explicit protocol or policy rejection → Rejected, with the reason. If earlier UNDECIDED
                // attempts exist, the rejection must not assert non-payment —
                // that fact travels in the transition evidence (undecided attempts in the history
                // still need a lookup).
                let earlier_undecided = record.attempts[..record.attempts.len().saturating_sub(1)]
                    .iter()
                    .any(|attempt| {
                        matches!(
                            attempt.outcome,
                            AttemptOutcome::NoResponse | AttemptOutcome::ReceiptLost
                        )
                    });
                let evidence = if earlier_undecided {
                    Evidence::Other(format!(
                        "rejected ({reason}); earlier undecided attempts exist; recheck required"
                    ))
                } else {
                    Evidence::NodeResponse {
                        source_id: gateway.source_id().to_owned(),
                    }
                };
                self.finish_send(
                    draft_id,
                    gateway,
                    now,
                    AttemptOutcome::Rejected(reason.clone()),
                    TxStatus::Rejected,
                    evidence,
                )
                .map(|mut recorded| {
                    recorded.kind = SubmitOutcomeKind::Rejected(reason);
                    recorded
                })
            }
            Ok(
                outcome @ (SubmitOutcome::Forwarded | SubmitOutcome::Busy | SubmitOutcome::Unknown),
            ) => {
                let (class, note) = match outcome {
                    SubmitOutcome::Forwarded => (
                        "relay_only",
                        "Queued for relay without local admission. Look up the transaction ID and verify the hash before resending.",
                    ),
                    SubmitOutcome::Busy => (
                        "busy",
                        "Node busy. Check transaction status before resending.",
                    ),
                    _ => (
                        "unknown",
                        "The node did not confirm admission or rejection.",
                    ),
                };
                // §4.2: a response whose acceptance semantics cannot be confirmed counts as "result unknown".
                self.record_unusable(draft_id, gateway, now, note.to_owned(), class)
            }
            Err(error) => {
                // Timeout / connection lost / unusable response → result unknown.
                let note = format!(
                    "submit attempt received no usable response ({})",
                    error.class()
                );
                self.record_unusable(draft_id, gateway, now, note, error.class())
            }
        }
    }

    /// Result-unknown tail of `send`: append a NoResponse attempt row, transition
    /// Submitting → Unknown, return the unknown classification.
    fn record_unusable(
        &self,
        draft_id: &str,
        gateway: &dyn TxGateway,
        now: u64,
        note: String,
        class: &str,
    ) -> std::result::Result<SubmitOutcomeRecorded, SubmitError> {
        let finished = self.finish_send(
            draft_id,
            gateway,
            now,
            AttemptOutcome::NoResponse,
            TxStatus::Unknown,
            Evidence::Other(note),
        )?;
        Ok(SubmitOutcomeRecorded {
            kind: SubmitOutcomeKind::Unknown(class.to_owned()),
            followup_lookup: None,
            record: finished.record,
        })
    }

    /// Shared tail of `send`: append the outcome attempt row, then the
    /// status transition. If the receipt cannot be persisted (receipt write failure),
    /// a `ReceiptLost` row is the fallback and the outcome downgrades to
    /// result unknown — restart recovery will recheck.
    fn finish_send(
        &self,
        draft_id: &str,
        gateway: &dyn TxGateway,
        now: u64,
        outcome: AttemptOutcome,
        to: TxStatus,
        evidence: Evidence,
    ) -> std::result::Result<SubmitOutcomeRecorded, SubmitError> {
        let tx_id = self.journal.get(draft_id)?.tx_id;
        let source_id = gateway.source_id().to_owned();
        let outcome_row = SubmitAttempt {
            at: now,
            source_id: source_id.clone(),
            tx_id,
            slot_sha256: None,
            bytes_sent_hex: None,
            outcome,
        };
        let kind = outcome_kind_of(&outcome_row.outcome);
        if self.receipt_write_fails.load(Ordering::SeqCst) {
            // Simulated post-response write failure (V09 test knob).
            let lost = SubmitAttempt {
                at: now,
                source_id,
                tx_id: self.journal.get(draft_id)?.tx_id,
                slot_sha256: None,
                bytes_sent_hex: None,
                outcome: AttemptOutcome::ReceiptLost,
            };
            let _ = self.journal.record_attempt(draft_id, lost);
            return Ok(SubmitOutcomeRecorded {
                kind: SubmitOutcomeKind::Unknown("receipt_lost".to_owned()),
                followup_lookup: None,
                record: self.journal.get(draft_id)?,
            });
        }
        let persisted = self
            .journal
            .record_attempt(draft_id, outcome_row)
            .and_then(|_| self.journal.transition(draft_id, to, now, evidence));
        if persisted.is_err() {
            let lost = SubmitAttempt {
                at: now,
                source_id,
                tx_id: self.journal.get(draft_id)?.tx_id,
                slot_sha256: None,
                bytes_sent_hex: None,
                outcome: AttemptOutcome::ReceiptLost,
            };
            let _ = self.journal.record_attempt(draft_id, lost);
            return Ok(SubmitOutcomeRecorded {
                kind: SubmitOutcomeKind::Unknown("receipt_lost".to_owned()),
                followup_lookup: None,
                record: self.journal.get(draft_id)?,
            });
        }
        Ok(SubmitOutcomeRecorded {
            kind,
            followup_lookup: None,
            record: persisted?,
        })
    }

    // ---- recheck / observe ------------------------------------------------

    /// One lookup + status application (§7.1 submitted/confirmed rows). Refused for
    /// terminal and pre-submission statuses; a Submitting record with a
    /// live send is Busy (the lookup must not race an in-flight send).
    pub(crate) fn recheck(
        &self,
        draft_id: &str,
        gateway: &dyn TxGateway,
        now: u64,
    ) -> std::result::Result<LookupOutcomeRecorded, SubmitError> {
        let record = self.journal.get(draft_id)?;
        if !matches!(
            record.status,
            TxStatus::Submitted | TxStatus::Unknown | TxStatus::Submitting | TxStatus::Confirmed
        ) {
            return Err(SubmitError::Wallet(Error::DraftConflict));
        }
        let lookup_guard = self
            .flight
            .try_acquire(SingleFlight::lookup_key(record.chain_id, &record.tx_id))
            .ok_or(SubmitError::Busy)?;
        let send_guard = if record.status == TxStatus::Submitting {
            // Free send flight = post-crash leftover; recovery semantics
            // apply. Held flight = a live send → Busy.
            Some(
                self.flight
                    .try_acquire(SingleFlight::send_key(record.chain_id, &record.tx_id))
                    .ok_or(SubmitError::Busy)?,
            )
        } else {
            None
        };
        let _ = (&lookup_guard, &send_guard);
        self.lookup_and_apply(&record, gateway, now)
    }

    /// Re-verify a Confirmed record against a new head (§7.1 confirmed row +
    /// V10). Requires a synced source snapshot whose chain identity matches
    /// the record; a source whose head is BEHIND the recorded inclusion is
    /// "last confirmed, currently unverified", never a reorg.
    pub(crate) fn observe_head(
        &self,
        draft_id: &str,
        snapshot: &SourceSnapshot,
        gateway: &dyn TxGateway,
        now: u64,
    ) -> std::result::Result<LookupOutcomeRecorded, SubmitError> {
        let record = self.journal.get(draft_id)?;
        if record.status != TxStatus::Confirmed {
            return Err(SubmitError::Wallet(Error::DraftConflict));
        }
        if !snapshot.synced
            || snapshot.chain_id != record.chain_id
            || hex::encode(snapshot.genesis_hash) != record.genesis_hash
        {
            return Err(SubmitError::SourceUnavailable(
                "reorg re-check requires a synced source with matching chain identity".into(),
            ));
        }
        let inclusion = self
            .confirms
            .get(draft_id)?
            .and_then(|state| state.inclusion.clone())
            .or_else(|| inclusion_from_history(&record));
        if let Some(inclusion) = inclusion {
            if snapshot.tip_height < inclusion.height {
                let mut state = self.observe_state(&record);
                state.last_checked_at = Some(now);
                state.last_state = Some(LookupState::Unavailable);
                state.last_note =
                    Some("source head behind recorded inclusion; confirmation unverified".into());
                self.confirms.put(&state)?;
                return Ok(LookupOutcomeRecorded {
                    outcome: LookupOutcome::Unavailable {
                        reason: "source head behind recorded inclusion".into(),
                    },
                    record,
                });
            }
        }
        let _guard = self
            .flight
            .try_acquire(SingleFlight::lookup_key(record.chain_id, &record.tx_id))
            .ok_or(SubmitError::Busy)?;
        self.lookup_and_apply(&record, gateway, now)
    }

    /// Restart recovery (§7.1 look up first after a restart, no automatic second POST): recheck every
    /// Submitting/Unknown record against the CURRENT source; never call
    /// `gateway.submit`. Records whose last attempt went to a different
    /// source are skipped (switching sources cancels the old broadcast confirmation).
    pub(crate) fn recover(
        &self,
        gateway: &dyn TxGateway,
        now: u64,
    ) -> std::result::Result<Vec<RecoveryOutcome>, SubmitError> {
        let records = self.journal.list(&super::journal::ListFilter {
            statuses: Some(vec![TxStatus::Submitting, TxStatus::Unknown]),
            account: None,
            chain_id: None,
        })?;
        let mut outcomes = Vec::with_capacity(records.len());
        for record in records {
            let before = record.status;
            let last_source = record
                .attempts
                .last()
                .map(|attempt| attempt.source_id.as_str());
            if last_source.is_some_and(|source| source != gateway.source_id()) {
                outcomes.push(RecoveryOutcome {
                    draft_id: record.draft_id,
                    before,
                    after: record.status,
                    outcome: Err(format!(
                        "last attempt used source {:?}; current source not consulted",
                        last_source.unwrap_or_default()
                    )),
                });
                continue;
            }
            let Some(lookup_guard) = self
                .flight
                .try_acquire(SingleFlight::lookup_key(record.chain_id, &record.tx_id))
            else {
                outcomes.push(RecoveryOutcome {
                    draft_id: record.draft_id,
                    before,
                    after: record.status,
                    outcome: Err("lookup already in flight".into()),
                });
                continue;
            };
            let send_guard = if record.status == TxStatus::Submitting {
                self.flight
                    .try_acquire(SingleFlight::send_key(record.chain_id, &record.tx_id))
            } else {
                None
            };
            let _ = (&lookup_guard, &send_guard);
            let result = self
                .lookup_and_apply(&record, gateway, now)
                .map(|recorded| Some(recorded.outcome));
            let after = self
                .journal
                .get(&record.draft_id)
                .map(|fresh| fresh.status)
                .unwrap_or(record.status);
            outcomes.push(RecoveryOutcome {
                draft_id: record.draft_id,
                before,
                after,
                outcome: result.map_err(|error| error.to_string()),
            });
        }
        Ok(outcomes)
    }

    // ---- retry ------------------------------------------------------------

    /// Explicit user resend of the EXACT stored bytes (§7.1 resend the original transaction).
    /// Allowed ONLY on top of a verified NotSeen result from a trusted +
    /// synced source — the caller passes both and the engine asserts them.
    /// No fee bump, no re-sign, no timestamp change (no automatic fee increase).
    pub(crate) fn retry_send(
        &self,
        draft_id: &str,
        snapshot: &SourceSnapshot,
        last_report: &LookupReport,
        gateway: &dyn TxGateway,
        now: u64,
    ) -> std::result::Result<SubmitOutcomeRecorded, SubmitError> {
        if !matches!(last_report, LookupReport::NotSeen { .. }) {
            return Err(SubmitError::Wallet(Error::DraftConflict));
        }
        if !snapshot.synced {
            return Err(SubmitError::SourceUnavailable(
                "resend requires a synced source".into(),
            ));
        }
        let record = self.journal.get(draft_id)?;
        if !matches!(record.status, TxStatus::Submitted | TxStatus::Unknown) {
            return Err(SubmitError::Wallet(Error::DraftConflict));
        }
        if snapshot.chain_id != record.chain_id
            || hex::encode(snapshot.genesis_hash) != record.genesis_hash
        {
            return Err(SubmitError::Wallet(Error::ChainMismatch));
        }
        if record
            .attempts
            .last()
            .is_some_and(|attempt| attempt.source_id != gateway.source_id())
        {
            return Err(SubmitError::SourceUnavailable(
                "original submission source changed".into(),
            ));
        }
        if !matches!(last_report, LookupReport::NotSeen { checked_height: Some(height) } if *height == snapshot.tip_height)
        {
            return Err(SubmitError::SourceUnavailable(
                "lookup did not cover the current head".into(),
            ));
        }
        let fresh = gateway
            .lookup_by_id_and_hash(&record.tx_id, &record.tx_hash)
            .map_err(|error| SubmitError::SourceUnavailable(error.class().into()))?;
        if !matches!(fresh, LookupReport::NotSeen { checked_height: Some(height) } if height == snapshot.tip_height)
        {
            return Err(SubmitError::SourceUnavailable(
                "transaction already observed or current lookup unavailable".into(),
            ));
        }
        let signed =
            self.validate_submission(&record, snapshot, gateway, now, &SubmitOptions::default())?;
        let _guard = self
            .flight
            .try_acquire(SingleFlight::send_key(record.chain_id, &record.tx_id))
            .ok_or(SubmitError::Busy)?;

        // Persist THIS attempt's identity + bytes before the send (§7.1).
        let attempt = SubmitAttempt {
            at: now,
            source_id: gateway.source_id().to_owned(),
            tx_id: record.tx_id.clone(),
            slot_sha256: Some(
                record
                    .signed_bytes
                    .as_ref()
                    .ok_or(Error::TxNotSigned)?
                    .sha256_hex
                    .clone(),
            ),
            bytes_sent_hex: None,
            outcome: AttemptOutcome::NoResponse,
        };
        self.journal.record_attempt(draft_id, attempt)?;

        let evidence = Evidence::UserConfirmed;
        match gateway.submit(&signed) {
            Ok(SubmitOutcome::Accepted { relay: _ }) => {
                self.finish_retry(draft_id, gateway, now, AttemptOutcome::Sent, evidence)
            }
            Ok(SubmitOutcome::KnownDuplicate) => {
                let finished =
                    self.finish_retry(draft_id, gateway, now, AttemptOutcome::Duplicate, evidence)?;
                let followup = self
                    .flight
                    .try_acquire(SingleFlight::lookup_key(
                        finished.record.chain_id,
                        &finished.record.tx_id,
                    ))
                    .and_then(|_lookup_guard| {
                        self.lookup_and_apply(&finished.record, gateway, now)
                            .ok()
                            .map(|recorded| recorded.outcome)
                    });
                Ok(SubmitOutcomeRecorded {
                    kind: SubmitOutcomeKind::KnownDuplicate,
                    followup_lookup: followup,
                    record: self.journal.get(draft_id)?,
                })
            }
            Ok(SubmitOutcome::Rejected { reason }) => self
                .finish_retry(
                    draft_id,
                    gateway,
                    now,
                    AttemptOutcome::Rejected(reason.clone()),
                    Evidence::NodeResponse {
                        source_id: gateway.source_id().to_owned(),
                    },
                )
                .map(|mut recorded| {
                    recorded.kind = SubmitOutcomeKind::Rejected(reason);
                    recorded
                }),
            Ok(
                outcome @ (SubmitOutcome::Forwarded | SubmitOutcome::Busy | SubmitOutcome::Unknown),
            ) => {
                let (class, note) = match outcome {
                    SubmitOutcome::Forwarded => (
                        "relay_only",
                        "Queued for relay without local admission. Look up the transaction ID and verify the hash before resending.",
                    ),
                    SubmitOutcome::Busy => (
                        "busy",
                        "Node busy. Check transaction status before resending.",
                    ),
                    _ => (
                        "unknown",
                        "The node did not confirm admission or rejection.",
                    ),
                };
                let finished = self.finish_retry(
                    draft_id,
                    gateway,
                    now,
                    AttemptOutcome::NoResponse,
                    Evidence::Other(note.to_owned()),
                )?;
                Ok(SubmitOutcomeRecorded {
                    kind: SubmitOutcomeKind::Unknown(class.to_owned()),
                    followup_lookup: None,
                    record: finished.record,
                })
            }
            Err(error) => {
                let finished = self.finish_retry(
                    draft_id,
                    gateway,
                    now,
                    AttemptOutcome::NoResponse,
                    Evidence::Other(format!(
                        "resend received no usable response ({})",
                        error.class()
                    )),
                )?;
                Ok(SubmitOutcomeRecorded {
                    kind: SubmitOutcomeKind::Unknown(error.class().to_owned()),
                    followup_lookup: None,
                    record: finished.record,
                })
            }
        }
    }

    /// Retry tail via the journal's own resend primitive (status only ever
    /// moves forward: Sent → Submitted, Rejected → Rejected, else unchanged
    /// — never a status regression, §7.1).
    fn finish_retry(
        &self,
        draft_id: &str,
        gateway: &dyn TxGateway,
        now: u64,
        outcome: AttemptOutcome,
        evidence: Evidence,
    ) -> std::result::Result<SubmitOutcomeRecorded, SubmitError> {
        let tx_id = self.journal.get(draft_id)?.tx_id;
        let outcome_row = SubmitAttempt {
            at: now,
            source_id: gateway.source_id().to_owned(),
            tx_id,
            slot_sha256: None,
            bytes_sent_hex: None,
            outcome,
        };
        let kind = outcome_kind_of(&outcome_row.outcome);
        let record = self
            .journal
            .retry_send(draft_id, outcome_row, now, evidence)?;
        Ok(SubmitOutcomeRecorded {
            kind,
            followup_lookup: None,
            record,
        })
    }

    // ---- internals ----------------------------------------------------------

    /// The single place that talks to `gateway.lookup` and applies the
    /// §7.1 status rules. Callers hold the single-flight reservations.
    fn lookup_and_apply(
        &self,
        before: &DraftRecord,
        gateway: &dyn TxGateway,
        now: u64,
    ) -> std::result::Result<LookupOutcomeRecorded, SubmitError> {
        let draft_id = before.draft_id.clone();
        let source_id = gateway.source_id().to_owned();
        let snapshot = gateway.snapshot();
        let usable = snapshot.as_ref().is_ok_and(|snapshot| {
            snapshot.synced
                && snapshot.chain_id == before.chain_id
                && hex::encode(snapshot.genesis_hash) == before.genesis_hash
                && snapshot.source_id == source_id
        });
        if !usable {
            let reason = "source unavailable or chain identity unverified".to_owned();
            self.apply_unavailable(before, now, reason.clone())?;
            return Ok(LookupOutcomeRecorded {
                outcome: LookupOutcome::Unavailable { reason },
                record: before.clone(),
            });
        }
        match gateway.lookup_by_id_and_hash(&before.tx_id, &before.tx_hash) {
            Err(error) => {
                let reason = error.class().to_owned();
                self.apply_unavailable(before, now, reason.clone())?;
                Ok(LookupOutcomeRecorded {
                    outcome: LookupOutcome::Unavailable { reason },
                    record: before.clone(),
                })
            }
            Ok(LookupReport::InPool) => {
                let record = self.journal.get(&draft_id)?;
                let mut state = self.observe_state(&record);
                state.last_checked_at = Some(now);
                state.last_state = Some(LookupState::Pool);
                state.last_note = None;
                self.confirms.put(&state)?;
                let record = match record.status {
                    // Pool presence proves the crashed send reached the node.
                    TxStatus::Submitting => self.journal.transition(
                        &draft_id,
                        TxStatus::Submitted,
                        now,
                        Evidence::NodeResponse {
                            source_id: source_id.clone(),
                        },
                    )?,
                    // DEVIATION: Unknown + InPool stays Unknown (no such edge
                    // in the frozen transition table); the side index and the
                    // returned outcome carry the observation, and canonical
                    // confirmation goes through Unknown → Confirmed later.
                    _ => record,
                };
                Ok(LookupOutcomeRecorded {
                    outcome: LookupOutcome::Pool,
                    record,
                })
            }
            Ok(LookupReport::Confirmed {
                stable,
                height,
                block_hash,
                head_height,
            }) => {
                let record = self.journal.get(&draft_id)?;
                if head_height < height {
                    // Check the height relationship first (§7.1): an inconsistent head is
                    // "unverified", never a confirmation.
                    let reason = "inconsistent head height".to_owned();
                    self.apply_unavailable(&record, now, reason.clone())?;
                    return Ok(LookupOutcomeRecorded {
                        outcome: LookupOutcome::Unavailable { reason },
                        record,
                    });
                }
                let confirmations = confirmations_of(head_height, height);
                let evidence = Evidence::ChainObserved {
                    height,
                    block_hash: block_hash.clone(),
                };
                let fresh = Inclusion {
                    height,
                    block_hash: block_hash.clone(),
                };
                let record = match record.status {
                    TxStatus::Submitting => {
                        // Pool/chain presence proves the crashed send; walk
                        // the legal edges: Submitting → Submitted → Confirmed.
                        self.journal.transition(
                            &draft_id,
                            TxStatus::Submitted,
                            now,
                            Evidence::NodeResponse {
                                source_id: source_id.clone(),
                            },
                        )?;
                        self.journal
                            .transition(&draft_id, TxStatus::Confirmed, now, evidence)?
                    }
                    TxStatus::Submitted | TxStatus::Unknown => {
                        self.journal
                            .transition(&draft_id, TxStatus::Confirmed, now, evidence)?
                    }
                    TxStatus::Confirmed => {
                        // Already confirmed: same block → refresh counts;
                        // a DIFFERENT block means the old inclusion evidence
                        // no longer holds → reorg, then re-confirm with the
                        // fresh canonical evidence (§7.1 a reorg may include it again
                        // in a different block). Old evidence stays in history.
                        let previous = self
                            .confirms
                            .get(&draft_id)?
                            .and_then(|state| state.inclusion.clone())
                            .or_else(|| inclusion_from_history(&record));
                        if previous.as_ref() != Some(&fresh) {
                            self.journal.transition(
                                &draft_id,
                                TxStatus::Unknown,
                                now,
                                Evidence::Reorg,
                            )?;
                            self.journal.transition(
                                &draft_id,
                                TxStatus::Confirmed,
                                now,
                                evidence,
                            )?
                        } else {
                            record
                        }
                    }
                    _ => return Err(SubmitError::Wallet(Error::DraftConflict)),
                };
                let mut state = self.observe_state(&record);
                state.inclusion = Some(fresh);
                state.confirmations = Some(confirmations);
                state.stable = stable;
                state.last_checked_at = Some(now);
                state.last_state = Some(LookupState::Confirmed);
                state.last_checked_height = Some(head_height);
                state.last_note = None;
                self.confirms.put(&state)?;
                Ok(LookupOutcomeRecorded {
                    outcome: LookupOutcome::Confirmed {
                        height,
                        block_hash,
                        head_height,
                        confirmations,
                    },
                    record,
                })
            }
            Ok(LookupReport::NotSeen { checked_height }) => {
                let record = self.journal.get(&draft_id)?;
                let mut state = self.observe_state(&record);
                state.last_checked_at = Some(now);
                state.last_checked_height = checked_height;
                state.last_state = Some(LookupState::NotSeen);
                let record = match record.status {
                    // Post-crash leftover: the send's outcome is genuinely
                    // unknown → result unknown (look up first after a restart; NEVER a resend here).
                    TxStatus::Submitting => {
                        state.last_note = Some("restart recovery: not seen".into());
                        self.confirms.put(&state)?;
                        self.journal.transition(
                            &draft_id,
                            TxStatus::Unknown,
                            now,
                            Evidence::RestartRecovery,
                        )?
                    }
                    TxStatus::Submitted | TxStatus::Unknown => {
                        // A lookup that finds nothing must not be marked as failed — keep the status.
                        self.confirms.put(&state)?;
                        record
                    }
                    TxStatus::Confirmed => {
                        let inclusion = self
                            .confirms
                            .get(&draft_id)?
                            .and_then(|state| state.inclusion.clone())
                            .or_else(|| inclusion_from_history(&record));
                        if inclusion.is_some_and(|inclusion| {
                            checked_height.is_some_and(|head| head >= inclusion.height)
                        }) {
                            // Sufficient evidence the inclusion block left
                            // the canonical chain → confirmation rolled back; the old
                            // evidence stays in history.
                            state.inclusion = None;
                            state.confirmations = None;
                            state.stable = false;
                            state.last_note = Some("reorg: inclusion no longer observed".into());
                            self.confirms.put(&state)?;
                            self.journal.transition(
                                &draft_id,
                                TxStatus::Unknown,
                                now,
                                Evidence::Reorg,
                            )?
                        } else {
                            // Source behind or no coverage: last confirmed, currently unverified.
                            state.last_note =
                                Some("previous confirmation currently unverified".into());
                            self.confirms.put(&state)?;
                            record
                        }
                    }
                    _ => return Err(SubmitError::Wallet(Error::DraftConflict)),
                };
                Ok(LookupOutcomeRecorded {
                    outcome: LookupOutcome::NotSeen { checked_height },
                    record,
                })
            }
            Ok(LookupReport::Unavailable { reason }) => {
                let record = self.journal.get(&draft_id)?;
                self.apply_unavailable(&record, now, reason.clone())?;
                Ok(LookupOutcomeRecorded {
                    outcome: LookupOutcome::Unavailable { reason },
                    record,
                })
            }
        }
    }

    /// Unavailable: keep the prior status; when the record was previously
    /// confirmed, mark "last confirmed, currently unverified" (§7.1).
    pub(crate) fn apply_unavailable(
        &self,
        record: &DraftRecord,
        now: u64,
        reason: String,
    ) -> std::result::Result<(), SubmitError> {
        let mut state = self.observe_state(record);
        state.last_checked_at = Some(now);
        state.last_state = Some(LookupState::Unavailable);
        state.last_note = Some(reason);
        self.confirms.put(&state)?;
        Ok(())
    }

    /// Fresh (or history-recovered) observe state for one record.
    fn observe_state(&self, record: &DraftRecord) -> ObserveState {
        let mut state = self
            .confirms
            .get(&record.draft_id)
            .ok()
            .flatten()
            .unwrap_or_else(|| ObserveState::new(&record.draft_id, &record.tx_id));
        // Repair pass: a lost side file rebuilds inclusion from the
        // durable history evidence.
        if record.status == TxStatus::Confirmed && state.inclusion.is_none() {
            state.inclusion = inclusion_from_history(record);
            state.last_state = Some(LookupState::Unavailable);
        }
        state
    }

    /// Adding signatures leaves both the ID and the fee-inclusive hash unchanged.
    /// Check both against the journal before submitting the signed bytes.
    fn assert_identity(
        &self,
        record: &DraftRecord,
        signed: &[u8],
    ) -> std::result::Result<(), SubmitError> {
        let tx = sdk::decode_transaction(signed, sdk::mainnet_address_policy().context())
            .map_err(|_| SubmitError::Wallet(Error::TxFormat))?;
        if hex::encode(tx.id().as_array()) != record.tx_id
            || hex::encode(tx.hash().as_array()) != record.tx_hash
            || hex::encode(super::review::unsigned_bytes_of(&tx)) != record.unsigned_bytes_hex
        {
            return Err(SubmitError::Wallet(Error::InvalidFile));
        }
        Ok(())
    }
}

pub(crate) fn same_chain_head(a: &SourceSnapshot, b: &SourceSnapshot) -> bool {
    a.source_id == b.source_id
        && a.chain_id == b.chain_id
        && a.genesis_hash == b.genesis_hash
        && a.tip_height == b.tip_height
        && a.tip_hash == b.tip_hash
        && a.synced
        && b.synced
}

fn outcome_kind_of(outcome: &AttemptOutcome) -> SubmitOutcomeKind {
    match outcome {
        AttemptOutcome::Sent => SubmitOutcomeKind::Accepted,
        AttemptOutcome::Duplicate => SubmitOutcomeKind::KnownDuplicate,
        AttemptOutcome::Rejected(reason) => SubmitOutcomeKind::Rejected(reason.clone()),
        AttemptOutcome::NoResponse | AttemptOutcome::ReceiptLost => {
            SubmitOutcomeKind::Unknown("no_response".to_owned())
        }
    }
}

fn decode_hex(text: &str) -> std::result::Result<Vec<u8>, SubmitError> {
    hex::decode(text).map_err(|_| SubmitError::Wallet(Error::InvalidFile))
}

#[cfg(test)]
mod tests {
    use super::super::handoff::compute_review_id;
    use super::super::profile::{
        build_hac_v1_unsigned, ChainProfile, UnsignedParams, DEVKIT_TEST_GENESIS_HASH,
        PROFILE_HAC_V1,
    };
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{atomic::AtomicUsize, Condvar};
    use sys::Account;

    const NOW: u64 = 1_766_300_000;
    const SOURCE: &str = "fake-node-1";

    // ---- fake gateway (deterministic; counts every call) --------------------

    struct FakeGateway {
        source: String,
        snapshot: Mutex<SourceSnapshot>,
        submit_behavior: Mutex<SubmitBehavior>,
        lookup_script: Mutex<VecDeque<LookupReport>>,
        submit_calls: AtomicUsize,
        lookup_calls: AtomicUsize,
        preflight_calls: AtomicUsize,
        preflight_outcome: Mutex<PreflightOutcome>,
        balance_override: Mutex<Option<BalanceState>>,
        balance_amount: Mutex<u128>,
        fee_floor_override: Mutex<Option<u128>>,
        submitted: Mutex<Vec<Vec<u8>>>,
    }

    #[derive(Clone)]
    enum SubmitBehavior {
        Outcome(SubmitOutcome),
        Error(TxNodeError),
        /// Block until released (single-flight concurrency test).
        Hold(Arc<(Mutex<bool>, Condvar)>),
    }

    impl FakeGateway {
        fn new() -> Self {
            Self::with_source(SOURCE.to_owned())
        }

        fn with_source(source: String) -> Self {
            let snapshot_source = source.clone();
            FakeGateway {
                source,
                snapshot: Mutex::new(SourceSnapshot {
                    source_id: snapshot_source,
                    generation: 7,
                    chain_id: ChainProfile::devkit_test().chain_id,
                    genesis_hash: DEVKIT_TEST_GENESIS_HASH,
                    tip_height: 100,
                    tip_hash: "ab".repeat(32),
                    tip_time: NOW,
                    synced: true,
                }),
                submit_behavior: Mutex::new(SubmitBehavior::Outcome(SubmitOutcome::Accepted {
                    relay: Some("relay-1".into()),
                })),
                lookup_script: Mutex::new(VecDeque::new()),
                submit_calls: AtomicUsize::new(0),
                lookup_calls: AtomicUsize::new(0),
                preflight_calls: AtomicUsize::new(0),
                preflight_outcome: Mutex::new(PreflightOutcome::Accepted),
                balance_override: Mutex::new(None),
                balance_amount: Mutex::new(1_000_000_000),
                fee_floor_override: Mutex::new(None),
                submitted: Mutex::new(Vec::new()),
            }
        }

        fn set_balance_amount(&self, zhu: u128) {
            *self.balance_amount.lock().unwrap() = zhu;
        }

        fn set_submit_outcome(&self, outcome: SubmitOutcome) {
            *self.submit_behavior.lock().unwrap() = SubmitBehavior::Outcome(outcome);
        }

        fn set_submit_error(&self, error: TxNodeError) {
            *self.submit_behavior.lock().unwrap() = SubmitBehavior::Error(error);
        }

        fn set_submit_hold(&self) -> Arc<(Mutex<bool>, Condvar)> {
            let shared = Arc::new((Mutex::new(false), Condvar::new()));
            *self.submit_behavior.lock().unwrap() = SubmitBehavior::Hold(Arc::clone(&shared));
            shared
        }

        fn set_lookup(&self, report: LookupReport) {
            let mut script = self.lookup_script.lock().unwrap();
            script.clear();
            script.push_back(report);
        }

        fn set_lookup_seq(&self, reports: &[LookupReport]) {
            *self.lookup_script.lock().unwrap() = reports.iter().cloned().collect();
        }

        fn set_preflight(&self, outcome: PreflightOutcome) {
            *self.preflight_outcome.lock().unwrap() = outcome;
        }

        fn submitted_bytes(&self) -> Vec<Vec<u8>> {
            self.submitted.lock().unwrap().clone()
        }

        fn snapshot(&self) -> SourceSnapshot {
            self.snapshot.lock().unwrap().clone()
        }

        fn set_tip(&self, height: u64) {
            self.snapshot.lock().unwrap().tip_height = height;
        }
    }

    impl TxGateway for FakeGateway {
        fn source_id(&self) -> &str {
            &self.source
        }
        fn snapshot(&self) -> std::result::Result<SourceSnapshot, TxNodeError> {
            Ok(self.snapshot())
        }
        fn balance(&self, address: &str) -> std::result::Result<BalanceReport, TxNodeError> {
            let state = *self.balance_override.lock().unwrap();
            Ok(BalanceReport {
                address: address.to_owned(),
                amount_zhu: *self.balance_amount.lock().unwrap(),
                state: state.unwrap_or(BalanceState::Value),
                height: Some(self.snapshot().tip_height),
            })
        }
        fn fee_quote(&self, _signed_size: usize) -> std::result::Result<FeeQuote, TxNodeError> {
            let floor = *self.fee_floor_override.lock().unwrap();
            Ok(FeeQuote {
                floor_zhu: Some(floor.unwrap_or(50_000)),
                suggested_zhu: Some(100_000),
                unit: "zhu".into(),
                applicable_height: Some(self.snapshot().tip_height),
            })
        }
        fn preflight(&self, _signed: &[u8]) -> std::result::Result<PreflightReport, TxNodeError> {
            self.preflight_calls.fetch_add(1, Ordering::SeqCst);
            Ok(PreflightReport {
                local_only: true,
                outcome: self.preflight_outcome.lock().unwrap().clone(),
                base_height: Some(100),
            })
        }
        fn submit(&self, signed: &[u8]) -> std::result::Result<SubmitOutcome, TxNodeError> {
            self.submit_calls.fetch_add(1, Ordering::SeqCst);
            self.submitted.lock().unwrap().push(signed.to_vec());
            let behavior = self.submit_behavior.lock().unwrap().clone();
            match behavior {
                SubmitBehavior::Outcome(outcome) => Ok(outcome),
                SubmitBehavior::Error(error) => Err(error),
                SubmitBehavior::Hold(shared) => {
                    let (flag, condvar) = &*shared;
                    let mut released = flag.lock().unwrap();
                    while !*released {
                        released = condvar.wait(released).unwrap();
                    }
                    Ok(SubmitOutcome::Accepted { relay: None })
                }
            }
        }
        fn lookup(&self, _tx_id: &str) -> std::result::Result<LookupReport, TxNodeError> {
            self.lookup_calls.fetch_add(1, Ordering::SeqCst);
            match self.lookup_script.lock().unwrap().pop_front() {
                Some(report) => Ok(report),
                None => Ok(LookupReport::NotSeen {
                    checked_height: Some(100),
                }),
            }
        }
    }

    // ---- fixtures ------------------------------------------------------------

    fn payer() -> Account {
        Account::create_by_secret_key_value([11; 32]).expect("payer")
    }

    fn recipient() -> Account {
        Account::create_by_secret_key_value([12; 32]).expect("recipient")
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        engine: SubmitEngine,
        gateway: FakeGateway,
        draft_id: String,
        signed: Vec<u8>,
    }

    /// Build the canonical hac-v1 signed fixture bytes and seed `engine`
    /// with a ReadyToBroadcast record for `id`.
    fn seed_ready_record(engine: &SubmitEngine, id: &str) -> Vec<u8> {
        let profile = ChainProfile::devkit_test();
        let payer = payer();
        let unsigned = build_hac_v1_unsigned(
            &profile,
            &UnsignedParams {
                payer: field::Address::from(*payer.address()),
                recipient: field::Address::from(*recipient().address()),
                amount: field::Amount::from("1.25").expect("amount"),
                fee: field::Amount::from("0.001").expect("fee"),
                timestamp: NOW,
            },
            NOW,
        )
        .expect("unsigned builds");
        let unsigned_tx =
            sdk::decode_transaction(&unsigned, sdk::mainnet_address_policy().context())
                .expect("decodes");
        let signed = sdk::txbuild::encode_transaction(
            &sdk::sign_transaction(
                &unsigned_tx,
                &[&payer],
                sdk::mainnet_address_policy().context(),
            )
            .expect("signs"),
        );
        let record = DraftRecord {
            format_version: 2,
            draft_id: id.to_owned(),
            parent_draft_id: None,
            account: field::Address::from(*payer.address()).to_readable(),
            profile: PROFILE_HAC_V1.to_owned(),
            chain_id: profile.chain_id,
            genesis_hash: hex::encode(DEVKIT_TEST_GENESIS_HASH),
            unsigned_bytes_hex: hex::encode(&unsigned),
            review_id_hex: hex::encode(compute_review_id(
                PROFILE_HAC_V1,
                profile.chain_id,
                &DEVKIT_TEST_GENESIS_HASH,
                &unsigned,
            )),
            tx_id: hex::encode(unsigned_tx.id().as_array()),
            tx_hash: hex::encode(unsigned_tx.hash().as_array()),
            amount_zhu: 125_000_000,
            fee_zhu: 100_000,
            source_id: Some(SOURCE.to_owned()),
            balance_height: Some(100),
            created_at: NOW - 60,
            status: TxStatus::Draft,
            history: Vec::new(),
            attempts: Vec::new(),
            signed_bytes: None,
        };
        engine.journal().create(record).unwrap();
        engine
            .journal()
            .transition(
                id,
                TxStatus::AwaitingSignature,
                NOW - 50,
                Evidence::FileExported,
            )
            .unwrap();
        engine
            .journal()
            .store_signed(id, &signed, NOW - 40)
            .unwrap();
        engine
            .journal()
            .transition(
                id,
                TxStatus::ReadyToBroadcast,
                NOW - 30,
                Evidence::SignatureImported,
            )
            .unwrap();
        signed
    }

    fn ready_fixture(id: &str) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let engine = SubmitEngine::open(dir.path()).unwrap();
        let signed = seed_ready_record(&engine, id);
        Fixture {
            _dir: dir,
            engine,
            gateway: FakeGateway::new(),
            draft_id: id.to_owned(),
            signed,
        }
    }

    fn prepared(fx: &Fixture) -> PreparedSubmission {
        fx.engine
            .prepare(
                &fx.draft_id,
                &fx.gateway.snapshot(),
                &fx.gateway,
                NOW,
                &SubmitOptions::default(),
            )
            .expect("prepare")
    }

    // ---- V09 logic -------------------------------------------------------------

    #[test]
    fn prepare_send_accepted_happy_path() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let prepared = prepared(&fx);
        assert_eq!(prepared.tx_id.len(), 64);
        assert_eq!(prepared.source_generation, 7);
        assert_eq!(prepared.signed_len, fx.signed.len());

        let outcome = fx
            .engine
            .send(&fx.draft_id, &fx.gateway, NOW + 1)
            .expect("send");
        assert_eq!(outcome.kind, SubmitOutcomeKind::Accepted);
        assert_eq!(outcome.record.status, TxStatus::Submitted);
        assert_eq!(fx.gateway.submit_calls.load(Ordering::SeqCst), 1);

        let record = fx.engine.journal().get(&fx.draft_id).unwrap();
        assert_eq!(record.status, TxStatus::Submitted);
        assert_eq!(record.attempts.len(), 2);
        // Attempt 1: persisted BEFORE the send, WITH the exact bytes.
        assert_eq!(record.attempts[0].outcome, AttemptOutcome::NoResponse);
        assert_eq!(
            record.attempts[0].slot_sha256.as_deref(),
            record
                .signed_bytes
                .as_ref()
                .map(|slot| slot.sha256_hex.as_str())
        );
        assert!(record.attempts[0].bytes_sent_hex.is_none());
        assert_eq!(record.attempts[1].outcome, AttemptOutcome::Sent);
        assert_eq!(record.attempts[1].bytes_sent_hex, None);
        assert!(!serde_json::to_string(&record)
            .unwrap()
            .contains(&hex::encode(&fx.signed)));
        let last = record.history.last().unwrap();
        assert_eq!(
            (last.from, last.to),
            (TxStatus::Submitting, TxStatus::Submitted)
        );
        assert_eq!(
            last.evidence,
            Evidence::NodeResponse {
                source_id: SOURCE.to_owned()
            }
        );
    }

    #[test]
    fn double_send_is_blocked_by_single_flight_without_a_second_gateway_hit() {
        let fx = ready_fixture("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        let shared = fx.gateway.set_submit_hold();
        prepared(&fx);
        let engine = &fx.engine;
        let gateway = &fx.gateway;
        let id = &fx.draft_id;
        std::thread::scope(|scope| {
            let first = scope.spawn(move || engine.send(id, gateway, NOW + 1));
            // Wait until the first send is parked inside the gateway.
            for _ in 0..400 {
                if fx.gateway.submit_calls.load(Ordering::SeqCst) == 1 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let second = fx.engine.send(id, gateway, NOW + 2);
            assert!(
                matches!(second, Err(SubmitError::Busy)),
                "second concurrent send must be Busy"
            );

            let (flag, condvar) = &*shared;
            *flag.lock().unwrap() = true;
            condvar.notify_all();
            let first = first.join().unwrap().expect("first send completes");
            assert_eq!(first.kind, SubmitOutcomeKind::Accepted);
        });

        assert_eq!(
            fx.gateway.submit_calls.load(Ordering::SeqCst),
            1,
            "exactly one gateway hit"
        );
        assert_eq!(
            fx.engine.journal().get(id).unwrap().status,
            TxStatus::Submitted
        );
    }

    #[test]
    fn known_duplicate_transitions_submitted_and_auto_rechecks() {
        let fx = ready_fixture("cccccccccccccccccccccccccccccccc");
        fx.gateway.set_submit_outcome(SubmitOutcome::KnownDuplicate);
        fx.gateway.set_lookup(LookupReport::InPool);
        prepared(&fx);
        let outcome = fx
            .engine
            .send(&fx.draft_id, &fx.gateway, NOW + 1)
            .expect("send");
        assert_eq!(outcome.kind, SubmitOutcomeKind::KnownDuplicate);
        assert_eq!(outcome.followup_lookup, Some(LookupOutcome::Pool));
        assert_eq!(
            fx.gateway.submit_calls.load(Ordering::SeqCst),
            1,
            "不计第二笔"
        );
        assert_eq!(fx.gateway.lookup_calls.load(Ordering::SeqCst), 1);
        let record = fx.engine.journal().get(&fx.draft_id).unwrap();
        assert_eq!(record.status, TxStatus::Submitted);
        assert_eq!(record.attempts.len(), 2);
        assert_eq!(record.attempts[1].outcome, AttemptOutcome::Duplicate);
        let state = fx.engine.confirms().get(&fx.draft_id).unwrap().unwrap();
        assert_eq!(state.last_state, Some(LookupState::Pool));
    }

    #[test]
    fn clear_rejection_records_reason_and_never_resends() {
        let fx = ready_fixture("dddddddddddddddddddddddddddddddd");
        fx.gateway.set_submit_outcome(SubmitOutcome::Rejected {
            reason: "fee below pool floor".into(),
        });
        prepared(&fx);
        let outcome = fx
            .engine
            .send(&fx.draft_id, &fx.gateway, NOW + 1)
            .expect("send");
        assert_eq!(
            outcome.kind,
            SubmitOutcomeKind::Rejected("fee below pool floor".into())
        );
        assert_eq!(outcome.record.status, TxStatus::Rejected);
        assert_eq!(fx.gateway.submit_calls.load(Ordering::SeqCst), 1);
        // Rejected is terminal: another send is refused outright.
        assert!(matches!(
            fx.engine.send(&fx.draft_id, &fx.gateway, NOW + 2),
            Err(SubmitError::Wallet(Error::DraftConflict))
        ));
        assert_eq!(fx.gateway.submit_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn gateway_error_is_result_unknown_and_recovery_rechecks_without_resending() {
        let fx = ready_fixture("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
        fx.gateway.set_submit_error(TxNodeError::Timeout);
        prepared(&fx);
        let outcome = fx
            .engine
            .send(&fx.draft_id, &fx.gateway, NOW + 1)
            .expect("unknown");
        assert_eq!(outcome.kind, SubmitOutcomeKind::Unknown("timeout".into()));
        assert_eq!(outcome.record.status, TxStatus::Unknown);
        assert_eq!(fx.gateway.submit_calls.load(Ordering::SeqCst), 1);

        // Restart recovery pass 1: recheck finds the tx in the pool → the
        // outcome is recorded, the status STAYS Unknown (frozen journal
        // table has no Unknown→Submitted edge — documented deviation), and
        // there is still exactly one submit call.
        fx.gateway.set_lookup(LookupReport::InPool);
        let recovered = fx.engine.recover(&fx.gateway, NOW + 5).expect("recover");
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].before, TxStatus::Unknown);
        assert_eq!(recovered[0].after, TxStatus::Unknown);
        assert_eq!(recovered[0].outcome, Ok(Some(LookupOutcome::Pool)));
        let state = fx.engine.confirms().get(&fx.draft_id).unwrap().unwrap();
        assert_eq!(state.last_state, Some(LookupState::Pool));
        assert_eq!(
            fx.gateway.submit_calls.load(Ordering::SeqCst),
            1,
            "never auto-resend"
        );

        // Pass 2: canonical confirmation via the legal Unknown→Confirmed edge.
        fx.gateway.set_lookup_seq(&[LookupReport::Confirmed {
            stable: false,
            height: 100,
            block_hash: "ab".repeat(32),
            head_height: 102,
        }]);
        let again = fx.engine.recover(&fx.gateway, NOW + 6).expect("recover");
        assert_eq!(again[0].after, TxStatus::Confirmed);
        let state = fx.engine.confirms().get(&fx.draft_id).unwrap().unwrap();
        assert_eq!(state.inclusion.as_ref().map(|i| i.height), Some(100));
        assert_eq!(state.confirmations, Some(3));
        assert_eq!(fx.gateway.submit_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn receipt_lost_downgrades_to_unknown_status_stays_submitting() {
        let fx = ready_fixture("ffffffffffffffffffffffffffffffff");
        fx.engine.set_receipt_write_fails(true);
        prepared(&fx);
        let outcome = fx
            .engine
            .send(&fx.draft_id, &fx.gateway, NOW + 1)
            .expect("send");
        assert_eq!(
            outcome.kind,
            SubmitOutcomeKind::Unknown("receipt_lost".into())
        );
        let record = fx.engine.journal().get(&fx.draft_id).unwrap();
        assert_eq!(
            record.status,
            TxStatus::Submitting,
            "no receipt, no transition"
        );
        assert_eq!(
            record.attempts.last().map(|a| a.outcome.clone()),
            Some(AttemptOutcome::ReceiptLost)
        );
        fx.engine.set_receipt_write_fails(false);

        // Recovery finds the pool sighting → Submitted, still one submit.
        fx.gateway.set_lookup(LookupReport::InPool);
        let recovered = fx.engine.recover(&fx.gateway, NOW + 5).expect("recover");
        assert_eq!(recovered[0].after, TxStatus::Submitted);
        assert_eq!(fx.gateway.submit_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn crash_simulation_reopen_recovers_submitting_record_without_a_send() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa02".to_owned();
        let gateway = FakeGateway::new();
        {
            let engine = SubmitEngine::open(&path).unwrap();
            seed_ready_record(&engine, &id);
            engine
                .prepare(
                    &id,
                    &gateway.snapshot(),
                    &gateway,
                    NOW,
                    &SubmitOptions::default(),
                )
                .expect("prepare");
            // Crash window: Submitting + persisted attempt bytes on disk.
            let record = engine.journal().get(&id).unwrap();
            assert_eq!(record.status, TxStatus::Submitting);
            assert!(record.attempts.last().unwrap().slot_sha256.is_some());
        }
        // Restart: recover rechecks, never resends.
        gateway.set_lookup(LookupReport::InPool);
        let engine = SubmitEngine::open(&path).unwrap();
        let recovered = engine.recover(&gateway, NOW + 5).expect("recover");
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].before, TxStatus::Submitting);
        assert_eq!(recovered[0].after, TxStatus::Submitted);
        assert_eq!(
            gateway.submit_calls.load(Ordering::SeqCst),
            0,
            "no auto-resend"
        );
        assert_eq!(
            engine.journal().get(&id).unwrap().status,
            TxStatus::Submitted
        );
        dir.close().ok();
    }

    #[test]
    fn restart_with_not_seen_recheck_yields_unknown_with_restart_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa03".to_owned();
        let gateway = FakeGateway::new();
        {
            let engine = SubmitEngine::open(&path).unwrap();
            seed_ready_record(&engine, &id);
            engine
                .prepare(
                    &id,
                    &gateway.snapshot(),
                    &gateway,
                    NOW,
                    &SubmitOptions::default(),
                )
                .expect("prepare");
        }
        let engine = SubmitEngine::open(&path).unwrap();
        let recovered = engine.recover(&gateway, NOW + 5).expect("recover");
        assert_eq!(recovered[0].after, TxStatus::Unknown);
        let record = engine.journal().get(&id).unwrap();
        assert_eq!(
            record.history.last().unwrap().evidence,
            Evidence::RestartRecovery
        );
        assert_eq!(gateway.submit_calls.load(Ordering::SeqCst), 0);
        dir.close().ok();
    }

    #[test]
    fn recover_skips_records_submitted_via_another_source() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa13".to_owned();
        let gateway = FakeGateway::new();
        {
            let engine = SubmitEngine::open(&path).unwrap();
            seed_ready_record(&engine, &id);
            engine
                .prepare(
                    &id,
                    &gateway.snapshot(),
                    &gateway,
                    NOW,
                    &SubmitOptions::default(),
                )
                .expect("prepare");
        }
        // A different configured source must not be consulted about the
        // other source's in-flight attempt (switching sources cancels the old broadcast confirmation).
        let other = FakeGateway::with_source("other-node".to_owned());
        let engine = SubmitEngine::open(&path).unwrap();
        let recovered = engine.recover(&other, NOW + 5).expect("recover");
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].before, TxStatus::Submitting);
        assert_eq!(
            recovered[0].after,
            TxStatus::Submitting,
            "skipped, not asserted"
        );
        assert!(recovered[0].outcome.is_err());
        assert_eq!(other.lookup_calls.load(Ordering::SeqCst), 0);
        assert_eq!(other.submit_calls.load(Ordering::SeqCst), 0);
        dir.close().ok();
    }

    // ---- retry -------------------------------------------------------------------

    #[test]
    fn retry_requires_not_seen_and_sends_identical_bytes() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa04");
        fx.gateway.set_submit_error(TxNodeError::Timeout);
        prepared(&fx);
        fx.engine
            .send(&fx.draft_id, &fx.gateway, NOW + 1)
            .expect("unknown");
        assert_eq!(fx.gateway.submit_calls.load(Ordering::SeqCst), 1);
        let snapshot = fx.gateway.snapshot();

        // Retry is refused on anything but a verified NotSeen report.
        for bogus in [
            LookupReport::InPool,
            LookupReport::Confirmed {
                stable: false,
                height: 100,
                block_hash: "ab".repeat(32),
                head_height: 100,
            },
            LookupReport::Unavailable {
                reason: "no coverage".into(),
            },
        ] {
            assert!(matches!(
                fx.engine
                    .retry_send(&fx.draft_id, &snapshot, &bogus, &fx.gateway, NOW + 10),
                Err(SubmitError::Wallet(Error::DraftConflict))
            ));
        }
        assert_eq!(fx.gateway.submit_calls.load(Ordering::SeqCst), 1);

        // The legitimate path: explicit NotSeen.
        let not_seen = LookupReport::NotSeen {
            checked_height: Some(snapshot.tip_height),
        };
        fx.gateway.set_lookup(not_seen.clone());
        fx.gateway
            .set_submit_outcome(SubmitOutcome::Accepted { relay: None });
        let outcome = fx
            .engine
            .retry_send(&fx.draft_id, &snapshot, &not_seen, &fx.gateway, NOW + 10)
            .expect("retry");
        assert_eq!(outcome.kind, SubmitOutcomeKind::Accepted);
        assert_eq!(outcome.record.status, TxStatus::Submitted);
        assert_eq!(fx.gateway.submit_calls.load(Ordering::SeqCst), 2);

        // Byte-equality: the retry sent EXACTLY the stored bytes.
        let submitted = fx.gateway.submitted_bytes();
        assert_eq!(submitted.len(), 2);
        assert_eq!(submitted[0], submitted[1], "identical bytes, no fee bump");
        let record = fx.engine.journal().get(&fx.draft_id).unwrap();
        assert_eq!(record.attempts.len(), 4);
        assert_eq!(
            record.attempts[2].slot_sha256.as_deref(),
            record.attempts[0].slot_sha256.as_deref(),
            "retry attempt re-persists the same bytes"
        );
    }

    #[test]
    fn retry_refuses_unsynced_snapshot_and_terminal_statuses() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa05");
        let snapshot = fx.gateway.snapshot();
        // Terminal record: refused before any send.
        assert!(matches!(
            fx.engine.retry_send(
                &fx.draft_id,
                &snapshot,
                &LookupReport::NotSeen {
                    checked_height: None
                },
                &fx.gateway,
                NOW + 10,
            ),
            Err(SubmitError::Wallet(Error::DraftConflict))
        ));
        assert_eq!(fx.gateway.submit_calls.load(Ordering::SeqCst), 0);

        fx.gateway.set_submit_error(TxNodeError::Timeout);
        prepared(&fx);
        fx.engine.send(&fx.draft_id, &fx.gateway, NOW + 1).unwrap();
        let mut unsynced = fx.gateway.snapshot();
        unsynced.synced = false;
        assert!(matches!(
            fx.engine.retry_send(
                &fx.draft_id,
                &unsynced,
                &LookupReport::NotSeen {
                    checked_height: None
                },
                &fx.gateway,
                NOW + 10,
            ),
            Err(SubmitError::SourceUnavailable(_))
        ));
        assert_eq!(fx.gateway.submit_calls.load(Ordering::SeqCst), 1);
    }

    // ---- V10 logic -----------------------------------------------------------------

    #[test]
    fn confirmation_records_inclusion_and_confirmation_count() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa06");
        fx.gateway
            .set_submit_outcome(SubmitOutcome::Accepted { relay: None });
        prepared(&fx);
        fx.engine.send(&fx.draft_id, &fx.gateway, NOW + 1).unwrap();

        fx.gateway.set_lookup_seq(&[LookupReport::Confirmed {
            stable: false,
            height: 100,
            block_hash: "cd".repeat(32),
            head_height: 105,
        }]);
        let outcome = fx
            .engine
            .recheck(&fx.draft_id, &fx.gateway, NOW + 2)
            .expect("recheck");
        assert_eq!(
            outcome.outcome,
            LookupOutcome::Confirmed {
                height: 100,
                block_hash: "cd".repeat(32),
                head_height: 105,
                confirmations: 6,
            }
        );
        assert_eq!(outcome.record.status, TxStatus::Confirmed);
        let state = fx.engine.confirms().get(&fx.draft_id).unwrap().unwrap();
        assert_eq!(state.inclusion.as_ref().map(|i| i.height), Some(100));
        assert_eq!(state.confirmations, Some(6));
        assert!(!state.stable, "six confirmations do not override the node");
        // confirmations = tip.height - inclusion.height + 1
        assert_eq!(105 - 100 + 1, 6);
    }

    #[test]
    fn head_advance_with_still_present_tx_keeps_confirmed() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa07");
        fx.gateway
            .set_submit_outcome(SubmitOutcome::Accepted { relay: None });
        prepared(&fx);
        fx.engine.send(&fx.draft_id, &fx.gateway, NOW + 1).unwrap();
        fx.gateway.set_lookup_seq(&[LookupReport::Confirmed {
            stable: false,
            height: 100,
            block_hash: "cd".repeat(32),
            head_height: 100,
        }]);
        fx.engine
            .recheck(&fx.draft_id, &fx.gateway, NOW + 2)
            .unwrap();
        assert_eq!(
            fx.engine.journal().get(&fx.draft_id).unwrap().status,
            TxStatus::Confirmed
        );

        // New head: same inclusion block still present.
        let mut snapshot = fx.gateway.snapshot();
        snapshot.tip_height = 103;
        fx.gateway.set_lookup_seq(&[LookupReport::Confirmed {
            stable: false,
            height: 100,
            block_hash: "cd".repeat(32),
            head_height: 103,
        }]);
        let outcome = fx
            .engine
            .observe_head(&fx.draft_id, &snapshot, &fx.gateway, NOW + 3)
            .expect("observe");
        assert_eq!(outcome.record.status, TxStatus::Confirmed);
        let state = fx.engine.confirms().get(&fx.draft_id).unwrap().unwrap();
        assert_eq!(state.confirmations, Some(4));
        // History gained no reorg row.
        let record = fx.engine.journal().get(&fx.draft_id).unwrap();
        assert!(record
            .history
            .iter()
            .all(|change| change.evidence != Evidence::Reorg));
    }

    #[test]
    fn reorg_from_confirmed_yields_unknown_with_reorg_evidence_and_old_evidence_kept() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa08");
        fx.gateway
            .set_submit_outcome(SubmitOutcome::Accepted { relay: None });
        prepared(&fx);
        fx.engine.send(&fx.draft_id, &fx.gateway, NOW + 1).unwrap();
        fx.gateway.set_lookup_seq(&[LookupReport::Confirmed {
            stable: false,
            height: 100,
            block_hash: "cd".repeat(32),
            head_height: 100,
        }]);
        fx.engine
            .recheck(&fx.draft_id, &fx.gateway, NOW + 2)
            .unwrap();
        let confirmed = fx.engine.journal().get(&fx.draft_id).unwrap();
        let confirmed_history_len = confirmed.history.len();

        // The inclusion block left the canonical chain: a synced source at a
        // covering height reports NotSeen.
        let mut snapshot = fx.gateway.snapshot();
        snapshot.tip_height = 110;
        fx.gateway.set_lookup_seq(&[LookupReport::NotSeen {
            checked_height: Some(110),
        }]);
        let outcome = fx
            .engine
            .observe_head(&fx.draft_id, &snapshot, &fx.gateway, NOW + 4)
            .expect("observe");
        assert_eq!(outcome.record.status, TxStatus::Unknown);
        let record = fx.engine.journal().get(&fx.draft_id).unwrap();
        let last = record.history.last().unwrap();
        assert_eq!(
            (last.from, last.to),
            (TxStatus::Confirmed, TxStatus::Unknown)
        );
        assert_eq!(last.evidence, Evidence::Reorg);
        // Old evidence retained verbatim.
        assert_eq!(record.history.len(), confirmed_history_len + 1);
        assert!(record.history[..confirmed_history_len].contains(confirmed.history.last().unwrap()));
        let state = fx.engine.confirms().get(&fx.draft_id).unwrap().unwrap();
        assert!(
            state.inclusion.is_none(),
            "reorged inclusion is no longer claimed"
        );

        // Re-inclusion in a DIFFERENT canonical block: Unknown → Confirmed.
        fx.gateway.set_lookup_seq(&[LookupReport::Confirmed {
            stable: false,
            height: 108,
            block_hash: "ee".repeat(32),
            head_height: 108,
        }]);
        let again = fx
            .engine
            .recheck(&fx.draft_id, &fx.gateway, NOW + 5)
            .unwrap();
        assert_eq!(again.record.status, TxStatus::Confirmed);
        let state = fx.engine.confirms().get(&fx.draft_id).unwrap().unwrap();
        assert_eq!(state.inclusion.as_ref().map(|i| i.height), Some(108));
        assert_eq!(state.confirmations, Some(1));
    }

    #[test]
    fn reconfirmed_in_a_different_block_walks_reorg_then_confirm() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa14");
        fx.gateway
            .set_submit_outcome(SubmitOutcome::Accepted { relay: None });
        prepared(&fx);
        fx.engine.send(&fx.draft_id, &fx.gateway, NOW + 1).unwrap();
        fx.gateway.set_lookup_seq(&[LookupReport::Confirmed {
            stable: false,
            height: 100,
            block_hash: "cd".repeat(32),
            head_height: 100,
        }]);
        fx.engine
            .recheck(&fx.draft_id, &fx.gateway, NOW + 2)
            .unwrap();

        // Same tx, now canonical in a DIFFERENT block: the observe path
        // walks Confirmed → Unknown (Reorg) → Confirmed (new evidence).
        let mut snapshot = fx.gateway.snapshot();
        snapshot.tip_height = 109;
        fx.gateway.set_lookup_seq(&[LookupReport::Confirmed {
            stable: false,
            height: 107,
            block_hash: "ee".repeat(32),
            head_height: 109,
        }]);
        let outcome = fx
            .engine
            .observe_head(&fx.draft_id, &snapshot, &fx.gateway, NOW + 3)
            .expect("observe");
        assert_eq!(outcome.record.status, TxStatus::Confirmed);
        let record = fx.engine.journal().get(&fx.draft_id).unwrap();
        let changes: Vec<_> = record.history.iter().rev().take(2).collect();
        assert_eq!(
            (changes[1].from, changes[1].to),
            (TxStatus::Confirmed, TxStatus::Unknown)
        );
        assert_eq!(changes[1].evidence, Evidence::Reorg);
        assert_eq!(
            (changes[0].from, changes[0].to),
            (TxStatus::Unknown, TxStatus::Confirmed)
        );
        let state = fx.engine.confirms().get(&fx.draft_id).unwrap().unwrap();
        assert_eq!(state.inclusion.as_ref().map(|i| i.height), Some(107));
        assert_eq!(state.confirmations, Some(3));
    }

    #[test]
    fn reorg_requires_a_covering_not_seen_height() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa09");
        fx.gateway
            .set_submit_outcome(SubmitOutcome::Accepted { relay: None });
        prepared(&fx);
        fx.engine.send(&fx.draft_id, &fx.gateway, NOW + 1).unwrap();
        fx.gateway.set_lookup_seq(&[LookupReport::Confirmed {
            stable: false,
            height: 100,
            block_hash: "cd".repeat(32),
            head_height: 100,
        }]);
        fx.engine
            .recheck(&fx.draft_id, &fx.gateway, NOW + 2)
            .unwrap();

        // A source BEHIND the recorded inclusion does not trigger a reorg.
        fx.gateway.set_tip(99);
        let snapshot = fx.gateway.snapshot();
        assert_eq!(
            fx.engine
                .observe_head(&fx.draft_id, &snapshot, &fx.gateway, NOW + 3)
                .expect("observe head behind inclusion")
                .outcome,
            LookupOutcome::Unavailable {
                reason: "source head behind recorded inclusion".into()
            }
        );
        assert_eq!(
            fx.engine.journal().get(&fx.draft_id).unwrap().status,
            TxStatus::Confirmed
        );
        let state = fx.engine.confirms().get(&fx.draft_id).unwrap().unwrap();
        assert!(state.confirmation_stale(), "上次确认,当前未核实");

        // A covering NotSeen DOES trigger the reorg.
        fx.gateway.set_tip(110);
        let snapshot = fx.gateway.snapshot();
        fx.gateway.set_lookup_seq(&[LookupReport::NotSeen {
            checked_height: Some(110),
        }]);
        let outcome = fx
            .engine
            .observe_head(&fx.draft_id, &snapshot, &fx.gateway, NOW + 4)
            .expect("observe");
        assert_eq!(outcome.record.status, TxStatus::Unknown);
    }

    #[test]
    fn observe_head_refuses_unsynced_or_chain_mismatched_sources() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0a");
        fx.gateway
            .set_submit_outcome(SubmitOutcome::Accepted { relay: None });
        prepared(&fx);
        fx.engine.send(&fx.draft_id, &fx.gateway, NOW + 1).unwrap();
        fx.gateway.set_lookup_seq(&[LookupReport::Confirmed {
            stable: false,
            height: 100,
            block_hash: "cd".repeat(32),
            head_height: 100,
        }]);
        fx.engine
            .recheck(&fx.draft_id, &fx.gateway, NOW + 2)
            .unwrap();

        let mut snapshot = fx.gateway.snapshot();
        snapshot.synced = false;
        assert!(matches!(
            fx.engine
                .observe_head(&fx.draft_id, &snapshot, &fx.gateway, NOW + 3),
            Err(SubmitError::SourceUnavailable(_))
        ));
        snapshot.synced = true;
        snapshot.chain_id = 1;
        assert!(matches!(
            fx.engine
                .observe_head(&fx.draft_id, &snapshot, &fx.gateway, NOW + 3),
            Err(SubmitError::SourceUnavailable(_))
        ));
        assert_eq!(
            fx.gateway.lookup_calls.load(Ordering::SeqCst),
            1,
            "no lookup ran"
        );
    }

    // ---- balance / fee / chain / preflight gates (no attempt on refusal) --------

    #[test]
    fn insufficient_balance_blocks_before_any_attempt() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0b");
        // Balance drops to 0.01 HAC; amount + fee needs 1.251 HAC.
        fx.gateway.set_balance_amount(1_000_000);
        let error = fx
            .engine
            .prepare(
                &fx.draft_id,
                &fx.gateway.snapshot(),
                &fx.gateway,
                NOW,
                &SubmitOptions::default(),
            )
            .expect_err("insufficient");
        assert_eq!(
            error,
            SubmitError::InsufficientBalance {
                shortfall_zhu: 125_000_000 + 100_000 - 1_000_000
            }
        );
        assert_eq!(
            fx.engine
                .journal()
                .get(&fx.draft_id)
                .unwrap()
                .attempts
                .len(),
            0,
            "no submit attempt recorded on refusal"
        );
        assert_eq!(fx.gateway.submit_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            fx.engine.journal().get(&fx.draft_id).unwrap().status,
            TxStatus::ReadyToBroadcast,
            "status untouched by the refused prepare"
        );
    }

    #[test]
    fn fee_floor_change_blocks_with_fee_changed_and_no_attempt() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0d");
        *fx.gateway.fee_floor_override.lock().unwrap() = Some(200_000);
        let error = fx
            .engine
            .prepare(
                &fx.draft_id,
                &fx.gateway.snapshot(),
                &fx.gateway,
                NOW,
                &SubmitOptions::default(),
            )
            .expect_err("fee changed");
        assert_eq!(
            error,
            SubmitError::FeeChanged {
                current_floor_zhu: Some(200_000)
            },
            "the actual current fee travels with the error"
        );
        assert_eq!(
            fx.engine
                .journal()
                .get(&fx.draft_id)
                .unwrap()
                .attempts
                .len(),
            0
        );
        assert_eq!(fx.gateway.submit_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn chain_identity_mismatch_blocks() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0e");
        let mut snapshot = fx.gateway.snapshot();
        snapshot.chain_id = 999;
        assert!(matches!(
            fx.engine.prepare(
                &fx.draft_id,
                &snapshot,
                &fx.gateway,
                NOW,
                &SubmitOptions::default()
            ),
            Err(SubmitError::Wallet(Error::ChainMismatch))
        ));
        let mut snapshot = fx.gateway.snapshot();
        snapshot.genesis_hash = [0x11; 32];
        assert!(matches!(
            fx.engine.prepare(
                &fx.draft_id,
                &snapshot,
                &fx.gateway,
                NOW,
                &SubmitOptions::default()
            ),
            Err(SubmitError::Wallet(Error::ChainMismatch))
        ));
        assert_eq!(
            fx.engine
                .journal()
                .get(&fx.draft_id)
                .unwrap()
                .attempts
                .len(),
            0
        );
    }

    #[test]
    fn unknown_balance_blocks_the_broadcast_check() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0f");
        *fx.gateway.balance_override.lock().unwrap() = Some(BalanceState::Unknown);
        assert!(matches!(
            fx.engine.prepare(
                &fx.draft_id,
                &fx.gateway.snapshot(),
                &fx.gateway,
                NOW,
                &SubmitOptions::default()
            ),
            Err(SubmitError::SourceUnavailable(_))
        ));
        assert_eq!(
            fx.engine
                .journal()
                .get(&fx.draft_id)
                .unwrap()
                .attempts
                .len(),
            0
        );
        assert_eq!(fx.gateway.submit_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn unsynced_source_blocks_prepare() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa15");
        let mut snapshot = fx.gateway.snapshot();
        snapshot.synced = false;
        assert!(matches!(
            fx.engine.prepare(
                &fx.draft_id,
                &snapshot,
                &fx.gateway,
                NOW,
                &SubmitOptions::default()
            ),
            Err(SubmitError::SourceUnavailable(_))
        ));
        assert_eq!(
            fx.engine
                .journal()
                .get(&fx.draft_id)
                .unwrap()
                .attempts
                .len(),
            0
        );
    }

    #[test]
    fn preflight_consent_gate_and_rejection() {
        // Without the ack the engine must not call preflight at all, even
        // though the fake would reject.
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa10");
        fx.gateway.set_preflight(PreflightOutcome::Rejected {
            classification: "policy".into(),
        });
        prepared(&fx);
        assert_eq!(fx.gateway.preflight_calls.load(Ordering::SeqCst), 0);
        drop(fx);

        // With the ack, a rejection blocks BEFORE any attempt is persisted.
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa11");
        fx.gateway.set_preflight(PreflightOutcome::Rejected {
            classification: "policy".into(),
        });
        let options = SubmitOptions {
            preflight_ack: true,
        };
        let error = fx
            .engine
            .prepare(
                &fx.draft_id,
                &fx.gateway.snapshot(),
                &fx.gateway,
                NOW,
                &options,
            )
            .expect_err("preflight rejected");
        assert_eq!(
            error,
            SubmitError::PreflightRejected {
                classification: "policy".into()
            }
        );
        assert_eq!(fx.gateway.preflight_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            fx.engine
                .journal()
                .get(&fx.draft_id)
                .unwrap()
                .attempts
                .len(),
            0,
            "a rejected preflight persists no attempt (nothing was sent)"
        );
        drop(fx);

        // Unsupported preflight continues (§4.2).
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa12");
        fx.gateway.set_preflight(PreflightOutcome::Unsupported);
        let options = SubmitOptions {
            preflight_ack: true,
        };
        fx.engine
            .prepare(
                &fx.draft_id,
                &fx.gateway.snapshot(),
                &fx.gateway,
                NOW,
                &options,
            )
            .expect("unsupported preflight does not block");
    }

    #[test]
    fn lookup_of_a_submitting_record_racing_a_send_is_busy() {
        let fx = ready_fixture("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa16");
        let shared = fx.gateway.set_submit_hold();
        prepared(&fx);
        let engine = &fx.engine;
        let gateway = &fx.gateway;
        let id = &fx.draft_id;
        std::thread::scope(|scope| {
            let first = scope.spawn(move || engine.send(id, gateway, NOW + 1));
            for _ in 0..400 {
                if fx.gateway.submit_calls.load(Ordering::SeqCst) == 1 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            // A manual lookup must not race the live send.
            assert!(matches!(
                fx.engine.recheck(&fx.draft_id, &fx.gateway, NOW + 2),
                Err(SubmitError::Busy)
            ));
            let (flag, condvar) = &*shared;
            *flag.lock().unwrap() = true;
            condvar.notify_all();
            first.join().unwrap().expect("send completes");
        });
        assert_eq!(
            fx.engine.journal().get(&fx.draft_id).unwrap().status,
            TxStatus::Submitted
        );
    }
}
