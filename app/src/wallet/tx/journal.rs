//! Persistent local transaction journal for the P2 wallet (WALLET-P2-PLAN.md
//! §5.2, task T04).
//!
//! One strict JSON record per draft under `<wallet data dir>/tx-journal/
//! records/<draft_id>.json`, guarded by a directory flock (single writer per
//! wallet directory) and a versioned format marker. Storage reuses the P1
//! conventions from `wallet::vault`: atomic tempfile publication with parent
//! fsync, bounded reads, no-clobber first publish and 0o600/0o700 unix
//! permissions. The small storage helpers at the bottom are deliberate local
//! copies of the vault implementations so vault.rs stays untouched in this
//! wave; they should be deduplicated later.
//!
//! Wave boundaries (T04 scope):
//! - No clock and no randomness: timestamps and draft ids are parameters.
//! - No network, no Tauri commands, and no references to the handoff, profile
//!   or review modules being built in parallel. Profiles are validated against
//!   the frozen §5.1 name set as plain strings.
//! - Amounts are `u128` zhu internally and decimal strings in JSON (§3.2);
//!   floats and exponent notation can never appear.
//! - Signed transaction bytes never enter the journal file. The record keeps
//!   only a [`SignedSlot`] reference (wallet-relative path + sha256 + length);
//!   the bytes themselves live in `tx-journal/signed/<draft_id>.hactx`
//!   (0o600) and are removed only together with an explicit user purge.
//! - Deletion is explicit only: [`Journal::purge`] accepts Archived/Rejected
//!   records. There is intentionally no API that removes transactions when a
//!   watch account is removed — pending payments must survive watch-list
//!   edits (§5.2), and no watch-account deletion may cascade into this
//!   journal.
//! - [`Journal::record_attempt`] appends a submission attempt without a
//!   status change. §7.1 wants the attempt persisted *before* the bytes are
//!   sent, but the declared `AttemptOutcome` set has no pending variant, so
//!   the exact pre-send marker shape is left to the submit wave (T08); this
//!   gap is recorded in `docs/status/a4-journal.md`.
//! - Re-send after an uncertain outcome is modelled as a NEW
//!   [`SubmitAttempt`] via [`Journal::retry_send`] from Submitted/Unknown —
//!   never as a status regression (§7.1: identical bytes, explicit recheck).
//! - [`Journal::supersede`] is the only writer of the Replaced status and may
//!   retire Draft/AwaitingSignature/PartiallySigned/ReadyToBroadcast records
//!   (§5.2.1: any field change creates a new draft, also before first
//!   export), which is a superset of the plain [`is_legal_transition`] table.

#![allow(dead_code)] // storage layer ahead of its command/UI callers (waves 2+)

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::super::{vault::checked_address, Error, Result};

const TX_ROOT: &str = "tx-journal";
const FORMAT_NAME: &str = "format";
const RECORDS_DIR: &str = "records";
const SIGNED_DIR: &str = "signed";
const LOCK_NAME: &str = "journal.lock";
const RECORD_SUFFIX: &str = ".json";
const SIGNED_SUFFIX: &str = ".hactx";
const TEMP_SUFFIX: &str = ".tmp";
const JOURNAL_MAGIC: &[u8; 8] = b"HACTXJ1\0";
const FORMAT_VERSION: u32 = 2;
const DRAFT_ID_CHARS: usize = 32;
const HASH_CHARS: usize = 64;
/// Per-record JSON cap (bounded read limit on load, hard cap on write).
const MAX_RECORD: usize = 256 * 1024;
/// Unsigned transaction bytes cap on create (§5.1: 16 KiB tx cap).
const MAX_UNSIGNED_BYTES: usize = 16 * 1024;
/// Signed bytes cap (16 KiB unsigned body + accumulated signatures).
const MAX_SIGNED_BYTES: usize = 32 * 1024;
const MAX_ATTEMPTS: usize = 64;
const MAX_HISTORY: usize = 512;
const MAX_SOURCE_ID: usize = 128;
const MAX_NOTE: usize = 512;

/// Frozen §5.1 profile names. The profile module (parallel wave) owns the
/// authoritative policy; the journal only enforces the name set so stored
/// files stay meaningful.
const KNOWN_PROFILES: [&str; 3] = ["hac-v1","hac-sponsored-v1",super::profile::MAINNET];

/// Transaction lifecycle status (WALLET-P2-PLAN.md §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TxStatus {
    Draft,
    AwaitingSignature,
    PartiallySigned,
    ReadyToBroadcast,
    Submitting,
    Submitted,
    Unknown,
    Confirmed,
    Rejected,
    Replaced,
    Archived,
}

/// Evidence attached to every status change (§7.1: evidence is stored per
/// transition and never overwritten).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub(crate) enum Evidence {
    FileExported,
    SignatureImported,
    UserConfirmed,
    NodeResponse { source_id: String },
    ChainObserved { height: u64, block_hash: String },
    Reorg,
    RestartRecovery,
    Other(String),
}

/// One append-only lifecycle transition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StatusChange {
    pub(crate) from: TxStatus,
    pub(crate) to: TxStatus,
    pub(crate) at: u64,
    pub(crate) evidence: Evidence,
}

/// Outcome of one submission attempt as reported by the node adapter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", content = "detail", rename_all = "snake_case")]
pub(crate) enum AttemptOutcome {
    Sent,
    NoResponse,
    Rejected(String),
    Duplicate,
    ReceiptLost,
}

/// One submission attempt with its evidence (§7.1). `bytes_sent_hex` should
/// stay `None` in the common case: the signed bytes are already persisted in
/// the protected signed store, and inline copies would quickly exceed the
/// per-record size cap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SubmitAttempt {
    pub(crate) at: u64,
    pub(crate) source_id: String,
    pub(crate) tx_id: String,
    /// Digest of the immutable protected signed slot used by this send.
    /// Legacy records can contain an inline copy; new attempts never do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) slot_sha256: Option<String>,
    pub(crate) bytes_sent_hex: Option<String>,
    pub(crate) outcome: AttemptOutcome,
}

/// Reference to protected signed bytes stored OUTSIDE the journal file
/// (§5.2: signed bytes never enter the ordinary log).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedSlot {
    /// Path relative to the wallet data dir; always
    /// `tx-journal/signed/<draft_id>.hactx`.
    pub(crate) path: String,
    pub(crate) sha256_hex: String,
    pub(crate) length: u64,
    pub(crate) stored_at: u64,
}

/// Persisted per-draft record (§5.2). Amounts are decimal strings via
/// [`amount_string`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DraftRecord {
    pub(crate) format_version: u32,
    pub(crate) draft_id: String,
    /// `Some` => this draft supersedes the parent draft.
    pub(crate) parent_draft_id: Option<String>,
    pub(crate) account: String,
    pub(crate) profile: String,
    pub(crate) chain_id: u32,
    pub(crate) genesis_hash: String,
    /// Canonical lowercase hex of the full unsigned transaction.
    pub(crate) unsigned_bytes_hex: String,
    pub(crate) review_id_hex: String,
    pub(crate) tx_id: String,
    pub(crate) tx_hash: String,
    #[serde(with = "amount_string")]
    pub(crate) amount_zhu: u128,
    #[serde(with = "amount_string")]
    pub(crate) fee_zhu: u128,
    pub(crate) source_id: Option<String>,
    pub(crate) balance_height: Option<u64>,
    pub(crate) created_at: u64,
    pub(crate) status: TxStatus,
    pub(crate) history: Vec<StatusChange>,
    pub(crate) attempts: Vec<SubmitAttempt>,
    pub(crate) signed_bytes: Option<SignedSlot>,
}

/// A record file that exists on disk but cannot be loaded. Damaged records
/// are reported explicitly, never silently dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DamagedEntry {
    pub(crate) draft_id: String,
    pub(crate) reason: String,
}

/// Filter for [`Journal::list`]; `None` fields match everything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ListFilter {
    pub(crate) statuses: Option<Vec<TxStatus>>,
    pub(crate) account: Option<String>,
    pub(crate) chain_id: Option<u32>,
}

/// `u128` zhu amounts cross the JSON boundary as decimal integer strings
/// (§3.2); parsing accepts plain ASCII digits only — no sign, whitespace,
/// floats or exponent notation.
mod amount_string {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S: Serializer>(value: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        value.to_string().serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<u128, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(serde::de::Error::invalid_value(
                serde::de::Unexpected::Str(&text),
                &"a plain decimal integer string",
            ));
        }
        text.parse::<u128>().map_err(|_| {
            serde::de::Error::invalid_value(
                serde::de::Unexpected::Str(&text),
                &"a decimal integer that fits u128",
            )
        })
    }
}

/// Legal status transitions (§7.1 local state machine table). Replaced is
/// written only through [`Journal::supersede`], which accepts a slightly
/// wider set of source states — see the module docs.
pub(crate) fn is_legal_transition(from: TxStatus, to: TxStatus) -> bool {
    use TxStatus::*;
    matches!(
        (from, to),
        (Draft, AwaitingSignature)
            | (AwaitingSignature, PartiallySigned)
            | (AwaitingSignature, ReadyToBroadcast)
            | (AwaitingSignature, Replaced)
            | (AwaitingSignature, Archived)
            | (PartiallySigned, PartiallySigned)
            | (PartiallySigned, ReadyToBroadcast)
            | (PartiallySigned, Replaced)
            | (PartiallySigned, Archived)
            | (ReadyToBroadcast, Submitting)
            | (Submitting, Submitted)
            | (Submitting, Unknown)
            | (Submitting, Rejected)
            | (Submitted, Confirmed)
            | (Submitted, Unknown)
            | (Submitted, Rejected)
            | (Unknown, Confirmed)
            | (Unknown, Rejected)
            | (Unknown, ReadyToBroadcast)
            | (Confirmed, Unknown)
            | (Rejected, Archived)
    )
}

/// Exclusive handle on one wallet's transaction journal. Holds the directory
/// lock for its lifetime; every operation re-reads the affected record file,
/// so reopening after a crash needs no cached state.
pub(crate) struct Journal {
    wallet_dir: PathBuf,
    root: PathBuf,
    _lock: File,
}

impl Journal {
    /// Open (creating on first use) the journal under `wallet_data_dir`.
    /// Concurrent opens — in this process or another — fail with
    /// [`Error::Busy`]; drop the first journal before reopening.
    pub(crate) fn open(wallet_data_dir: &Path) -> Result<Journal> {
        let root = wallet_data_dir.join(TX_ROOT);
        // Lock first: everything below assumes we are the single writer.
        let lock = lock_journal_directory(&root, LOCK_NAME)?;
        ensure_private_dir(&root.join(RECORDS_DIR))?;
        ensure_private_dir(&root.join(SIGNED_DIR))?;
        ensure_format_marker(&root)?;
        clean_temporaries(&root)?;
        Ok(Journal {
            wallet_dir: wallet_data_dir.to_path_buf(),
            root,
            _lock: lock,
        })
    }

    /// Persist a brand-new draft. `record` must be freshly built (Draft
    /// status, no history/attempts/slot) and carry a caller-chosen unique
    /// 32-hex `draft_id`; duplicates are rejected so the caller regenerates.
    pub(crate) fn create(&self, mut record: DraftRecord) -> Result<DraftRecord> {
        record.account = checked_address(&record.account)?;
        self.validate_new_record(&record)?;
        // No-clobber publish: under the lock this is the authoritative
        // duplicate check.
        self.persist(&record, false).map_err(|error| match error {
            Error::DestinationExists => Error::DuplicateDraft,
            other => other,
        })?;
        Ok(record)
    }

    /// Load one record by draft id.
    pub(crate) fn get(&self, draft_id: &str) -> Result<DraftRecord> {
        if !is_lower_hex(draft_id, DRAFT_ID_CHARS) {
            return Err(Error::DraftNotFound);
        }
        self.load_record(draft_id)
    }

    /// All records whose transaction ID matches, across accounts and chains.
    /// May return several: §7.1 treats "same identity, different fee" as a
    /// conflict that must be surfaced, not merged.
    pub(crate) fn find_by_tx_id(&self, tx_id: &str) -> Result<Vec<DraftRecord>> {
        let needle = tx_id.to_ascii_lowercase();
        if !is_lower_hex(&needle, HASH_CHARS) {
            return Err(Error::InvalidFile);
        }
        let (records, _) = self.scan()?;
        Ok(records
            .into_iter()
            .filter(|record| record.tx_id == needle)
            .collect())
    }

    /// All records whose review fingerprint matches (§3.3/§5.1).
    pub(crate) fn find_by_review_id(&self, review_id_hex: &str) -> Result<Vec<DraftRecord>> {
        let needle = review_id_hex.to_ascii_lowercase();
        if !is_lower_hex(&needle, HASH_CHARS) {
            return Err(Error::InvalidFile);
        }
        let (records, _) = self.scan()?;
        Ok(records
            .into_iter()
            .filter(|record| record.review_id_hex == needle)
            .collect())
    }

    /// All records for one payer account on one chain.
    pub(crate) fn list_for_account_chain(
        &self,
        account: &str,
        chain_id: u32,
    ) -> Result<Vec<DraftRecord>> {
        let account = checked_address(account)?;
        self.list(&ListFilter {
            statuses: None,
            account: Some(account),
            chain_id: Some(chain_id),
        })
    }

    /// Filtered listing; damaged files are skipped here and reported by
    /// [`Journal::damaged`]. Order is deterministic (created, draft id).
    pub(crate) fn list(&self, filter: &ListFilter) -> Result<Vec<DraftRecord>> {
        if let Some(account) = &filter.account {
            checked_address(account)?;
        }
        let (records, _) = self.scan()?;
        Ok(records
            .into_iter()
            .filter(|record| {
                filter
                    .statuses
                    .as_ref()
                    .is_none_or(|set| set.contains(&record.status))
                    && filter
                        .account
                        .as_ref()
                        .is_none_or(|account| *account == record.account)
                    && filter
                        .chain_id
                        .is_none_or(|chain_id| chain_id == record.chain_id)
            })
            .collect())
    }

    /// Records present on disk that cannot be loaded (truncated JSON,
    /// oversized, wrong format version, unexpected file names). Explicitly
    /// reported so nothing is silently dropped.
    pub(crate) fn damaged(&self) -> Result<Vec<DamagedEntry>> {
        Ok(self.scan()?.1)
    }

    /// Apply one lifecycle transition (§7.1), appending a [`StatusChange`]
    /// and persisting atomically. Illegal edges fail with
    /// [`Error::DraftConflict`] and leave the record untouched.
    pub(crate) fn transition(
        &self,
        draft_id: &str,
        to: TxStatus,
        at: u64,
        evidence: Evidence,
    ) -> Result<DraftRecord> {
        validate_evidence(&evidence)?;
        let mut record = self.get(draft_id)?;
        let from = record.status;
        if !is_legal_transition(from, to) {
            return Err(Error::DraftConflict);
        }
        record.history.push(StatusChange {
            from,
            to,
            at,
            evidence,
        });
        record.status = to;
        self.persist(&record, true)?;
        Ok(record)
    }

    /// Archive a draft (user-initiated; legal sources are limited by the
    /// transition table). Signed bytes stay on disk until an explicit purge.
    pub(crate) fn archive(
        &self,
        draft_id: &str,
        at: u64,
        evidence: Evidence,
    ) -> Result<DraftRecord> {
        self.transition(draft_id, TxStatus::Archived, at, evidence)
    }

    /// Retire `old_draft_id` in favour of a freshly built `new` record
    /// (§5.2.1: any field change creates a new draft; the old version is
    /// marked Replaced and its signatures may still be valid elsewhere).
    /// The new record is published before the old one is marked Replaced, so
    /// a crash can leave both visible (safe — it surfaces as the duplicate
    /// intent warning) but never loses the new draft.
    pub(crate) fn supersede(
        &self,
        old_draft_id: &str,
        mut new: DraftRecord,
        at: u64,
    ) -> Result<DraftRecord> {
        let mut old = self.get(old_draft_id)?;
        if !matches!(
            old.status,
            TxStatus::Draft
                | TxStatus::AwaitingSignature
                | TxStatus::PartiallySigned
                | TxStatus::ReadyToBroadcast
        ) {
            return Err(Error::DraftConflict);
        }
        new.account = checked_address(&new.account)?;
        self.validate_new_record(&new)?;
        if new.draft_id == old.draft_id {
            return Err(Error::DuplicateDraft);
        }
        new.parent_draft_id = Some(old.draft_id.clone());
        self.persist(&new, false).map_err(|error| match error {
            Error::DestinationExists => Error::DuplicateDraft,
            other => other,
        })?;
        let evidence = Evidence::Other(format!("superseded by {}", new.draft_id));
        old.history.push(StatusChange {
            from: old.status,
            to: TxStatus::Replaced,
            at,
            evidence,
        });
        old.status = TxStatus::Replaced;
        self.persist(&old, true)?;
        Ok(new)
    }

    /// Record a NEW submission attempt from Submitted/Unknown after an
    /// explicit recheck ("resend the original transaction" per §7.1). This is not a status
    /// regression: the status only moves forward to Submitted (clearly
    /// accepted) or Rejected (clearly rejected); NoResponse/Duplicate/
    /// ReceiptLost leave the status unchanged and only add evidence.
    pub(crate) fn retry_send(
        &self,
        draft_id: &str,
        attempt: SubmitAttempt,
        at: u64,
        evidence: Evidence,
    ) -> Result<DraftRecord> {
        validate_evidence(&evidence)?;
        validate_attempt(&attempt)?;
        let mut record = self.get(draft_id)?;
        if !matches!(record.status, TxStatus::Submitted | TxStatus::Unknown) {
            return Err(Error::DraftConflict);
        }
        self.append_attempt(&mut record, attempt)?;
        let target = match &record.attempts.last().expect("attempt just pushed").outcome {
            AttemptOutcome::Sent => Some(TxStatus::Submitted),
            AttemptOutcome::Rejected(_) => Some(TxStatus::Rejected),
            _ => None,
        };
        if let Some(to) = target {
            let from = record.status;
            if from != to {
                record.history.push(StatusChange {
                    from,
                    to,
                    at,
                    evidence,
                });
                record.status = to;
            }
        }
        self.persist(&record, true)?;
        Ok(record)
    }

    /// Append a submission attempt without changing the status (§7.1: the
    /// attempt and the bytes to send must be on disk around each send).
    /// Allowed while the draft is ready to broadcast or already in flight.
    pub(crate) fn record_attempt(
        &self,
        draft_id: &str,
        attempt: SubmitAttempt,
    ) -> Result<DraftRecord> {
        validate_attempt(&attempt)?;
        let mut record = self.get(draft_id)?;
        if !matches!(
            record.status,
            TxStatus::ReadyToBroadcast
                | TxStatus::Submitting
                | TxStatus::Submitted
                | TxStatus::Unknown
        ) {
            return Err(Error::DraftConflict);
        }
        self.append_attempt(&mut record, attempt)?;
        self.persist(&record, true)?;
        Ok(record)
    }

    /// Store signed transaction bytes in the protected signed store
    /// (`tx-journal/signed/<draft_id>.hactx`, 0o600, atomic, no-clobber) and
    /// attach the slot reference to the record. The bytes NEVER enter the
    /// journal file. Re-storing identical bytes is idempotent (retry after a
    /// failed export); different bytes under the same draft id conflict.
    pub(crate) fn store_signed(&self, draft_id: &str, bytes: &[u8], at: u64) -> Result<SignedSlot> {
        if bytes.is_empty() || bytes.len() > MAX_SIGNED_BYTES {
            return Err(Error::TxTooLarge);
        }
        let mut record = self.get(draft_id)?;
        let slot = SignedSlot {
            path: canonical_slot_path(draft_id),
            sha256_hex: sha256_hex(bytes),
            length: bytes.len() as u64,
            stored_at: at,
        };
        if let Some(existing) = &record.signed_bytes {
            if existing.path == slot.path
                && existing.sha256_hex == slot.sha256_hex
                && existing.length == slot.length
            {
                self.load_signed(existing)?; // verify the file is still intact
                return Ok(existing.clone());
            }
            return Err(Error::DraftConflict);
        }
        // Write the protected file first: a crash before the record update
        // leaves an unreferenced file (harmless — recovered below or purged
        // with the record) instead of a record pointing at bytes that were
        // never written.
        match write_atomic(&self.signed_path(draft_id), bytes, false) {
            Ok(()) => {}
            Err(Error::DestinationExists) => {
                let existing = self.read_signed_file(draft_id)?;
                if sha256_hex(&existing) != slot.sha256_hex {
                    return Err(Error::DraftConflict);
                }
            }
            Err(error) => return Err(error),
        }
        record.signed_bytes = Some(slot.clone());
        self.persist(&record, true)?;
        Ok(slot)
    }

    /// Publish a reviewed signature union and its lifecycle state together.
    /// A new content-addressed file preserves the previous slot until the
    /// record is durably committed, including after an interrupted import.
    pub(crate) fn import_signatures(
        &self,
        draft_id: &str,
        bytes: &[u8],
        complete: bool,
        at: u64,
    ) -> Result<DraftRecord> {
        if bytes.is_empty() || bytes.len() > MAX_SIGNED_BYTES {
            return Err(Error::TxTooLarge);
        }
        let mut record = self.get(draft_id)?;
        if !matches!(
            record.status,
            TxStatus::AwaitingSignature | TxStatus::PartiallySigned
        ) {
            return Err(Error::DraftConflict);
        }
        let digest = sha256_hex(bytes);
        let slot = SignedSlot {
            path: format!("{TX_ROOT}/{SIGNED_DIR}/{draft_id}-{digest}{SIGNED_SUFFIX}"),
            sha256_hex: digest,
            length: bytes.len() as u64,
            stored_at: at,
        };
        let path = self.wallet_dir.join(&slot.path);
        match write_atomic(&path, bytes, false) {
            Ok(()) => {}
            Err(Error::DestinationExists) => {
                if self.load_signed(&slot)? != bytes {
                    return Err(Error::DraftConflict);
                }
            }
            Err(error) => return Err(error),
        }
        let previous = record.signed_bytes.replace(slot);
        let from = record.status;
        let to = if complete {
            TxStatus::ReadyToBroadcast
        } else {
            TxStatus::PartiallySigned
        };
        if !is_legal_transition(from, to) {
            return Err(Error::DraftConflict);
        }
        record.status = to;
        record.history.push(StatusChange {
            from,
            to,
            at,
            evidence: Evidence::SignatureImported,
        });
        self.persist(&record, true)?;
        if let Some(previous) = previous {
            if record
                .signed_bytes
                .as_ref()
                .is_some_and(|current| current.path != previous.path)
            {
                let _ = fs::remove_file(self.wallet_dir.join(previous.path));
            }
        }
        Ok(record)
    }

    /// Load the signed bytes referenced by `slot`, verifying length and
    /// sha256. The slot path is strictly validated against the canonical
    /// layout so a tampered record cannot make the journal read anything
    /// outside `tx-journal/signed/`.
    pub(crate) fn load_signed(&self, slot: &SignedSlot) -> Result<Vec<u8>> {
        validate_slot(slot)?;
        let bytes = read_bounded(&self.wallet_dir.join(&slot.path), MAX_SIGNED_BYTES)?;
        if bytes.len() as u64 != slot.length || sha256_hex(&bytes) != slot.sha256_hex {
            return Err(Error::InvalidFile);
        }
        Ok(bytes)
    }

    /// Explicit user purge of a terminal record (Archived or Rejected).
    /// Removes the protected signed file together with the record. Never
    /// called from watch-account removal — that cascade does not exist.
    pub(crate) fn purge(&self, draft_id: &str) -> Result<()> {
        let record = self.get(draft_id)?;
        if !matches!(record.status, TxStatus::Archived | TxStatus::Rejected) {
            return Err(Error::DraftConflict);
        }
        // Signed bytes first: if the record removal then fails, the record
        // visibly references missing bytes and the purge can be retried; the
        // reverse order could silently retain protected bytes with no
        // pointer to them.
        let path = record
            .signed_bytes
            .as_ref()
            .map(|slot| self.wallet_dir.join(&slot.path))
            .unwrap_or_else(|| self.signed_path(draft_id));
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::IoFailed),
        }
        fs::remove_file(self.record_path(draft_id)).map_err(|_| Error::IoFailed)?;
        Ok(())
    }

    // ---- internals ----

    fn append_attempt(&self, record: &mut DraftRecord, attempt: SubmitAttempt) -> Result<()> {
        if attempt.tx_id != record.tx_id
            || attempt.slot_sha256.as_ref().is_some_and(|digest| {
                record
                    .signed_bytes
                    .as_ref()
                    .is_none_or(|slot| &slot.sha256_hex != digest)
            })
        {
            return Err(Error::DraftConflict);
        }
        if record.attempts.len() >= MAX_ATTEMPTS {
            return Err(Error::DraftConflict);
        }
        record.attempts.push(attempt);
        Ok(())
    }

    fn load_record(&self, draft_id: &str) -> Result<DraftRecord> {
        let bytes =
            read_bounded(&self.record_path(draft_id), MAX_RECORD).map_err(|error| match error {
                Error::NotFound => Error::DraftNotFound,
                other => other,
            })?;
        let record: DraftRecord = serde_json::from_slice(&bytes).map_err(|_| Error::InvalidFile)?;
        validate_stored_record(&record)?;
        if record.draft_id != draft_id {
            return Err(Error::InvalidFile);
        }
        Ok(record)
    }

    fn persist(&self, record: &DraftRecord, replace: bool) -> Result<()> {
        let bytes = serde_json::to_vec(record).map_err(|_| Error::IoFailed)?;
        if bytes.len() > MAX_RECORD {
            // Keeps the load-time bounded read cap meaningful even when
            // callers inline large `bytes_sent_hex` copies.
            return Err(Error::TxTooLarge);
        }
        write_atomic(&self.record_path(&record.draft_id), &bytes, replace)
    }

    fn validate_new_record(&self, record: &DraftRecord) -> Result<()> {
        validate_stored_record(record)?;
        if record.status != TxStatus::Draft
            || !record.history.is_empty()
            || !record.attempts.is_empty()
            || record.signed_bytes.is_some()
        {
            return Err(Error::DraftConflict);
        }
        if let Some(parent) = &record.parent_draft_id {
            self.load_record(parent)?;
        }
        Ok(())
    }

    fn scan(&self) -> Result<(Vec<DraftRecord>, Vec<DamagedEntry>)> {
        let mut records = Vec::new();
        let mut damaged = Vec::new();
        let entries = fs::read_dir(self.root.join(RECORDS_DIR)).map_err(|_| Error::IoFailed)?;
        for entry in entries {
            let entry = entry.map_err(|_| Error::IoFailed)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(TEMP_SUFFIX) {
                continue; // interrupted write; cleaned on open
            }
            let stem = match name.strip_suffix(RECORD_SUFFIX) {
                Some(stem) => stem,
                None => {
                    damaged.push(DamagedEntry {
                        draft_id: name.clone(),
                        reason: "unexpected file name".into(),
                    });
                    continue;
                }
            };
            if !entry.metadata().map_err(|_| Error::IoFailed)?.is_file() {
                damaged.push(DamagedEntry {
                    draft_id: name.clone(),
                    reason: "not a regular file".into(),
                });
                continue;
            }
            match self.load_record(stem) {
                Ok(record) => records.push(record),
                Err(Error::DraftNotFound) => continue, // removed mid-scan
                Err(error) => damaged.push(DamagedEntry {
                    draft_id: stem.to_owned(),
                    reason: damage_reason(&error),
                }),
            }
        }
        records.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then(a.draft_id.cmp(&b.draft_id))
        });
        Ok((records, damaged))
    }

    fn record_path(&self, draft_id: &str) -> PathBuf {
        self.root
            .join(RECORDS_DIR)
            .join(format!("{draft_id}{RECORD_SUFFIX}"))
    }

    fn signed_path(&self, draft_id: &str) -> PathBuf {
        self.root
            .join(SIGNED_DIR)
            .join(format!("{draft_id}{SIGNED_SUFFIX}"))
    }

    fn read_signed_file(&self, draft_id: &str) -> Result<Vec<u8>> {
        read_bounded(&self.signed_path(draft_id), MAX_SIGNED_BYTES).map_err(|_| Error::InvalidFile)
    }
}

// ---- validation ----

fn validate_stored_record(record: &DraftRecord) -> Result<()> {
    if record.format_version != FORMAT_VERSION {
        return Err(Error::UnsupportedFormat);
    }
    if !is_lower_hex(&record.draft_id, DRAFT_ID_CHARS) {
        return Err(Error::InvalidFile);
    }
    if let Some(parent) = &record.parent_draft_id {
        if !is_lower_hex(parent, DRAFT_ID_CHARS) {
            return Err(Error::InvalidFile);
        }
    }
    let canonical = checked_address(&record.account).map_err(|_| Error::InvalidFile)?;
    if canonical != record.account {
        return Err(Error::InvalidFile);
    }
    if !KNOWN_PROFILES.contains(&record.profile.as_str()) {
        return Err(Error::InvalidFile);
    }
    if !is_lower_hex(&record.genesis_hash, HASH_CHARS)
        || !is_lower_hex(&record.review_id_hex, HASH_CHARS)
        || !is_lower_hex(&record.tx_id, HASH_CHARS)
        || !is_lower_hex(&record.tx_hash, HASH_CHARS)
    {
        return Err(Error::InvalidFile);
    }
    if !is_canonical_hex_shape(&record.unsigned_bytes_hex) {
        return Err(Error::InvalidFile);
    }
    if record.unsigned_bytes_hex.len() / 2 > MAX_UNSIGNED_BYTES {
        return Err(Error::TxTooLarge);
    }
    if let Some(source_id) = &record.source_id {
        checked_text(source_id, MAX_SOURCE_ID)?;
    }
    if record.history.len() > MAX_HISTORY || record.attempts.len() > MAX_ATTEMPTS {
        return Err(Error::InvalidFile);
    }
    for change in &record.history {
        validate_evidence(&change.evidence)?;
    }
    for attempt in &record.attempts {
        validate_attempt(attempt)?;
    }
    if let Some(slot) = &record.signed_bytes {
        validate_slot(slot)?;
        let legacy = canonical_slot_path(&record.draft_id);
        let versioned = format!(
            "{TX_ROOT}/{SIGNED_DIR}/{}-{}{SIGNED_SUFFIX}",
            record.draft_id, slot.sha256_hex
        );
        if slot.path != legacy && slot.path != versioned {
            return Err(Error::InvalidFile);
        }
    }
    Ok(())
}

fn validate_evidence(evidence: &Evidence) -> Result<()> {
    match evidence {
        Evidence::NodeResponse { source_id } => checked_text(source_id, MAX_SOURCE_ID),
        Evidence::ChainObserved { block_hash, .. } => {
            if is_lower_hex(block_hash, HASH_CHARS) {
                Ok(())
            } else {
                Err(Error::InvalidFile)
            }
        }
        Evidence::Other(note) => checked_text(note, MAX_NOTE),
        _ => Ok(()),
    }
}

fn validate_attempt(attempt: &SubmitAttempt) -> Result<()> {
    checked_text(&attempt.source_id, MAX_SOURCE_ID)?;
    if !is_lower_hex(&attempt.tx_id, HASH_CHARS) {
        return Err(Error::InvalidFile);
    }
    if attempt
        .slot_sha256
        .as_ref()
        .is_some_and(|digest| !is_lower_hex(digest, HASH_CHARS))
        || (attempt.slot_sha256.is_some() && attempt.bytes_sent_hex.is_some())
    {
        return Err(Error::InvalidFile);
    }
    match &attempt.bytes_sent_hex {
        Some(bytes) if is_canonical_hex_bytes(bytes, MAX_SIGNED_BYTES) => {}
        Some(_) => return Err(Error::InvalidFile),
        None => {}
    }
    match &attempt.outcome {
        AttemptOutcome::Rejected(reason) => checked_text(reason, MAX_NOTE),
        _ => Ok(()),
    }
}

fn validate_slot(slot: &SignedSlot) -> Result<()> {
    if !is_lower_hex(&slot.sha256_hex, HASH_CHARS)
        || slot.length == 0
        || slot.length > MAX_SIGNED_BYTES as u64
        || slot.path.contains('\\')
    {
        return Err(Error::InvalidFile);
    }
    // Strict canonical layout: tx-journal/signed/<32 lower hex>.hactx
    let parts: Vec<&str> = slot.path.split('/').collect();
    let name = match parts.as_slice() {
        [TX_ROOT, SIGNED_DIR, name] => {
            name.strip_suffix(SIGNED_SUFFIX).ok_or(Error::InvalidFile)?
        }
        _ => return Err(Error::InvalidFile),
    };
    if !is_lower_hex(name, DRAFT_ID_CHARS) {
        let (id, digest) = name.split_once('-').ok_or(Error::InvalidFile)?;
        if !is_lower_hex(id, DRAFT_ID_CHARS) || digest != slot.sha256_hex {
            return Err(Error::InvalidFile);
        }
    }
    Ok(())
}

fn checked_text(value: &str, max_chars: usize) -> Result<()> {
    if value.is_empty() || value.len() > max_chars || value.chars().any(char::is_control) {
        return Err(Error::InvalidFile);
    }
    Ok(())
}

fn is_lower_hex(text: &str, expected_chars: usize) -> bool {
    text.len() == expected_chars
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_canonical_hex_shape(text: &str) -> bool {
    !text.is_empty()
        && text.len().is_multiple_of(2)
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_canonical_hex_bytes(text: &str, max_bytes: usize) -> bool {
    is_canonical_hex_shape(text) && text.len() <= max_bytes * 2
}

fn damage_reason(error: &Error) -> String {
    match error {
        Error::UnsupportedFormat => "unsupported record format version".into(),
        Error::TxTooLarge => "record exceeds the size cap".into(),
        _ => "invalid record content".into(),
    }
}

fn canonical_slot_path(draft_id: &str) -> String {
    format!("{TX_ROOT}/{SIGNED_DIR}/{draft_id}{SIGNED_SUFFIX}")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

// ---- storage helpers ----
//
// Journal storage helpers. `lock_journal_directory`, `read_bounded` and
// `write_atomic` mirror the canonical implementations in `wallet::vault`
// with two journal-specific differences: the lock maps contention to
// `Error::Busy` and the read bound is a parameter. The remaining helpers
// are journal-only (format marker, temp cleanup, private dirs). vault.rs is
// owned by P1 and is not refactored in this wave; dedupe in a later cleanup.

fn ensure_private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|_| Error::IoFailed)?;
    if !fs::symlink_metadata(path)
        .map_err(|_| Error::IoFailed)?
        .is_dir()
    {
        return Err(Error::InvalidFile);
    }
    Ok(())
}

fn lock_journal_directory(directory: &Path, filename: &str) -> Result<File> {
    ensure_private_dir(directory)?;
    let path = directory.join(filename);
    if fs::symlink_metadata(&path).is_ok_and(|meta| !meta.is_file()) {
        return Err(Error::InvalidFile);
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let lock = options.open(path).map_err(|_| Error::IoFailed)?;
    lock.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => Error::Busy,
        _ => Error::IoFailed,
    })?;
    Ok(lock)
}

fn ensure_format_marker(root: &Path) -> Result<()> {
    let path = root.join(FORMAT_NAME);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            write_atomic(&path, JOURNAL_MAGIC, false)
        }
        Err(_) => Err(Error::IoFailed),
        Ok(meta) if meta.is_file() => {
            let bytes = match read_bounded(&path, 256) {
                Ok(bytes) => bytes,
                Err(Error::InvalidFile) => return Err(Error::UnsupportedFormat),
                Err(error) => return Err(error),
            };
            if bytes != JOURNAL_MAGIC {
                return Err(Error::UnsupportedFormat);
            }
            Ok(())
        }
        Ok(_) => Err(Error::InvalidFile),
    }
}

fn clean_temporaries(root: &Path) -> Result<()> {
    for dir in [RECORDS_DIR, SIGNED_DIR] {
        let entries = fs::read_dir(root.join(dir)).map_err(|_| Error::IoFailed)?;
        for entry in entries {
            let entry = entry.map_err(|_| Error::IoFailed)?;
            let name = entry.file_name();
            if entry.metadata().map_err(|_| Error::IoFailed)?.is_file()
                && name.to_string_lossy().ends_with(TEMP_SUFFIX)
                && fs::remove_file(entry.path()).is_err()
            {
                return Err(Error::IoFailed);
            }
        }
    }
    Ok(())
}

fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => Error::NotFound,
        _ => Error::IoFailed,
    })?;
    if !meta.is_file() || meta.len() > max as u64 {
        return Err(Error::InvalidFile);
    }
    let file = File::open(path).map_err(|_| Error::IoFailed)?;
    let mut result = Vec::new();
    file.take(max as u64 + 1)
        .read_to_end(&mut result)
        .map_err(|_| Error::IoFailed)?;
    if result.len() > max {
        return Err(Error::InvalidFile);
    }
    Ok(result)
}

fn write_atomic(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let parent = path.parent().ok_or(Error::IoFailed)?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".journal-")
        .suffix(TEMP_SUFFIX)
        .rand_bytes(8)
        .tempfile_in(parent)
        .map_err(|_| Error::IoFailed)?;
    temporary
        .write_all(bytes)
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|_| Error::IoFailed)?;
    let persisted = if replace {
        temporary.persist(path)
    } else {
        temporary.persist_noclobber(path)
    };
    persisted.map_err(|error| match error.error.kind() {
        io::ErrorKind::AlreadyExists => Error::DestinationExists,
        _ => Error::IoFailed,
    })?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| Error::DurabilityUnknown)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::account::public_identity;

    const ID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ID_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ID_C: &str = "cccccccccccccccccccccccccccccccc";
    const ID_D: &str = "dddddddddddddddddddddddddddddddd";
    const ID_MISSING: &str = "00000000000000000000000000000000";
    const SOURCE: &str = "node-n1";
    const BLOCK_HASH: &str = "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef";

    fn address_of(byte: u8) -> String {
        public_identity(&[byte; 32]).unwrap().address
    }

    fn sample_record(id: &str) -> DraftRecord {
        DraftRecord {
            format_version: FORMAT_VERSION,
            draft_id: id.into(),
            parent_draft_id: None,
            account: address_of(1),
            profile: "hac-v1".into(),
            chain_id: 56832,
            genesis_hash: "ab".repeat(32),
            unsigned_bytes_hex: "0102ab".into(),
            review_id_hex: format!("cd{}{}", &id[..4], "9".repeat(58)),
            tx_id: format!("11{}{}", &id[..4], "3".repeat(58)),
            tx_hash: format!("22{}{}", &id[..4], "4".repeat(58)),
            amount_zhu: 125_000_000,
            fee_zhu: 100_000,
            source_id: Some(SOURCE.into()),
            balance_height: Some(42),
            created_at: 1_700_000_000,
            status: TxStatus::Draft,
            history: Vec::new(),
            attempts: Vec::new(),
            signed_bytes: None,
        }
    }

    fn opened(dir: &Path) -> Journal {
        Journal::open(dir).unwrap()
    }

    fn records_dir(dir: &Path) -> PathBuf {
        dir.join(TX_ROOT).join(RECORDS_DIR)
    }

    fn signed_dir(dir: &Path) -> PathBuf {
        dir.join(TX_ROOT).join(SIGNED_DIR)
    }

    fn record_file(dir: &Path, id: &str) -> PathBuf {
        records_dir(dir).join(format!("{id}.json"))
    }

    fn signed_file(dir: &Path, id: &str) -> PathBuf {
        signed_dir(dir).join(format!("{id}.hactx"))
    }

    fn expect_conflict(journal: &Journal, id: &str, to: TxStatus) {
        let result = journal.transition(id, to, 9, Evidence::UserConfirmed);
        assert!(matches!(result, Err(Error::DraftConflict)), "{to:?}");
    }

    fn drive_to_ready(journal: &Journal, id: &str) {
        journal
            .transition(id, TxStatus::AwaitingSignature, 1, Evidence::FileExported)
            .unwrap();
        journal
            .transition(
                id,
                TxStatus::PartiallySigned,
                2,
                Evidence::SignatureImported,
            )
            .unwrap();
        journal
            .transition(
                id,
                TxStatus::PartiallySigned,
                3,
                Evidence::SignatureImported,
            )
            .unwrap();
        journal
            .transition(
                id,
                TxStatus::ReadyToBroadcast,
                4,
                Evidence::SignatureImported,
            )
            .unwrap();
    }

    fn drive_to_submitted(journal: &Journal, id: &str) {
        drive_to_ready(journal, id);
        journal
            .transition(id, TxStatus::Submitting, 5, Evidence::UserConfirmed)
            .unwrap();
        journal
            .transition(
                id,
                TxStatus::Submitted,
                6,
                Evidence::NodeResponse {
                    source_id: SOURCE.into(),
                },
            )
            .unwrap();
    }

    #[test]
    fn create_list_get_roundtrip_and_decimal_amount_strings() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        let record = journal.create(sample_record(ID_A)).unwrap();
        assert_eq!(record.draft_id, ID_A);
        assert_eq!(journal.get(ID_A).unwrap(), record);

        let listed = journal.list(&ListFilter::default()).unwrap();
        assert_eq!(listed, vec![record.clone()]);

        let raw = fs::read_to_string(record_file(dir.path(), ID_A)).unwrap();
        assert!(
            raw.contains(r#""amount_zhu":"125000000""#),
            "amount must be a plain decimal string: {raw}"
        );
        assert!(
            raw.contains(r#""fee_zhu":"100000""#),
            "fee must be a plain decimal string: {raw}"
        );
        assert!(
            !raw.contains(r#""amount_zhu":125000000"#),
            "amounts must never be JSON numbers: {raw}"
        );
        assert!(!raw.contains('.'), "no floats ever: {raw}");

        // Extreme magnitudes stay exact decimal strings.
        let mut huge = sample_record(ID_B);
        huge.amount_zhu = u128::MAX;
        huge.fee_zhu = u128::MAX;
        journal.create(huge.clone()).unwrap();
        let raw = fs::read_to_string(record_file(dir.path(), ID_B)).unwrap();
        assert!(raw.contains(&format!(r#""amount_zhu":"{}""#, u128::MAX)));
        assert_eq!(journal.get(ID_B).unwrap(), huge);
    }

    #[test]
    fn happy_path_transitions_persist_history_and_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        journal.create(sample_record(ID_A)).unwrap();

        drive_to_submitted(&journal, ID_A);
        let confirmed = journal
            .transition(
                ID_A,
                TxStatus::Confirmed,
                7,
                Evidence::ChainObserved {
                    height: 100,
                    block_hash: BLOCK_HASH.into(),
                },
            )
            .unwrap();

        let expected = [
            (TxStatus::Draft, TxStatus::AwaitingSignature),
            (TxStatus::AwaitingSignature, TxStatus::PartiallySigned),
            (TxStatus::PartiallySigned, TxStatus::PartiallySigned),
            (TxStatus::PartiallySigned, TxStatus::ReadyToBroadcast),
            (TxStatus::ReadyToBroadcast, TxStatus::Submitting),
            (TxStatus::Submitting, TxStatus::Submitted),
            (TxStatus::Submitted, TxStatus::Confirmed),
        ];
        assert_eq!(confirmed.history.len(), expected.len());
        for (change, (from, to)) in confirmed.history.iter().zip(expected) {
            assert_eq!((change.from, change.to), (from, to));
        }
        assert_eq!(confirmed.status, TxStatus::Confirmed);
        assert_eq!(
            confirmed.history[0].evidence,
            Evidence::FileExported,
            "earlier evidence is preserved verbatim"
        );
        assert_eq!(
            confirmed.history[6].evidence,
            Evidence::ChainObserved {
                height: 100,
                block_hash: BLOCK_HASH.into()
            }
        );

        // Everything survived the roundtrip through the JSON file.
        drop(journal);
        let reopened = opened(dir.path());
        assert_eq!(reopened.get(ID_A).unwrap(), confirmed);
    }

    #[test]
    fn illegal_transitions_are_rejected_and_leave_disk_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        journal.create(sample_record(ID_A)).unwrap();

        // From Draft only AwaitingSignature is reachable.
        for to in [
            TxStatus::Draft,
            TxStatus::PartiallySigned,
            TxStatus::ReadyToBroadcast,
            TxStatus::Submitting,
            TxStatus::Submitted,
            TxStatus::Unknown,
            TxStatus::Confirmed,
            TxStatus::Rejected,
            TxStatus::Replaced,
            TxStatus::Archived,
        ] {
            expect_conflict(&journal, ID_A, to);
        }

        drive_to_ready(&journal, ID_A);
        // ReadyToBroadcast may only move on to Submitting (the send edge).
        for to in [
            TxStatus::Draft,
            TxStatus::AwaitingSignature,
            TxStatus::Submitted,
            TxStatus::Confirmed,
            TxStatus::Rejected,
            TxStatus::Replaced,
        ] {
            expect_conflict(&journal, ID_A, to);
        }

        journal
            .transition(ID_A, TxStatus::Submitting, 5, Evidence::UserConfirmed)
            .unwrap();
        for to in [
            TxStatus::Draft,
            TxStatus::ReadyToBroadcast,
            TxStatus::AwaitingSignature,
            TxStatus::Confirmed,
            TxStatus::Archived,
        ] {
            expect_conflict(&journal, ID_A, to);
        }

        journal
            .transition(
                ID_A,
                TxStatus::Unknown,
                6,
                Evidence::NodeResponse {
                    source_id: SOURCE.into(),
                },
            )
            .unwrap();
        for to in [
            TxStatus::Draft,
            TxStatus::AwaitingSignature,
            TxStatus::Submitting,
            TxStatus::Archived,
            TxStatus::Replaced,
        ] {
            expect_conflict(&journal, ID_A, to);
        }

        // Terminal states reject everything, including themselves.
        journal
            .transition(ID_A, TxStatus::Rejected, 7, Evidence::UserConfirmed)
            .unwrap();
        for to in [
            TxStatus::Draft,
            TxStatus::ReadyToBroadcast,
            TxStatus::Confirmed,
            TxStatus::Rejected,
        ] {
            expect_conflict(&journal, ID_A, to);
        }

        // Successful moves must persist; a fresh draft looks nothing like the
        // terminal record above.
        let mut fresh = sample_record(ID_B);
        fresh.created_at = 1;
        journal.create(fresh).unwrap();
        let draft_snapshot = fs::read(record_file(dir.path(), ID_B)).unwrap();
        assert_ne!(
            draft_snapshot,
            fs::read(record_file(dir.path(), ID_A)).unwrap(),
            "successful moves must persist"
        );

        // Failed transitions leave the file byte-identical.
        let before = fs::read(record_file(dir.path(), ID_A)).unwrap();
        expect_conflict(&journal, ID_A, TxStatus::Confirmed);
        expect_conflict(&journal, ID_A, TxStatus::Draft);
        assert_eq!(fs::read(record_file(dir.path(), ID_A)).unwrap(), before);

        // Rejected is terminal except for an explicit archive; Archived is
        // terminal for good.
        let archived = journal.archive(ID_A, 8, Evidence::UserConfirmed).unwrap();
        assert_eq!(archived.status, TxStatus::Archived);
        expect_conflict(&journal, ID_A, TxStatus::Confirmed);
    }

    #[test]
    fn supersede_chain_marks_replaced_and_links_parents() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        journal.create(sample_record(ID_A)).unwrap();

        let mut edited = sample_record(ID_B);
        edited.fee_zhu = 200_000;
        let stored = journal.supersede(ID_A, edited, 7).unwrap();
        assert_eq!(stored.parent_draft_id.as_deref(), Some(ID_A));

        let old = journal.get(ID_A).unwrap();
        assert_eq!(old.status, TxStatus::Replaced);
        let last = old.history.last().unwrap();
        assert_eq!((last.from, last.to), (TxStatus::Draft, TxStatus::Replaced));
        assert_eq!(
            last.evidence,
            Evidence::Other(format!("superseded by {ID_B}"))
        );

        // Edit the replacement: the chain grows.
        let mut edited2 = sample_record(ID_C);
        edited2.amount_zhu = 99_000_000;
        let stored2 = journal.supersede(ID_B, edited2, 8).unwrap();
        assert_eq!(stored2.parent_draft_id.as_deref(), Some(ID_B));

        // Replaced drafts cannot be superseded again, and missing parents fail.
        assert!(matches!(
            journal.supersede(ID_A, sample_record(ID_D), 9),
            Err(Error::DraftConflict)
        ));
        assert!(matches!(
            journal.supersede(ID_MISSING, sample_record(ID_D), 9),
            Err(Error::DraftNotFound)
        ));

        // The fresh replacement may not carry pre-set state.
        let mut stale = sample_record(ID_D);
        stale.status = TxStatus::Submitted;
        assert!(matches!(
            journal.supersede(ID_C, stale, 10),
            Err(Error::DraftConflict)
        ));
    }

    #[test]
    fn duplicate_draft_ids_are_rejected_without_touching_the_original() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        let first = journal.create(sample_record(ID_A)).unwrap();
        let original = fs::read(record_file(dir.path(), ID_A)).unwrap();

        assert!(matches!(
            journal.create(sample_record(ID_A)),
            Err(Error::DuplicateDraft)
        ));
        assert_eq!(fs::read(record_file(dir.path(), ID_A)).unwrap(), original);
        assert_eq!(journal.get(ID_A).unwrap(), first);

        let mut clash = sample_record(ID_B);
        clash.draft_id = ID_A.into();
        assert!(matches!(
            journal.supersede(ID_A, clash, 1),
            Err(Error::DuplicateDraft)
        ));
    }

    #[test]
    fn lookups_by_tx_id_review_id_and_account_chain_filters() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        let mut second = sample_record(ID_B);
        second.account = address_of(2);
        second.chain_id = 999;
        journal.create(sample_record(ID_A)).unwrap();
        journal.create(second.clone()).unwrap();

        assert_eq!(
            journal
                .find_by_tx_id(&sample_record(ID_A).tx_id)
                .unwrap()
                .len(),
            1
        );
        assert!(journal
            .find_by_tx_id(&"AA".repeat(32))
            .unwrap()
            .is_empty());

        // Same identity, different fee: both are listed, never merged (§7.1).
        let mut variant = sample_record(ID_C);
        variant.tx_id = sample_record(ID_A).tx_id;
        variant.fee_zhu = 900_000;
        journal.create(variant).unwrap();
        let matches = journal
            .find_by_tx_id(&sample_record(ID_A).tx_id)
            .unwrap();
        assert_eq!(matches.len(), 2);
        assert!(matches.iter().any(|record| record.draft_id == ID_C));

        assert_eq!(
            journal.find_by_review_id(&second.review_id_hex).unwrap()[0].draft_id,
            ID_B
        );

        assert_eq!(
            journal
                .list_for_account_chain(&address_of(1), 56832)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            journal.list_for_account_chain(&address_of(2), 999).unwrap()[0].draft_id,
            ID_B
        );
        assert!(journal
            .list_for_account_chain(&address_of(2), 56832)
            .unwrap()
            .is_empty());

        let ready = journal
            .list(&ListFilter {
                statuses: Some(vec![TxStatus::Draft]),
                account: None,
                chain_id: None,
            })
            .unwrap();
        assert_eq!(ready.len(), 3);
    }

    #[test]
    fn signed_store_roundtrip_corruption_and_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        journal.create(sample_record(ID_A)).unwrap();

        let bytes: Vec<u8> = (0..=255u8).collect();
        let slot = journal.store_signed(ID_A, &bytes, 12).unwrap();
        assert_eq!(slot.path, format!("{TX_ROOT}/{SIGNED_DIR}/{ID_A}.hactx"));
        assert_eq!(slot.length, 256);
        assert_eq!(slot.sha256_hex, sha256_hex(&bytes));
        assert_eq!(journal.load_signed(&slot).unwrap(), bytes);
        assert_eq!(journal.get(ID_A).unwrap().signed_bytes, Some(slot.clone()));

        // Re-store identical bytes: idempotent retry, no second file.
        let again = journal.store_signed(ID_A, &bytes, 13).unwrap();
        assert_eq!(again, slot);

        // Different bytes under the same draft id conflict.
        assert!(matches!(
            journal.store_signed(ID_A, &[1, 2, 3], 14),
            Err(Error::DraftConflict)
        ));

        // Oversized payloads are rejected before anything is written.
        let oversized = vec![0u8; MAX_SIGNED_BYTES + 1];
        assert!(matches!(
            journal.store_signed(ID_B, &oversized, 15),
            Err(Error::TxTooLarge)
        ));
        assert!(!signed_file(dir.path(), ID_B).exists());

        // Corruption is detected through the recorded hash and length.
        let on_disk = signed_file(dir.path(), ID_A);
        let mut corrupted = fs::read(&on_disk).unwrap();
        corrupted[10] ^= 0xff;
        fs::write(&on_disk, &corrupted).unwrap();
        assert!(matches!(
            journal.load_signed(&slot),
            Err(Error::InvalidFile)
        ));
        // A retry while the stored file is corrupt is refused as well.
        assert!(matches!(
            journal.store_signed(ID_A, &bytes, 16),
            Err(Error::InvalidFile)
        ));
        corrupted.truncate(corrupted.len() - 1);
        fs::write(&on_disk, &corrupted).unwrap();
        assert!(matches!(
            journal.load_signed(&slot),
            Err(Error::InvalidFile)
        ));

        // A missing file is a distinct, explicit outcome.
        fs::remove_file(&on_disk).unwrap();
        assert!(matches!(journal.load_signed(&slot), Err(Error::NotFound)));
    }

    #[cfg(unix)]
    #[test]
    fn permissions_are_tightened_on_files_and_directories() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        journal.create(sample_record(ID_A)).unwrap();
        journal.store_signed(ID_A, &[7u8; 32], 1).unwrap();

        let root = dir.path().join(TX_ROOT);
        for directory in [
            root.clone(),
            records_dir(dir.path()),
            signed_dir(dir.path()),
        ] {
            let mode = fs::metadata(&directory).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{directory:?}");
        }
        for file in [
            root.join(FORMAT_NAME),
            root.join(LOCK_NAME),
            record_file(dir.path(), ID_A),
            signed_file(dir.path(), ID_A),
        ] {
            let mode = fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{file:?}");
        }
    }

    #[test]
    fn journal_file_never_contains_signed_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        journal.create(sample_record(ID_A)).unwrap();

        let bytes = b"signed transaction bytes would leak here";
        journal.store_signed(ID_A, bytes, 1).unwrap();
        let raw = fs::read_to_string(record_file(dir.path(), ID_A)).unwrap();
        let hex_text = hex::encode(bytes);
        assert!(
            !raw.contains(&hex_text),
            "raw signed bytes leaked into the journal"
        );
        assert!(!raw.contains("signed transaction bytes"), "{raw}");
        assert!(
            raw.contains(r#""path":"tx-journal/signed/"#) && raw.contains(".hactx\""),
            "slot reference must be present: {raw}"
        );
        assert!(raw.contains(&format!("\"length\":{}", bytes.len())));
        assert!(raw.contains(r#""stored_at":1"#));
        assert!(raw.contains(&format!("\"sha256_hex\":\"{}\"", sha256_hex(bytes))));
    }

    #[test]
    fn reopen_preserves_records_and_marker_mismatch_fails() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        journal.create(sample_record(ID_A)).unwrap();
        journal.create(sample_record(ID_B)).unwrap();
        drive_to_submitted(&journal, ID_A);
        let record = journal.get(ID_A).unwrap();
        drop(journal);

        let reopened = opened(dir.path());
        assert_eq!(reopened.get(ID_A).unwrap(), record);
        assert_eq!(reopened.list(&ListFilter::default()).unwrap().len(), 2);
        drop(reopened);

        // A rewritten or upgraded marker stops the journal loudly.
        let marker = dir.path().join(TX_ROOT).join(FORMAT_NAME);
        fs::write(&marker, b"HACTXJ9\0").unwrap();
        assert!(matches!(
            Journal::open(dir.path()),
            Err(Error::UnsupportedFormat)
        ));

        // A missing marker (torn first open) is recreated.
        fs::remove_file(&marker).unwrap();
        assert!(opened(dir.path()).get(ID_B).is_ok());
    }

    #[test]
    fn second_concurrent_open_is_busy_until_the_first_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let first = opened(dir.path());
        assert!(matches!(Journal::open(dir.path()), Err(Error::Busy)));
        assert!(matches!(Journal::open(dir.path()), Err(Error::Busy)));

        first.create(sample_record(ID_A)).unwrap();
        drop(first);

        let second = opened(dir.path());
        assert!(second.get(ID_A).is_ok());
        assert!(matches!(Journal::open(dir.path()), Err(Error::Busy)));
    }

    #[test]
    fn reorg_from_confirmed_keeps_prior_chain_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        journal.create(sample_record(ID_A)).unwrap();
        drive_to_submitted(&journal, ID_A);
        let confirmed = journal
            .transition(
                ID_A,
                TxStatus::Confirmed,
                7,
                Evidence::ChainObserved {
                    height: 100,
                    block_hash: BLOCK_HASH.into(),
                },
            )
            .unwrap();

        let reorged = journal
            .transition(ID_A, TxStatus::Unknown, 8, Evidence::Reorg)
            .unwrap();
        assert_eq!(reorged.status, TxStatus::Unknown);
        assert_eq!(reorged.history.len(), confirmed.history.len() + 1);
        assert_eq!(
            reorged.history[6], confirmed.history[6],
            "old confirmation evidence must survive the reorg untouched"
        );
        assert_eq!(
            reorged.history[7],
            StatusChange {
                from: TxStatus::Confirmed,
                to: TxStatus::Unknown,
                at: 8,
                evidence: Evidence::Reorg,
            }
        );

        // Re-confirmed in a new canonical block.
        let again = journal
            .transition(
                ID_A,
                TxStatus::Confirmed,
                9,
                Evidence::ChainObserved {
                    height: 101,
                    block_hash: BLOCK_HASH.into(),
                },
            )
            .unwrap();
        assert_eq!(again.history.len(), 9);

        // The verified-not-seen path may re-arm an Unknown draft for a normal
        // send instead of a resend.
        journal.create(sample_record(ID_B)).unwrap();
        drive_to_submitted(&journal, ID_B);
        journal
            .transition(
                ID_B,
                TxStatus::Unknown,
                6,
                Evidence::NodeResponse {
                    source_id: SOURCE.into(),
                },
            )
            .unwrap();
        journal
            .transition(ID_B, TxStatus::ReadyToBroadcast, 7, Evidence::UserConfirmed)
            .unwrap();
        assert_eq!(
            journal.get(ID_B).unwrap().status,
            TxStatus::ReadyToBroadcast
        );
    }

    #[test]
    fn stray_temp_files_are_cleaned_and_damaged_records_reported() {
        let dir = tempfile::tempdir().unwrap();
        {
            let journal = opened(dir.path());
            journal.create(sample_record(ID_A)).unwrap();
            journal.create(sample_record(ID_B)).unwrap();
        }
        // Simulated crash: temp files left behind by interrupted writes.
        fs::write(
            records_dir(dir.path()).join(".journal-leftover.tmp"),
            b"par",
        )
        .unwrap();
        fs::write(signed_dir(dir.path()).join(".journal-leftover.tmp"), b"par").unwrap();
        // Simulated torn write: truncated record JSON.
        let torn = fs::read(record_file(dir.path(), ID_B)).unwrap();
        fs::write(record_file(dir.path(), ID_B), &torn[..torn.len() / 2]).unwrap();
        // Unrelated junk file.
        fs::write(records_dir(dir.path()).join("notes.txt"), b"junk").unwrap();

        let journal = opened(dir.path());
        assert!(!records_dir(dir.path())
            .join(".journal-leftover.tmp")
            .exists());
        assert!(!signed_dir(dir.path())
            .join(".journal-leftover.tmp")
            .exists());

        let damaged = journal.damaged().unwrap();
        let damaged_ids: Vec<_> = damaged
            .iter()
            .map(|entry| entry.draft_id.as_str())
            .collect();
        assert!(damaged_ids.contains(&ID_B), "{damaged:?}");
        assert!(damaged_ids.contains(&"notes.txt"), "{damaged:?}");
        assert!(damaged.iter().all(|entry| !entry.reason.is_empty()));

        let listed = journal.list(&ListFilter::default()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].draft_id, ID_A);

        assert!(matches!(journal.get(ID_B), Err(Error::InvalidFile)));
        assert!(matches!(journal.get(ID_MISSING), Err(Error::DraftNotFound)));

        // The good records still round-trip and the listing stays usable.
        journal.create(sample_record(ID_C)).unwrap();
        assert_eq!(journal.list(&ListFilter::default()).unwrap().len(), 2);
    }

    #[test]
    fn retry_send_records_new_attempts_without_status_regression() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        journal.create(sample_record(ID_A)).unwrap();
        drive_to_submitted(&journal, ID_A);

        let attempt = |outcome| SubmitAttempt {
            at: 10,
            source_id: SOURCE.into(),
            tx_id: sample_record(ID_A).tx_id,
            slot_sha256: None,
            bytes_sent_hex: None,
            outcome,
        };

        // NoResponse from Submitted: only the attempt is recorded.
        let record = journal
            .retry_send(
                ID_A,
                attempt(AttemptOutcome::NoResponse),
                11,
                Evidence::UserConfirmed,
            )
            .unwrap();
        assert_eq!(record.status, TxStatus::Submitted);
        assert_eq!(record.attempts.len(), 1);

        // Unknown draft, resend clearly accepted: forward to Submitted.
        journal
            .transition(
                ID_A,
                TxStatus::Unknown,
                12,
                Evidence::NodeResponse {
                    source_id: SOURCE.into(),
                },
            )
            .unwrap();
        let record = journal
            .retry_send(
                ID_A,
                attempt(AttemptOutcome::Sent),
                13,
                Evidence::UserConfirmed,
            )
            .unwrap();
        assert_eq!(record.status, TxStatus::Submitted);
        let change = record.history.last().unwrap();
        assert_eq!(
            (change.from, change.to),
            (TxStatus::Unknown, TxStatus::Submitted)
        );

        // Clear rejection after a resend: terminal Rejected.
        let record = journal
            .retry_send(
                ID_A,
                attempt(AttemptOutcome::Rejected("fee below pool floor".into())),
                14,
                Evidence::NodeResponse {
                    source_id: SOURCE.into(),
                },
            )
            .unwrap();
        assert_eq!(record.status, TxStatus::Rejected);
        assert_eq!(record.attempts.len(), 3);

        // Resends are only meaningful from Submitted/Unknown.
        assert!(matches!(
            journal.retry_send(
                ID_A,
                attempt(AttemptOutcome::Duplicate),
                15,
                Evidence::UserConfirmed
            ),
            Err(Error::DraftConflict)
        ));

        // Identity mismatch is refused before anything is appended.
        journal.create(sample_record(ID_B)).unwrap();
        let mut mismatched = attempt(AttemptOutcome::Sent);
        mismatched.tx_id = "55".repeat(32);
        assert!(matches!(
            journal.retry_send(ID_B, mismatched, 16, Evidence::UserConfirmed),
            Err(Error::DraftConflict)
        ));
        assert_eq!(journal.get(ID_B).unwrap().attempts.len(), 0);
    }

    #[test]
    fn purge_only_terminal_records_and_removes_signed_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        journal.create(sample_record(ID_A)).unwrap();
        journal.store_signed(ID_A, &[9u8; 16], 1).unwrap();

        // Non-terminal drafts are never purgeable.
        assert!(matches!(journal.purge(ID_A), Err(Error::DraftConflict)));
        assert!(journal.get(ID_A).is_ok());
        assert!(signed_file(dir.path(), ID_A).exists());

        // Draft -> AwaitingSignature -> Archived -> purge.
        journal
            .transition(ID_A, TxStatus::AwaitingSignature, 1, Evidence::FileExported)
            .unwrap();
        journal.archive(ID_A, 2, Evidence::UserConfirmed).unwrap();
        journal.purge(ID_A).unwrap();
        assert!(matches!(journal.get(ID_A), Err(Error::DraftNotFound)));
        assert!(!record_file(dir.path(), ID_A).exists());
        assert!(!signed_file(dir.path(), ID_A).exists());
        assert!(matches!(journal.purge(ID_A), Err(Error::DraftNotFound)));

        // Rejected records may be purged directly.
        journal.create(sample_record(ID_B)).unwrap();
        drive_to_submitted(&journal, ID_B);
        journal
            .transition(
                ID_B,
                TxStatus::Rejected,
                6,
                Evidence::NodeResponse {
                    source_id: SOURCE.into(),
                },
            )
            .unwrap();
        journal.purge(ID_B).unwrap();
        assert!(matches!(journal.get(ID_B), Err(Error::DraftNotFound)));
    }

    #[test]
    fn malformed_records_are_rejected_on_create() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());

        let mut bad = sample_record(ID_A);
        bad.draft_id = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
        assert!(matches!(journal.create(bad), Err(Error::InvalidFile)));

        let mut bad = sample_record(ID_A);
        bad.unsigned_bytes_hex = "010".into();
        assert!(matches!(journal.create(bad), Err(Error::InvalidFile)));

        let mut bad = sample_record(ID_A);
        bad.unsigned_bytes_hex = "00".repeat(MAX_UNSIGNED_BYTES + 1);
        assert!(matches!(journal.create(bad), Err(Error::TxTooLarge)));
        assert!(!record_file(dir.path(), ID_A).exists());

        let mut bad = sample_record(ID_A);
        bad.profile = "hac-v2".into();
        assert!(matches!(journal.create(bad), Err(Error::InvalidFile)));

        let mut bad = sample_record(ID_A);
        bad.genesis_hash = "AB".repeat(32);
        assert!(matches!(journal.create(bad), Err(Error::InvalidFile)));

        let mut bad = sample_record(ID_A);
        bad.account = "not an address".into();
        assert!(matches!(journal.create(bad), Err(Error::InvalidAccount)));

        let mut bad = sample_record(ID_A);
        bad.status = TxStatus::Submitted;
        assert!(matches!(journal.create(bad), Err(Error::DraftConflict)));

        let mut bad = sample_record(ID_A);
        bad.parent_draft_id = Some(ID_B.into());
        assert!(matches!(journal.create(bad), Err(Error::DraftNotFound)));

        let mut bad = sample_record(ID_A);
        bad.source_id = Some(String::new());
        assert!(matches!(journal.create(bad), Err(Error::InvalidFile)));

        // Unknown fields are rejected by the strict deserializer on load.
        journal.create(sample_record(ID_A)).unwrap();
        let path = record_file(dir.path(), ID_A);
        let raw = fs::read_to_string(&path).unwrap();
        let tampered = raw.replace(
            &format!(r#""draft_id":"{ID_A}""#),
            &format!(r#""draft_id":"{ID_A}","sneaky":1"#),
        );
        fs::write(&path, tampered).unwrap();
        drop(journal);
        let reopened = opened(dir.path());
        assert!(reopened
            .damaged()
            .unwrap()
            .iter()
            .any(|entry| entry.draft_id == ID_A));
        assert!(matches!(reopened.get(ID_A), Err(Error::InvalidFile)));
    }

    #[test]
    fn record_attempt_appends_without_status_changes() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        journal.create(sample_record(ID_A)).unwrap();

        let attempt = SubmitAttempt {
            at: 1,
            source_id: SOURCE.into(),
            tx_id: sample_record(ID_A).tx_id,
            slot_sha256: None,
            bytes_sent_hex: Some("aabb".into()),
            outcome: AttemptOutcome::ReceiptLost,
        };

        // Not allowed before the draft is ready to broadcast.
        assert!(matches!(
            journal.record_attempt(ID_A, attempt.clone()),
            Err(Error::DraftConflict)
        ));

        drive_to_ready(&journal, ID_A);
        let record = journal.record_attempt(ID_A, attempt.clone()).unwrap();
        assert_eq!(record.status, TxStatus::ReadyToBroadcast);
        assert_eq!(record.attempts.len(), 1);
        assert_eq!(journal.get(ID_A).unwrap().attempts.len(), 1);

        // Inline bytes are validated: non-canonical hex and oversize fail.
        let mut bad = attempt.clone();
        bad.bytes_sent_hex = Some("AABB".into());
        assert!(matches!(
            journal.record_attempt(ID_A, bad),
            Err(Error::InvalidFile)
        ));
        let mut bad = attempt;
        bad.bytes_sent_hex = Some("00".repeat((MAX_SIGNED_BYTES + 1) * 2));
        assert!(matches!(
            journal.record_attempt(ID_A, bad),
            Err(Error::InvalidFile)
        ));
        assert_eq!(journal.get(ID_A).unwrap().attempts.len(), 1);
    }

    #[test]
    fn inline_attempt_copies_capped_by_record_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let journal = opened(dir.path());
        journal.create(sample_record(ID_A)).unwrap();
        drive_to_submitted(&journal, ID_A);

        let attempt = || SubmitAttempt {
            at: 1,
            source_id: SOURCE.into(),
            tx_id: sample_record(ID_A).tx_id,
            slot_sha256: None,
            bytes_sent_hex: Some("00".repeat(2 * 16 * 1024)),
            outcome: AttemptOutcome::Duplicate,
        };

        // Three inline 64 KiB hex blobs still fit the 256 KiB record cap.
        for _ in 0..3 {
            journal.record_attempt(ID_A, attempt()).unwrap();
        }
        assert_eq!(journal.get(ID_A).unwrap().attempts.len(), 3);

        // A fourth blob would exceed the cap: refused, nothing persisted.
        assert!(matches!(
            journal.record_attempt(ID_A, attempt()),
            Err(Error::TxTooLarge)
        ));
        assert_eq!(journal.get(ID_A).unwrap().attempts.len(), 3);
    }
}
