//! Confirmation side-index and confirmation math (WALLET-P2-PLAN.md §7.1,
//! task T08; V10).
//!
//! The frozen `journal.rs` (T04) has no slot for per-lookup working state:
//! `DraftRecord` carries the append-only history (whose `Evidence::
//! ChainObserved` rows remain the DURABLE inclusion evidence) but nothing
//! that may be updated in place — last checked height, last lookup state,
//! the derived confirmation count, or the "last confirmed, currently unverified" marker. This
//! module keeps that working state in one small strict JSON file per draft
//! under `<wallet dir>/tx-journal/confirmations/<draft_id>.json`, written
//! with the same atomic pattern as the journal (tempfile + no-clobber
//! persist + parent fsync, 0o600 file, 0o700 directory, bounded reads).
//!
//! Storage decision (recorded in docs/status/c2-submit.md): the journal is
//! not owned by this wave, so no additive setter could be added to it; the
//! side file is DERIVED working state and may be rebuilt: when it is
//! missing, [`inclusion_from_history`] recovers the inclusion block from the
//! last `Confirmed` transition's `ChainObserved` evidence, so losing the
//! side file never loses a confirmation.
//!
//! Pure module: no clock, no randomness, no network. Everything is a
//! parameter; the submit engine owns the lookup sequencing (§7.1: one
//! in-flight query per transaction identity).

#![allow(dead_code)] // consumed by the polling/UI wave; removed at T11

use std::{
    fs::{self, File},
    io::Write as _,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use super::super::{Error, Result};
use super::journal::{DraftRecord, Evidence, TxStatus};

/// Local copy of journal.rs's private root name: the side index MUST live
/// inside the journal's flocked directory tree.
const TX_ROOT: &str = "tx-journal";
const CONFIRM_DIR: &str = "confirmations";
const STATE_SUFFIX: &str = ".json";
const TEMP_SUFFIX: &str = ".tmp";
const FORMAT_VERSION: u32 = 2;
const DRAFT_ID_CHARS: usize = 32;
const HASH_CHARS: usize = 64;
/// Bounded read cap for one side-index file.
const MAX_STATE_BYTES: usize = 16 * 1024;

/// Last recorded lookup state of one transaction (the JSON spelling of the
/// §4.2/§7.1 lookup outcome classes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LookupState {
    Pool,
    Confirmed,
    NotSeen,
    Unavailable,
}

/// The inclusion observation of a confirmed transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Inclusion {
    pub(crate) height: u64,
    /// Canonical block hash, 64 lowercase hex characters.
    pub(crate) block_hash: String,
}

/// Working state of one draft's confirmation tracking. Everything here is
/// also derivable or durable elsewhere: inclusion mirrors the last
/// `ChainObserved` history evidence, and the remaining fields are
/// re-established by the next lookup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObserveState {
    pub(crate) format_version: u32,
    pub(crate) draft_id: String,
    pub(crate) tx_id: String,
    pub(crate) inclusion: Option<Inclusion>,
    /// `tip_height - inclusion_height + 1` when an inclusion is known.
    pub(crate) confirmations: Option<u64>,
    /// Stable according to the selected node at the last observation.
    pub(crate) stable: bool,
    pub(crate) last_checked_at: Option<u64>,
    /// Chain head the last NotSeen check reached (§7.1: height searched without finding a record).
    pub(crate) last_checked_height: Option<u64>,
    pub(crate) last_state: Option<LookupState>,
    /// Free-form note: unavailable reason, or the stale marker
    /// "last confirmed, currently unverified" when a previously confirmed record could not be
    /// re-verified (§7.1).
    pub(crate) last_note: Option<String>,
}

impl ObserveState {
    /// Fresh empty state for one draft.
    pub(crate) fn new(draft_id: &str, tx_id: &str) -> Self {
        ObserveState {
            format_version: FORMAT_VERSION,
            draft_id: draft_id.to_owned(),
            tx_id: tx_id.to_owned(),
            inclusion: None,
            confirmations: None,
            stable: false,
            last_checked_at: None,
            last_checked_height: None,
            last_state: None,
            last_note: None,
        }
    }

    /// `true` when the record was previously Confirmed but the latest
    /// lookup could not re-verify the inclusion block (§7.1 shows
    /// "last confirmed, currently unverified" instead of silently keeping fresh evidence).
    pub(crate) fn confirmation_stale(&self) -> bool {
        self.inclusion.is_some()
            && matches!(
                self.last_state,
                Some(LookupState::Unavailable | LookupState::NotSeen | LookupState::Pool)
            )
    }
}

/// Recover the inclusion block of a record from its own history (§7.1:
/// chain evidence is stored per transition and never overwritten). The
/// LAST `ChainObserved` evidence of a `Confirmed` transition wins — after
/// a reorg followed by re-inclusion it is the newest canonical block.
pub(crate) fn inclusion_from_history(record: &DraftRecord) -> Option<Inclusion> {
    record.history.iter().rev().find_map(|change| {
        if change.to != TxStatus::Confirmed {
            return None;
        }
        match &change.evidence {
            Evidence::ChainObserved { height, block_hash } => Some(Inclusion {
                height: *height,
                block_hash: block_hash.clone(),
            }),
            _ => None,
        }
    })
}

/// Confirmation count per §7.1: `tip.height - inclusion.height + 1`; the
/// inclusion block itself counts as 1. A head BELOW the inclusion height
/// (source behind the recorded inclusion) cannot verify it.
pub(crate) fn confirmations_of(head_height: u64, inclusion_height: u64) -> u64 {
    head_height
        .checked_sub(inclusion_height)
        .map_or(0, |n| n.saturating_add(1))
}

/// Exclusive handle on the confirmations directory of one wallet. The
/// journal holds the directory flock for the process; this store only adds
/// files inside the already-locked tree, so no second lock is taken.
pub(crate) struct ConfirmStore {
    dir: PathBuf,
}

impl ConfirmStore {
    /// Open (creating on first use) the confirmations directory under the
    /// wallet data dir (the same dir the journal lives in).
    pub(crate) fn open(wallet_data_dir: &Path) -> Result<ConfirmStore> {
        let dir = wallet_data_dir.join(TX_ROOT).join(CONFIRM_DIR);
        ensure_private_dir(&dir)?;
        Ok(ConfirmStore { dir })
    }

    /// Load the working state of one draft; `None` when nothing was ever
    /// observed for it.
    pub(crate) fn get(&self, draft_id: &str) -> Result<Option<ObserveState>> {
        if !is_lower_hex(draft_id, DRAFT_ID_CHARS) {
            return Err(Error::DraftNotFound);
        }
        let bytes = match read_bounded(&self.state_path(draft_id), MAX_STATE_BYTES) {
            Ok(bytes) => bytes,
            Err(Error::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut state: ObserveState =
            serde_json::from_slice(&bytes).map_err(|_| Error::InvalidFile)?;
        if state.format_version == 1 {
            // Old files inferred stability from a fixed confirmation count.
            state.format_version = FORMAT_VERSION;
            state.stable = false;
            if state.inclusion.is_some() {
                state.last_state = Some(LookupState::Unavailable);
                state.confirmations = None;
            }
        }
        if state.format_version != FORMAT_VERSION
            || state.draft_id != draft_id
            || !is_lower_hex(&state.tx_id, HASH_CHARS)
        {
            return Err(Error::InvalidFile);
        }
        if let Some(inclusion) = &state.inclusion {
            if !is_lower_hex(&inclusion.block_hash, HASH_CHARS) {
                return Err(Error::InvalidFile);
            }
        }
        Ok(Some(state))
    }

    /// Atomically publish the working state (tempfile in the same
    /// directory, parent fsync after the rename, 0o600).
    pub(crate) fn put(&self, state: &ObserveState) -> Result<()> {
        if !is_lower_hex(&state.draft_id, DRAFT_ID_CHARS)
            || state.format_version != FORMAT_VERSION
            || !is_lower_hex(&state.tx_id, HASH_CHARS)
        {
            return Err(Error::InvalidFile);
        }
        let bytes = serde_json::to_vec(state).map_err(|_| Error::IoFailed)?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err(Error::TxTooLarge);
        }
        write_atomic(&self.state_path(&state.draft_id), &bytes)
    }

    /// Drop the working state (purge path; the durable history evidence in
    /// the journal is untouched).
    pub(crate) fn clear(&self, draft_id: &str) -> Result<()> {
        if !is_lower_hex(draft_id, DRAFT_ID_CHARS) {
            return Err(Error::DraftNotFound);
        }
        match fs::remove_file(self.state_path(draft_id)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::IoFailed),
        }
        Ok(())
    }

    fn state_path(&self, draft_id: &str) -> PathBuf {
        self.dir.join(format!("{draft_id}{STATE_SUFFIX}"))
    }
}

// ---- storage helpers -------------------------------------------------------
//
// Local copies of the journal's atomic-write pattern (vault conventions:
// tempfile in the target directory, no-clobber not needed here because the
// path is derived from a validated draft id, parent fsync after publish,
// 0o600/0o700). journal.rs's implementations are private to it; the
// deduplication note in journal.rs covers these copies too.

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

fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => Error::NotFound,
        _ => Error::IoFailed,
    })?;
    if !meta.is_file() || meta.len() > max as u64 {
        return Err(Error::InvalidFile);
    }
    let bytes = fs::read(path).map_err(|_| Error::IoFailed)?;
    if bytes.len() > max {
        return Err(Error::InvalidFile);
    }
    Ok(bytes)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or(Error::IoFailed)?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".confirm-")
        .suffix(TEMP_SUFFIX)
        .rand_bytes(8)
        .tempfile_in(parent)
        .map_err(|_| Error::IoFailed)?;
    temporary
        .write_all(bytes)
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|_| Error::IoFailed)?;
    temporary
        .persist(path)
        .map_err(|error| match error.error.kind() {
            std::io::ErrorKind::AlreadyExists => Error::DestinationExists,
            _ => Error::IoFailed,
        })?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| Error::DurabilityUnknown)?;
    Ok(())
}

fn is_lower_hex(text: &str, expected_chars: usize) -> bool {
    text.len() == expected_chars
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HASH: &str = "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef";

    fn sample_state(id: &str) -> ObserveState {
        let mut state = ObserveState::new(id, HASH);
        state.inclusion = Some(Inclusion {
            height: 100,
            block_hash: HASH.to_owned(),
        });
        state.confirmations = Some(3);
        state.stable = false;
        state.last_checked_at = Some(42);
        state.last_state = Some(LookupState::Confirmed);
        state
    }

    #[test]
    fn roundtrip_and_get_missing_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfirmStore::open(dir.path()).unwrap();
        assert!(store.get(ID_A).unwrap().is_none());

        store.put(&sample_state(ID_A)).unwrap();
        let loaded = store.get(ID_A).unwrap().unwrap();
        assert_eq!(loaded, sample_state(ID_A));

        // A different draft has no state.
        assert!(store
            .get("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            .unwrap()
            .is_none());
    }

    #[test]
    fn update_overwrites_and_clear_removes() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfirmStore::open(dir.path()).unwrap();
        store.put(&sample_state(ID_A)).unwrap();

        let mut reorged = sample_state(ID_A);
        reorged.last_state = Some(LookupState::NotSeen);
        reorged.last_checked_height = Some(105);
        reorged.last_note = Some("reorg: inclusion no longer observed".into());
        store.put(&reorged).unwrap();
        assert_eq!(store.get(ID_A).unwrap().unwrap(), reorged);

        store.clear(ID_A).unwrap();
        assert!(store.get(ID_A).unwrap().is_none());
        // Clearing twice is fine.
        store.clear(ID_A).unwrap();
    }

    #[test]
    fn invalid_draft_ids_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfirmStore::open(dir.path()).unwrap();
        assert!(matches!(store.get("NOPE"), Err(Error::DraftNotFound)));
        assert!(matches!(store.clear("NOPE"), Err(Error::DraftNotFound)));

        let mut bad = sample_state(ID_A);
        bad.draft_id = "UPPER".into();
        assert!(matches!(store.put(&bad), Err(Error::InvalidFile)));
        assert!(!dir
            .path()
            .join(TX_ROOT)
            .join(CONFIRM_DIR)
            .join("UPPER.json")
            .exists());
    }

    #[test]
    fn tampered_state_files_are_invalid_not_silent() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfirmStore::open(dir.path()).unwrap();
        store.put(&sample_state(ID_A)).unwrap();

        let path = dir
            .path()
            .join(TX_ROOT)
            .join(CONFIRM_DIR)
            .join(format!("{ID_A}.json"));
        let raw = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, raw.replace("\"draft_id\"", "\"sneaky\"")).unwrap();
        assert!(matches!(store.get(ID_A), Err(Error::InvalidFile)));

        // Oversize files are rejected by the bounded read.
        std::fs::write(&path, vec![b'x'; MAX_STATE_BYTES + 1]).unwrap();
        assert!(matches!(store.get(ID_A), Err(Error::InvalidFile)));

        // A directory in place of the file is rejected.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(matches!(store.get(ID_A), Err(Error::InvalidFile)));
    }

    #[test]
    fn confirmation_math_and_behind_tip() {
        assert_eq!(confirmations_of(100, 100), 1, "inclusion block counts as 1");
        assert_eq!(confirmations_of(110, 100), 11);
        assert_eq!(confirmations_of(99, 100), 0);
        assert_eq!(confirmations_of(102, 100), 3);
    }

    #[test]
    fn stale_marker_requires_prior_inclusion() {
        let mut state = ObserveState::new(ID_A, HASH);
        assert!(!state.confirmation_stale(), "never confirmed: not stale");

        state.last_state = Some(LookupState::Unavailable);
        assert!(
            !state.confirmation_stale(),
            "unavailable without inclusion is not stale"
        );

        state.inclusion = Some(Inclusion {
            height: 100,
            block_hash: HASH.to_owned(),
        });
        assert!(state.confirmation_stale());
        state.last_state = Some(LookupState::Confirmed);
        assert!(!state.confirmation_stale());
    }

    #[test]
    fn inclusion_from_history_takes_the_last_confirmed_evidence() {
        // The journal test suite covers the history shape; here a minimal
        // in-memory record proves the recovery helper picks the LAST
        // Confirmed transition (reorg + re-inclusion).
        let dir = tempfile::tempdir().unwrap();
        let journal = crate::wallet::tx::journal::Journal::open(dir.path()).unwrap();
        let mut record = sample_journal_record();
        let id = record.draft_id.clone();
        journal.create(record.clone()).unwrap();
        // Walk the legal §7.1 edges to Submitted first.
        for (to, at, evidence) in [
            (TxStatus::AwaitingSignature, 1, Evidence::FileExported),
            (TxStatus::ReadyToBroadcast, 2, Evidence::SignatureImported),
            (TxStatus::Submitting, 3, Evidence::UserConfirmed),
        ] {
            journal.transition(&id, to, at, evidence).unwrap();
        }
        journal
            .transition(
                &id,
                TxStatus::Submitted,
                4,
                Evidence::NodeResponse {
                    source_id: "node-n1".to_owned(),
                },
            )
            .unwrap();
        journal
            .transition(
                &id,
                TxStatus::Confirmed,
                5,
                Evidence::ChainObserved {
                    height: 100,
                    block_hash: HASH.to_owned(),
                },
            )
            .unwrap();
        // Reorg, then re-inclusion at a different height.
        journal
            .transition(&id, TxStatus::Unknown, 6, Evidence::Reorg)
            .unwrap();
        journal
            .transition(
                &id,
                TxStatus::Confirmed,
                7,
                Evidence::ChainObserved {
                    height: 101,
                    block_hash: "aa".repeat(32),
                },
            )
            .unwrap();

        record = journal.get(&id).unwrap();
        let inclusion = inclusion_from_history(&record).expect("confirmed history");
        assert_eq!(inclusion.height, 101, "the LAST confirmed evidence wins");
        assert_eq!(inclusion.block_hash, "aa".repeat(32));
    }

    fn sample_journal_record() -> DraftRecord {
        // Shape mirrors the journal's own sample; only the fields this
        // module reads are meaningful here.
        serde_json::from_str(
            r#"{
                "format_version": 2,
                "draft_id": "cccccccccccccccccccccccccccccccc",
                "parent_draft_id": null,
                "account": "1271438866CSDpJUqrnchoJAiGGBFSQhjd",
                "profile": "hac-v1",
                "chain_id": 56832,
                "genesis_hash": "abababababababababababababababababababababababababababababababab",
                "unsigned_bytes_hex": "0102",
                "review_id_hex": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
                "tx_id": "1111111111111111111111111111111111111111111111111111111111111111",
                "tx_hash": "2222222222222222222222222222222222222222222222222222222222222222",
                "amount_zhu": "125000000",
                "fee_zhu": "100000",
                "source_id": null,
                "balance_height": null,
                "created_at": 1,
                "status": "draft",
                "history": [],
                "attempts": [],
                "signed_bytes": null
            }"#,
        )
        .unwrap()
    }
}
