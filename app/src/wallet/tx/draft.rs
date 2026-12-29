//! Local draft domain: building and versioning draft records (WALLET-P2-PLAN.md
//! §3.3, §5.2.1; T04 stretch).
//!
//! This module computes nothing protocol-level: the unsigned transaction
//! bytes, review fingerprint and both protocol hashes arrive from the caller
//! (the probe/review waves own that). It only assembles a [`DraftRecord`],
//! applies the draft-level intent rules (distinct payer/recipient, positive
//! amounts, construction timestamp) and shapes the wave-2 handoff export.
//! Like the journal, it never reads a clock and never generates randomness:
//! `draft_id_from` takes the 16 random bytes as an injected function.

#![allow(dead_code)] // shape ahead of its command/UI callers (waves 2+)

use super::super::{vault::checked_address, Error, Result};
use super::journal::{DraftRecord, TxStatus};

/// The user's payment intent for one draft. `timestamp` is the construction
/// Unix second used for the transaction body (§3.1); the authoritative range
/// check happens where the bytes are built.
pub(crate) struct DraftInput {
    pub(crate) account: String,
    pub(crate) recipient: String,
    pub(crate) amount_zhu: u128,
    pub(crate) fee_zhu: u128,
    pub(crate) timestamp: u64,
    pub(crate) profile: String,
    pub(crate) chain_id: u32,
    pub(crate) genesis_hash: String,
}

/// The computed record fields the caller supplies once the unsigned bytes
/// exist; everything here is copied verbatim into the record.
pub(crate) struct DraftFacts {
    pub(crate) created_at: u64,
    pub(crate) unsigned_bytes_hex: String,
    pub(crate) review_id_hex: String,
    pub(crate) tx_id: String,
    pub(crate) tx_hash: String,
    pub(crate) source_id: Option<String>,
    pub(crate) balance_height: Option<u64>,
}

/// Minimal projection of a draft for the v1 handoff shell (wave 2 wires the
/// actual codec; see §5.1 for the full file contract).
pub(crate) struct HandoffExport {
    pub(crate) unsigned_bytes_hex: String,
    pub(crate) draft_id: String,
}

/// Assign a 32 lowercase hex draft id from 16 caller-generated random bytes
/// (§3.3: A assigns the 16-byte local id from the system random source; the
/// journal rejects duplicate ids, so the caller regenerates on collision).
pub(crate) fn draft_id_from(random_16_bytes: fn() -> [u8; 16]) -> String {
    hex::encode(random_16_bytes())
}

/// Assemble a fresh [`DraftRecord`] from the payment intent and the computed
/// facts. The payer is canonicalised; the recipient must be a distinct valid
/// readable address (§3.1: no self-transfer, no address pointers); amounts
/// and the construction timestamp must be positive (§3.2: zero is rejected).
/// No status, history, attempts or signed slot: the journal enforces that a
/// new draft is fresh and unique when it is persisted.
pub(crate) fn create_draft(
    input: DraftInput,
    draft_id: String,
    facts: DraftFacts,
) -> Result<DraftRecord> {
    let account = checked_address(&input.account)?;
    let recipient = checked_address(&input.recipient)?;
    if recipient == account {
        return Err(Error::DraftConflict);
    }
    if input.amount_zhu == 0 || input.fee_zhu == 0 || input.timestamp == 0 {
        return Err(Error::TxFormat);
    }
    Ok(DraftRecord {
        format_version: 2,
        draft_id,
        parent_draft_id: None,
        account,
        profile: input.profile,
        chain_id: input.chain_id,
        genesis_hash: input.genesis_hash,
        unsigned_bytes_hex: facts.unsigned_bytes_hex,
        review_id_hex: facts.review_id_hex,
        tx_id: facts.tx_id,
        tx_hash: facts.tx_hash,
        amount_zhu: input.amount_zhu,
        fee_zhu: input.fee_zhu,
        source_id: facts.source_id,
        balance_height: facts.balance_height,
        created_at: facts.created_at,
        status: TxStatus::Draft,
        history: Vec::new(),
        attempts: Vec::new(),
        signed_bytes: None,
    })
}

/// Shape the original unsigned bytes and draft id for handoff export (§5.2.1:
/// the original draft can be re-exported without changing time or bytes).
pub(crate) fn export_for_handoff(record: &DraftRecord) -> HandoffExport {
    HandoffExport {
        unsigned_bytes_hex: record.unsigned_bytes_hex.clone(),
        draft_id: record.draft_id.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::account::public_identity;
    use crate::wallet::tx::journal::{Evidence, Journal};

    const ID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn payer() -> String {
        public_identity(&[1u8; 32]).unwrap().address
    }

    fn recipient() -> String {
        public_identity(&[2u8; 32]).unwrap().address
    }

    fn sample_input() -> DraftInput {
        DraftInput {
            account: payer(),
            recipient: recipient(),
            amount_zhu: 125_000_000,
            fee_zhu: 100_000,
            timestamp: 1_700_000_000,
            profile: "hac-v1".into(),
            chain_id: 56832,
            genesis_hash: "ab".repeat(32),
        }
    }

    fn sample_facts() -> DraftFacts {
        DraftFacts {
            created_at: 1_700_000_000,
            unsigned_bytes_hex: "0102ab".into(),
            review_id_hex: "cd".repeat(32),
            tx_id: "11".repeat(32),
            tx_hash: "22".repeat(32),
            source_id: Some("node-n1".into()),
            balance_height: Some(42),
        }
    }

    #[test]
    fn create_draft_assembles_a_fresh_record_the_journal_accepts() {
        let record = create_draft(sample_input(), ID_A.into(), sample_facts()).unwrap();
        assert_eq!(record.draft_id, ID_A);
        assert_eq!(record.status, TxStatus::Draft);
        assert_eq!(record.parent_draft_id, None);
        assert_eq!(record.account, payer());
        assert_eq!(record.amount_zhu, 125_000_000);
        assert_eq!(record.fee_zhu, 100_000);
        assert!(record.history.is_empty());
        assert!(record.attempts.is_empty());
        assert!(record.signed_bytes.is_none());

        // The assembled record passes the journal's strict create validation.
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let stored = journal.create(record.clone()).unwrap();
        assert_eq!(journal.get(ID_A).unwrap(), stored);
    }

    #[test]
    fn draft_intent_rules_reject_bad_recipients_amounts_and_times() {
        let mut bad = sample_input();
        bad.recipient = "not an address".into();
        assert!(matches!(
            create_draft(bad, ID_A.into(), sample_facts()),
            Err(Error::InvalidAccount)
        ));

        let mut self_transfer = sample_input();
        self_transfer.recipient = payer();
        assert!(matches!(
            create_draft(self_transfer, ID_A.into(), sample_facts()),
            Err(Error::DraftConflict)
        ));

        let mut zero_amount = sample_input();
        zero_amount.amount_zhu = 0;
        assert!(matches!(
            create_draft(zero_amount, ID_A.into(), sample_facts()),
            Err(Error::TxFormat)
        ));
        let mut zero_fee = sample_input();
        zero_fee.fee_zhu = 0;
        assert!(matches!(
            create_draft(zero_fee, ID_A.into(), sample_facts()),
            Err(Error::TxFormat)
        ));
        let mut zero_time = sample_input();
        zero_time.timestamp = 0;
        assert!(matches!(
            create_draft(zero_time, ID_A.into(), sample_facts()),
            Err(Error::TxFormat)
        ));

        // The payer address is canonicalised, not taken verbatim.
        let mut input = sample_input();
        input.account = format!(" {} ", payer());
        let record = create_draft(input, ID_A.into(), sample_facts()).unwrap();
        assert_eq!(record.account, payer());
    }

    #[test]
    fn draft_ids_are_injected_lowercase_hex_not_generated_here() {
        let fixed = || [0xab; 16];
        let id = draft_id_from(fixed);
        assert_eq!(id, "ab".repeat(16));
        assert_eq!(id.len(), 32);
        assert_eq!(id, id.to_lowercase());

        let other = draft_id_from(|| [0x01, 0x02, 0x03, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_ne!(id, other);
        assert_eq!(other, "01020304000000000000000000000000");
    }

    #[test]
    fn handoff_export_is_a_pure_projection_of_the_original_draft() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let record = journal
            .create(create_draft(sample_input(), ID_A.into(), sample_facts()).unwrap())
            .unwrap();

        let export = export_for_handoff(&record);
        assert_eq!(export.draft_id, ID_A);
        assert_eq!(export.unsigned_bytes_hex, "0102ab");

        // Re-export after lifecycle moves stays byte-identical (§5.2.1).
        journal
            .transition(ID_A, TxStatus::AwaitingSignature, 1, Evidence::FileExported)
            .unwrap();
        let later = export_for_handoff(&journal.get(ID_A).unwrap());
        assert_eq!(later.unsigned_bytes_hex, export.unsigned_bytes_hex);
        assert_eq!(later.draft_id, export.draft_id);
    }
}
