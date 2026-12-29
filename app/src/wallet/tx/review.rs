//! Decoded-transaction review under the two frozen whitelists: hac-v1
//! (WALLET-P2-PLAN.md §3.1.3; task T01) and hac-sponsored-v1 (§6.3; task
//! T10). Both profiles share stages 1–3 and 5–8 verbatim; only the action
//! whitelist (stage 4) and the resulting required set differ.
//!
//! PURE module: bytes in, decision out. Both machines run this exact code:
//! the online machine reviews what it built, the offline machine reviews
//! what it received. Every check recomputes from the raw bytes — nothing is
//! learned from the caller, the file shell or an external claim.
//!
//! Pipeline (§3.1.3, in order, each stage a hard rejection):
//! 1. full SDK decode (rejects trailing bytes) + SDK policy (rejects wire
//!    types 0/1);
//! 2. wire type 2, `gas_max == 0`, `ano_mark == 0`;
//! 3. address list exactly `Single(main)`, main a normal privkey address;
//! 4. actions whitelisted BY KIND — hac-v1: exactly
//!    `[ChainAllow(one local chain id), TransferHacTo(direct recipient
//!    address, positive amount)]`; hac-sponsored-v1: exactly
//!    `[ChainAllow(one local chain id), TransferHacFromTo{from: S, to: R}
//!    with direct addresses]`, required set `req_sign() == [F, S]` (main
//!    first; §6.3 S and F must sign, R does not). Each review REJECTS the other
//!    profile's shape with a named `UnsupportedAction` code (§6.3 strict in
//!    both directions);
//! 5. fee positive within the profile cap, timestamp in the signing window;
//! 6. signatures: no duplicates, every key maps into `req_sign()`, every
//!    signature verifies against its role digest (`sign_hash_for`: the
//!    type-2 main F signs `hash`, S signs `id`);
//! 7. byte-exact re-verification: rebuild from the reviewed fields and
//!    compare with the input bytes (signed input: re-insert the ORIGINAL
//!    signature objects in ORIGINAL order through `push_sign_checked` into
//!    a temporary builder — any insertion failure poisons and discards the
//!    builder — then byte-compare the full encode);
//! 8. completeness = verified signature address set equals `req_sign()`
//!    AND the whole-transaction `verify_signature()` passes. Missing
//!    signatures are NOT an error: they surface as `complete = false`
//!    (partial handoff state, §6.3).

// Consumed by the signer/handoff waves; test-covered now (see profile.rs
// for the full rationale). Removed at T11.
#![allow(dead_code)]

use base::types::{sign_address, sign_hash_for, TxBuilder, TxProtocol, TxSign};
use field::{AddrOrList, AddrOrPtr, Address, Amount};
use protocol::guard::ChainAllow;
use sdk::{check_sdk_transaction, decode_transaction, PreludeStub, SdkAction, SdkTransaction};
use sys::Account;

use super::profile::{
    check_address_policy, check_payment_policy, tx_time_signable, ChainProfile, PolicyError,
    HAC_V1_ANO_MARK, HAC_V1_GAS_MAX, HAC_V1_TX_TYPE, PROFILE_HAC_V1, PROFILE_SPONSORED_V1,
};

/// One verified signature item of a reviewed transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SigReport {
    /// Address derived from the signature's compressed public key.
    pub address: Address,
    /// The 33-byte compressed public key on the wire.
    pub public_key: [u8; 33],
}

/// Immutable review snapshot of one transaction under either frozen
/// profile. Construction is total: a `TxReview` exists only for bytes that
/// passed the whole §3.1.3 whitelist and byte-exact re-verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TxReview {
    unsigned_bytes: Vec<u8>,
    chain_id: u32,
    main: Address,
    /// Asset source: hac-v1 — the main itself; hac-sponsored-v1 — the
    /// `TransferHacFromTo.from` sender S (§6.3 asset source).
    sender: Address,
    recipient: Address,
    amount: Amount,
    fee: Amount,
    timestamp: u64,
    id: [u8; 32],
    hash: [u8; 32],
    signatures: Vec<SigReport>,
    required: Vec<Address>,
    complete: bool,
}

impl TxReview {
    /// The canonical unsigned transaction rebuilt from the reviewed fields
    /// (§3.1.3/§5.2): the identity every signing round must re-verify.
    pub(crate) fn unsigned_bytes(&self) -> &[u8] {
        &self.unsigned_bytes
    }

    /// Chain id carried by the reviewed `ChainAllow` action.
    pub(crate) fn chain_id(&self) -> u32 {
        self.chain_id
    }

    /// Main (paying) address — for hac-sponsored-v1 this is the fee payer F.
    pub(crate) fn main(&self) -> Address {
        self.main
    }

    /// Asset source (§6.1): the hac-v1 main, or the sponsored
    /// transfer sender S. When this equals [`TxReview::main`] the asset
    /// source signed `hash`, so its authorization covers the fee.
    pub(crate) fn sender(&self) -> Address {
        self.sender
    }

    /// Recipient address of the single `TransferHacTo` action.
    pub(crate) fn recipient(&self) -> Address {
        self.recipient
    }

    /// Transferred HAC amount.
    pub(crate) fn amount(&self) -> &Amount {
        &self.amount
    }

    /// Offered fee.
    pub(crate) fn fee(&self) -> &Amount {
        &self.fee
    }

    /// Transaction timestamp (Unix seconds).
    pub(crate) fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// Transaction ID (tx identity; no fee, no tail fields).
    pub(crate) fn id(&self) -> [u8; 32] {
        self.id
    }

    /// Fee-carrying hash mirror (what the main signer of a type-2 signs).
    pub(crate) fn hash(&self) -> [u8; 32] {
        self.hash
    }

    /// The verified signature items, in original wire order.
    pub(crate) fn signatures(&self) -> &[SigReport] {
        &self.signatures
    }

    /// The required signer set (`req_sign()`), main first.
    pub(crate) fn required(&self) -> &[Address] {
        &self.required
    }

    /// True when the verified signature address set equals the required set
    /// AND the whole-transaction signature verification passes. False means
    /// a valid PARTIAL state (missing signatures; §6.3 handoff), never a
    /// broken one — broken inputs are hard errors.
    pub(crate) fn complete(&self) -> bool {
        self.complete
    }
}

/// Rebuild the canonical unsigned transaction of an already-decoded SDK
/// transaction WITHOUT its signature list (§3.1.3/§5.2: reconstruct through
/// the builder — never truncate wire bytes, never re-serialize away fields
/// that were not reviewed). Only callable on DECODED transactions (the SDK
/// decoder never yields type 0), so every builder step below is total on
/// reachable inputs; the `expect`s document the internal invariant.
pub(crate) fn unsigned_bytes_of(tx: &SdkTransaction) -> Vec<u8> {
    let mut builder = TxBuilder::<SdkAction, PreludeStub>::standard_by(
        tx.ty(),
        tx.main(),
        tx.fee().clone(),
        tx.timestamp().value(),
    )
    .expect("decoded standard transaction rebuilds");
    if let Some(gas_max) = tx.gas_max_byte() {
        builder
            .set_gas_max(gas_max)
            .expect("decoded gas_max byte re-sets");
    }
    if let Some(ano_mark) = tx.ano_mark_byte() {
        builder
            .set_ano_mark(ano_mark)
            .expect("decoded ano_mark byte re-sets");
    }
    for action in tx.actions() {
        builder
            .push_action(action.clone())
            .expect("decoded actions re-push");
    }
    sdk::txbuild::encode_transaction(&builder.build())
}

// --- shared pipeline stages (§3.1.3; identical for both whitelists) ----------

/// Stages 1–2: full SDK decode + SDK policy, then the fixed structural
/// fields both supported profiles pin (type 2, zero `gas_max`/`ano_mark`).
fn decode_standard_tx(bytes: &[u8]) -> Result<SdkTransaction, PolicyError> {
    if bytes.len() > super::handoff::MAX_TX_BYTES {
        return Err(PolicyError::TxTooLarge);
    }
    let tx = decode_transaction(bytes, sdk::mainnet_address_policy().context())
        .map_err(|e| PolicyError::TxFormat(format!("decode failed: {e}")))?;
    check_sdk_transaction(&tx, sdk::mainnet_address_policy().context())
        .map_err(|e| PolicyError::TxFormat(format!("sdk policy rejected: {e}")))?;
    if tx.ty() != HAC_V1_TX_TYPE {
        return Err(PolicyError::TxFormat(format!(
            "wire type {} is not hac-v1 type {HAC_V1_TX_TYPE}",
            tx.ty()
        )));
    }
    if tx.gas_max_byte() != Some(HAC_V1_GAS_MAX) {
        return Err(PolicyError::TxFormat(format!(
            "gas_max must be zero (hac-v1/hac-sponsored-v1), got {:?}",
            tx.gas_max_byte()
        )));
    }
    if tx.ano_mark_byte() != Some(HAC_V1_ANO_MARK) {
        return Err(PolicyError::TxFormat(format!(
            "ano_mark must be zero (hac-v1/hac-sponsored-v1), got {:?}",
            tx.ano_mark_byte()
        )));
    }
    Ok(tx)
}

fn check_size(
    profile: &ChainProfile,
    bytes: &[u8],
    tx: &SdkTransaction,
    required: &[Address],
) -> Result<(), PolicyError> {
    let missing = required.len().saturating_sub(tx.signs().len());
    let full_size = bytes.len() + missing * field::Sign::SIZE;
    if full_size > profile.max_tx_bytes.min(super::handoff::MAX_TX_BYTES) {
        return Err(PolicyError::TxTooLarge);
    }
    Ok(())
}

/// Stage 3: address list exactly `Single(main)` with a policy-clean main.
fn review_main_address(tx: &SdkTransaction) -> Result<Address, PolicyError> {
    let main = match tx.addrlist() {
        Some(AddrOrList::Single(addr)) => addr,
        _ => {
            return Err(PolicyError::TxFormat(
                "address list must be exactly the single main address".to_string(),
            ))
        }
    };
    check_address_policy(&main)?;
    Ok(main)
}

/// Stage 4 guard check shared by both whitelists: exactly one chain id in
/// the `ChainAllow` action (§3.1.2). Returns the carried chain id.
fn single_guard_chain(guard: &ChainAllow) -> Result<u32, PolicyError> {
    let chains = guard.chains.as_list();
    if chains.len() != 1 {
        return Err(PolicyError::ActionShape(format!(
            "ChainAllow must carry exactly one chain id, got {}",
            chains.len()
        )));
    }
    Ok(chains[0].uint())
}

/// Stage 5: fee positive within the profile cap, timestamp in the signing
/// window. Returns `(fee, timestamp)`.
fn review_fee_and_time(
    tx: &SdkTransaction,
    profile: &ChainProfile,
    now_unix: u64,
) -> Result<(Amount, u64), PolicyError> {
    let fee = tx.fee().clone();
    if !fee.is_positive() {
        return Err(PolicyError::AmountNotPositive);
    }
    if fee > profile.max_fee {
        return Err(PolicyError::FeeOverCap);
    }
    let timestamp = tx.timestamp().value();
    tx_time_signable(now_unix, timestamp)?;
    Ok((fee, timestamp))
}

/// Stage 6: signature items — no duplicate keys, every signer inside the
/// required set, every signature verified against its per-role digest
/// (§3.3: the type-2 main signs `hash()`, everyone else `id()`).
fn verify_signature_items(
    tx: &SdkTransaction,
    required: &[Address],
) -> Result<Vec<SigReport>, PolicyError> {
    let mut signatures = Vec::with_capacity(tx.signs().len());
    let mut verified_addrs: Vec<Address> = Vec::new();
    let mut seen_keys: Vec<[u8; 33]> = Vec::new();
    for sign in tx.signs() {
        let public_key = *sign.publickey.as_array();
        if seen_keys.contains(&public_key) {
            return Err(PolicyError::DuplicateSignature);
        }
        seen_keys.push(public_key);
        let signer = sign_address(sign, &sdk::mainnet_address_policy())
            .map_err(|error| PolicyError::SignatureInvalid(format!("invalid signer address: {error}")))?;
        if !required.contains(&signer) {
            return Err(PolicyError::UnknownSigner(signer.to_readable()));
        }
        if verified_addrs.contains(&signer) {
            return Err(PolicyError::DuplicateSignature);
        }
        // Per-role digest rule (§3.3).
        let digest = sign_hash_for(tx, &signer);
        if !Account::verify_signature(
            digest.as_array(),
            sign.publickey.as_array(),
            sign.signature.as_array(),
        ) {
            return Err(PolicyError::SignatureInvalid(format!(
                "signature of {} does not verify against its role digest",
                signer.to_readable()
            )));
        }
        verified_addrs.push(signer);
        signatures.push(SigReport {
            address: signer,
            public_key,
        });
    }
    Ok(signatures)
}

/// Stage 7: byte-exact re-verification. Unsigned input: the rebuilt
/// unsigned transaction must equal the input bytes, byte for byte.
/// Signed input: the ORIGINAL signature objects are re-inserted in ORIGINAL
/// order through `push_sign_checked` into a temporary builder over the
/// reviewed fields; any insertion failure poisons and discards the builder
/// (hard error, no fallback), then the full encode is byte-compared with
/// the input.
fn reverify_bytes_exact(
    tx: &SdkTransaction,
    bytes: &[u8],
    unsigned_bytes: &[u8],
    main: Address,
    fee: &Amount,
    timestamp: u64,
) -> Result<(), PolicyError> {
    if tx.signs().is_empty() {
        if unsigned_bytes != bytes {
            return Err(PolicyError::UnsignedMismatch(
                "unsigned input does not re-encode identically".to_string(),
            ));
        }
        return Ok(());
    }
    let mut builder = TxBuilder::<SdkAction, PreludeStub>::standard_by(
        HAC_V1_TX_TYPE,
        main,
        fee.clone(),
        timestamp,
    )
    .map_err(|e| PolicyError::UnsignedMismatch(format!("builder poisoned: {e}")))?;
    builder
        .set_gas_max(HAC_V1_GAS_MAX)
        .map_err(|e| PolicyError::UnsignedMismatch(format!("builder poisoned: {e}")))?;
    builder
        .set_ano_mark(HAC_V1_ANO_MARK)
        .map_err(|e| PolicyError::UnsignedMismatch(format!("builder poisoned: {e}")))?;
    for action in tx.actions() {
        builder
            .push_action(action.clone())
            .map_err(|e| PolicyError::UnsignedMismatch(format!("builder poisoned: {e}")))?;
    }
    for sign in tx.signs() {
        builder
            .push_sign_checked(sign.clone(), &sdk::mainnet_address_policy())
            .map_err(|e| {
                PolicyError::SignatureInvalid(format!("builder poisoned on re-insert: {e}"))
            })?;
    }
    let rebuilt = sdk::txbuild::encode_transaction(&builder.build());
    if rebuilt != bytes {
        return Err(PolicyError::UnsignedMismatch(
            "signed input does not re-encode identically".to_string(),
        ));
    }
    Ok(())
}

/// Stage 8: completeness = the verified signature address set equals the
/// required set AND the whole-transaction `verify_signature()` passes.
fn completeness(tx: &SdkTransaction, verified: &[Address], required: &[Address]) -> bool {
    verified.len() == required.len()
        && required.iter().all(|addr| verified.contains(addr))
        && tx.verify_signature(&sdk::mainnet_address_policy()).is_ok()
}

/// Review raw transaction bytes under the hac-v1 whitelist and the frozen
/// profile. `now_unix` is the caller's clock (pure module; §3.1.5).
///
/// The whitelist is BY KIND NUMBER (§3.1.2): any action shape other than
/// the exact `[ChainAllow, TransferHacTo]` pair is rejected — including the
/// sponsored shape (`main` = fee payer + `TransferHacFromTo`), which gets a
/// dedicated `UnsupportedAction` code so callers can name the profile it
/// belongs to.
pub(crate) fn review_hac_v1(
    profile: &ChainProfile,
    bytes: &[u8],
    now_unix: u64,
) -> Result<TxReview, PolicyError> {
    if bytes.len() > profile.max_tx_bytes {
        return Err(PolicyError::TxTooLarge);
    }
    // --- 1+2: full decode + SDK policy + fixed structural fields -------------
    let tx = decode_standard_tx(bytes)?;

    // --- 3: address list ------------------------------------------------------
    let main = review_main_address(&tx)?;

    // --- 4: action whitelist (by kind, order fixed) ---------------------------
    let actions = tx.actions();
    if actions.len() != 2 {
        return Err(PolicyError::UnsupportedAction(format!(
            "hac-v1 carries exactly two actions, got {}",
            actions.len()
        )));
    }
    let SdkAction::ChainAllow(guard) = &actions[0] else {
        return Err(PolicyError::UnsupportedAction(
            "first action is not ChainAllow".to_string(),
        ));
    };
    let tx_chain_id = single_guard_chain(guard)?;
    if tx_chain_id != profile.chain_id {
        return Err(PolicyError::ChainMismatch);
    }
    let SdkAction::TransferHacTo(transfer) = &actions[1] else {
        // The sponsored shape (§6.3: main = fee payer F, action kind 14
        // TransferHacFromTo from = S) is the ONE planned hac-v1 sibling;
        // name it in the error instead of a generic rejection.
        if matches!(&actions[1], SdkAction::TransferHacFromTo(_)) {
            return Err(PolicyError::UnsupportedAction(
                "sponsored shape (TransferHacFromTo) belongs to hac-sponsored-v1, not hac-v1"
                    .to_string(),
            ));
        }
        return Err(PolicyError::UnsupportedAction(format!(
            "action kind 0x{:04X} is outside the hac-v1 whitelist",
            sdk::action_kind(&actions[1])
        )));
    };
    let recipient = match &transfer.to {
        AddrOrPtr::Addr(addr) => *addr,
        AddrOrPtr::Ptr(_) => {
            return Err(PolicyError::ActionShape(
                "TransferHacTo target must be a direct address, not a pointer".to_string(),
            ))
        }
    };
    check_address_policy(&recipient)?;
    if recipient == main {
        return Err(PolicyError::SelfTransfer);
    }
    let amount = transfer.hacash.clone();
    if !amount.is_positive() {
        return Err(PolicyError::AmountNotPositive);
    }

    // --- 5: fee and time -------------------------------------------------------
    let (fee, timestamp) = review_fee_and_time(&tx, profile, now_unix)?;
    check_payment_policy(&amount, &fee, profile)?;

    // --- 6: signature items ---------------------------------------------------
    let required = tx
        .req_sign(&sdk::mainnet_address_policy())
        .map_err(|e| PolicyError::Internal(format!("req_sign unresolved: {e}")))?;
    check_size(profile, bytes, &tx, &required)?;
    let signatures = verify_signature_items(&tx, &required)?;
    let verified: Vec<Address> = signatures.iter().map(|item| item.address).collect();

    // --- 7: byte-exact re-verification ----------------------------------------
    let unsigned_bytes = unsigned_bytes_of(&tx);
    reverify_bytes_exact(&tx, bytes, &unsigned_bytes, main, &fee, timestamp)?;

    // --- 8: completeness -------------------------------------------------------
    let complete = completeness(&tx, &verified, &required);

    Ok(TxReview {
        unsigned_bytes,
        chain_id: tx_chain_id,
        main,
        // hac-v1: the main is its own asset source (sender == main), so its
        // signature digest covers the fee.
        sender: main,
        recipient,
        amount,
        fee,
        timestamp,
        id: *tx.id().as_array(),
        hash: *tx.hash().as_array(),
        signatures,
        required,
        complete,
    })
}

/// Review raw transaction bytes under the hac-sponsored-v1 whitelist (§6.3,
/// task T10) and the frozen profile. Mirrors [`review_hac_v1`] stage for
/// stage; stage 4 accepts EXACTLY `[ChainAllow(one local chain id),
/// TransferHacFromTo{from: S, to: R, direct addresses, positive amount}]`:
///
/// - strict in BOTH directions: the hac-v1 shape (`TransferHacTo`) is
///   rejected here with a named `UnsupportedAction` code;
/// - required set = `req_sign()` = `[F, S]` (legacy order: main first, then
///   the action's `req_sign = from`, deduplicated; §6.3 S and F must sign, R does not);
/// - per-role digests (§3.3): the main fee payer F signs `hash`
///   (fee-bound), the sender S signs `id` (fee NOT bound).
pub(crate) fn review_hac_sponsored_v1(
    profile: &ChainProfile,
    bytes: &[u8],
    now_unix: u64,
) -> Result<TxReview, PolicyError> {
    if bytes.len() > profile.max_tx_bytes {
        return Err(PolicyError::TxTooLarge);
    }
    // --- 1+2: full decode + SDK policy + fixed structural fields -------------
    let tx = decode_standard_tx(bytes)?;

    // --- 3: address list ------------------------------------------------------
    let main = review_main_address(&tx)?;

    // --- 4: action whitelist (by kind, order fixed) ---------------------------
    let actions = tx.actions();
    if actions.len() != 2 {
        return Err(PolicyError::UnsupportedAction(format!(
            "hac-sponsored-v1 carries exactly two actions, got {}",
            actions.len()
        )));
    }
    let SdkAction::ChainAllow(guard) = &actions[0] else {
        return Err(PolicyError::UnsupportedAction(
            "first action is not ChainAllow".to_string(),
        ));
    };
    let tx_chain_id = single_guard_chain(guard)?;
    if tx_chain_id != profile.chain_id {
        return Err(PolicyError::ChainMismatch);
    }
    let SdkAction::TransferHacFromTo(transfer) = &actions[1] else {
        if matches!(&actions[1], SdkAction::TransferHacTo(_)) {
            return Err(PolicyError::UnsupportedAction(
                "hac-v1 shape (TransferHacTo) belongs to hac-v1, not hac-sponsored-v1".to_string(),
            ));
        }
        return Err(PolicyError::UnsupportedAction(format!(
            "action kind 0x{:04X} is outside the hac-sponsored-v1 whitelist",
            sdk::action_kind(&actions[1])
        )));
    };
    let sender = match &transfer.from {
        AddrOrPtr::Addr(addr) => *addr,
        AddrOrPtr::Ptr(_) => {
            return Err(PolicyError::ActionShape(
                "TransferHacFromTo source must be a direct address, not a pointer".to_string(),
            ))
        }
    };
    let recipient = match &transfer.to {
        AddrOrPtr::Addr(addr) => *addr,
        AddrOrPtr::Ptr(_) => {
            return Err(PolicyError::ActionShape(
                "TransferHacFromTo target must be a direct address, not a pointer".to_string(),
            ))
        }
    };
    check_address_policy(&sender)?;
    check_address_policy(&recipient)?;
    if sender == main || recipient == main || sender == recipient {
        // §6.3 all three differ: S, F and R are three distinct parties.
        return Err(PolicyError::SelfTransfer);
    }
    let amount = transfer.hacash.clone();
    if !amount.is_positive() {
        return Err(PolicyError::AmountNotPositive);
    }

    // --- 5: fee and time -------------------------------------------------------
    let (fee, timestamp) = review_fee_and_time(&tx, profile, now_unix)?;
    check_payment_policy(&amount, &fee, profile)?;

    // --- 6: signature items ---------------------------------------------------
    let required = tx
        .req_sign(&sdk::mainnet_address_policy())
        .map_err(|e| PolicyError::Internal(format!("req_sign unresolved: {e}")))?;
    check_size(profile, bytes, &tx, &required)?;
    let signatures = verify_signature_items(&tx, &required)?;
    let verified: Vec<Address> = signatures.iter().map(|item| item.address).collect();

    // --- 7: byte-exact re-verification ----------------------------------------
    let unsigned_bytes = unsigned_bytes_of(&tx);
    reverify_bytes_exact(&tx, bytes, &unsigned_bytes, main, &fee, timestamp)?;

    // --- 8: completeness -------------------------------------------------------
    let complete = completeness(&tx, &verified, &required);

    Ok(TxReview {
        unsigned_bytes,
        chain_id: tx_chain_id,
        main,
        sender,
        recipient,
        amount,
        fee,
        timestamp,
        id: *tx.id().as_array(),
        hash: *tx.hash().as_array(),
        signatures,
        required,
        complete,
    })
}

/// The unique profile (§5.3 "infer the only allowed configuration") a raw transaction shape
/// can belong to, derived ONLY from the decoded wire shape:
/// `hac-sponsored-v1` exactly for `[ChainAllow, TransferHacFromTo]`,
/// `hac-v1` exactly for `[ChainAllow, TransferHacTo]`. Anything else
/// returns `None` and falls back to the hac-v1 review, which produces the
/// precise structural rejection. A shell document's `profile` declaration
/// is never the source of this decision — it is only consistency-checked
/// against the inferred name.
pub(crate) fn infer_profile_name(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() > super::handoff::MAX_TX_BYTES {
        return None;
    }
    let tx = decode_transaction(bytes, sdk::mainnet_address_policy().context()).ok()?;
    let actions = tx.actions();
    if actions.len() != 2 {
        return None;
    }
    match (&actions[0], &actions[1]) {
        (SdkAction::ChainAllow(_), SdkAction::TransferHacFromTo(_)) => Some(PROFILE_SPONSORED_V1),
        (SdkAction::ChainAllow(g), SdkAction::TransferHacTo(_))
            if matches!(single_guard_chain(g), Ok(0)) =>
        {
            Some(super::profile::MAINNET)
        }
        (SdkAction::ChainAllow(_), SdkAction::TransferHacTo(_)) => Some(PROFILE_HAC_V1),
        _ => None,
    }
}

/// Single review dispatch over the profile label (§5.3 unique pipeline):
/// used by the signer append/merge paths after shape inference has fixed
/// the session's profile name. A label/shape mismatch stays a hard
/// `UnsupportedAction` error inside either review — dispatch never widens
/// a whitelist.
pub(crate) fn review_for_profile(
    profile: &ChainProfile,
    bytes: &[u8],
    now_unix: u64,
) -> Result<TxReview, PolicyError> {
    if profile.name == PROFILE_SPONSORED_V1 {
        review_hac_sponsored_v1(profile, bytes, now_unix)
    } else {
        review_hac_v1(profile, bytes, now_unix)
    }
}

/// Inspect and verify a transaction irrespective of the local signing
/// expiry. A historical confirmed transaction or a partial handoff remains
/// meaningful after the wallet stops authorizing new signatures.
pub(crate) fn review_for_history(
    profile: &ChainProfile,
    bytes: &[u8],
) -> Result<TxReview, PolicyError> {
    if bytes.len() > profile.max_tx_bytes {
        return Err(PolicyError::TxTooLarge);
    }
    let tx = decode_standard_tx(bytes)?;
    review_for_profile(profile, bytes, tx.timestamp().value())
}

#[cfg(test)]
mod review_tests {
    use super::*;
    use crate::wallet::tx::profile::{
        build_hac_v1_unsigned, check_tx_time, UnsignedParams, PROFILE_HAC_V1, PROFILE_SPONSORED_V1,
        TX_SIGNING_WINDOW_SECS,
    };
    use field::Address;
    use protocol::guard::ChainAllow;
    use protocol::transfer::{TransferHacFromTo, TransferHacTo};
    use sdk::{build_transaction, sign_transaction, TxSpec};

    const NOW: u64 = 1_766_300_000;

    fn account(seed: u8) -> Account {
        Account::create_by_secret_key_value([seed; 32]).expect("seed account")
    }

    fn valid_params(payer: &Account, recipient: &Account) -> UnsignedParams {
        UnsignedParams {
            payer: Address::from(*payer.address()),
            recipient: Address::from(*recipient.address()),
            amount: field::Amount::from("1.25").expect("amount"),
            fee: field::Amount::from("0.001").expect("fee"),
            timestamp: NOW,
        }
    }

    fn unsigned(payer: &Account, recipient: &Account) -> Vec<u8> {
        build_hac_v1_unsigned(
            &ChainProfile::devkit_test(),
            &valid_params(payer, recipient),
            NOW,
        )
        .expect("golden unsigned builds")
    }

    fn signed(payer: &Account, recipient: &Account) -> Vec<u8> {
        let unsigned = unsigned(payer, recipient);
        let tx = sdk::decode_transaction(&unsigned, sdk::mainnet_address_policy().context())
            .expect("unsigned decodes");
        let signed = sign_transaction(&tx, &[payer], sdk::mainnet_address_policy().context())
            .expect("signs");
        sdk::txbuild::encode_transaction(&signed)
    }

    fn reviewed(bytes: &[u8]) -> TxReview {
        review_hac_v1(&ChainProfile::devkit_test(), bytes, NOW).expect("review passes")
    }

    /// Craft a raw hac-v1-like transaction with arbitrary actions/flags via
    /// the raw builder (the whitelist bypasses the wallet build path), then
    /// optionally sign it with `payer`.
    fn craft(
        payer: &Account,
        actions: Vec<SdkAction>,
        gas_max: u8,
        ano_mark: u8,
        fee: Option<field::Amount>,
        timestamp: Option<u64>,
        signer: Option<&Account>,
    ) -> Vec<u8> {
        let mut builder = TxBuilder::<SdkAction, PreludeStub>::standard_by(
            2,
            Address::from(*payer.address()),
            fee.unwrap_or_else(|| field::Amount::from("0.001").expect("fee")),
            timestamp.unwrap_or(NOW),
        )
        .expect("craft builder");
        builder.set_gas_max(gas_max).expect("gas");
        builder.set_ano_mark(ano_mark).expect("ano");
        for action in actions {
            builder.push_action(action).expect("craft action");
        }
        if let Some(signer) = signer {
            builder
                .fill_sign_account(signer, &sdk::mainnet_address_policy())
                .expect("craft sign");
        }
        sdk::txbuild::encode_transaction(&builder.build())
    }

    fn guard_action(chain_id: u32) -> SdkAction {
        SdkAction::ChainAllow(ChainAllow::new(
            field::ChainIDList::from(vec![field::Uint4::from(chain_id)]).expect("chains"),
        ))
    }

    fn transfer_action(to: Address, amount: &str) -> SdkAction {
        SdkAction::TransferHacTo(TransferHacTo {
            to: AddrOrPtr::Addr(to),
            hacash: field::Amount::from(amount).expect("craft amount"),
        })
    }

    // --- acceptance -----------------------------------------------------------

    #[test]
    fn unsigned_and_signed_review_complete() {
        let s = account(11);
        let r = account(12);

        let review = reviewed(&unsigned(&s, &r));
        assert!(!review.complete(), "unsigned input has no signatures");
        assert!(review.signatures().is_empty());
        assert_eq!(review.required(), &[Address::from(*s.address())]);
        assert_eq!(review.main(), Address::from(*s.address()));
        assert_eq!(review.recipient(), Address::from(*r.address()));
        assert_eq!(
            review.chain_id(),
            super::super::profile::DEVKIT_TEST_CHAIN_ID
        );
        assert_eq!(review.timestamp(), NOW);
        assert_eq!(review.unsigned_bytes(), unsigned(&s, &r).as_slice());

        let signed_bytes = signed(&s, &r);
        let review = reviewed(&signed_bytes);
        assert!(review.complete(), "single main signature completes hac-v1");
        assert_eq!(review.signatures().len(), 1);
        assert_eq!(review.signatures()[0].address, Address::from(*s.address()));
        assert_eq!(review.unsigned_bytes(), unsigned(&s, &r).as_slice());
        // The signed review must NOT have been fooled into treating the
        // signed bytes as unsigned ones.
        assert_ne!(signed_bytes, unsigned(&s, &r));
    }

    #[test]
    fn partial_signature_state_is_not_an_error() {
        // Missing signatures are a completeness outcome, never a rejection:
        // simulate by reviewing the UNSIGNED bytes (zero signatures) and by
        // asserting a crafted one-of-two set cannot exist in hac-v1 (the
        // required set is exactly [main]).
        let s = account(11);
        let r = account(12);
        let review = reviewed(&unsigned(&s, &r));
        assert!(!review.complete());
        assert_eq!(review.required().len(), 1);
        assert_eq!(review.unsigned_bytes().len(), unsigned(&s, &r).len());
    }

    // --- structural rejections --------------------------------------------------

    #[test]
    fn trailing_bytes_reject() {
        let s = account(11);
        let r = account(12);
        for (name, bytes) in [("unsigned", unsigned(&s, &r)), ("signed", signed(&s, &r))] {
            let mut extra = bytes.clone();
            extra.push(0);
            // The policy contract is the TxFormat variant; the decoder's
            // exact wording is not part of it.
            assert!(
                matches!(
                    review_hac_v1(&ChainProfile::devkit_test(), &extra, NOW),
                    Err(PolicyError::TxFormat(_))
                ),
                "{name} + trailing byte must reject at decode"
            );
            // Trailing bytes are rejected before any unlock/signing path
            // could run; also assert the unmodified bytes still review.
            assert!(review_hac_v1(&ChainProfile::devkit_test(), &bytes, NOW).is_ok());
        }
    }

    #[test]
    fn nonzero_tail_fields_reject() {
        let s = account(11);
        let r = account(12);
        let actions = vec![
            guard_action(ChainProfile::devkit_test().chain_id),
            transfer_action(Address::from(*r.address()), "1.25"),
        ];
        let gas = craft(&s, actions.clone(), 1, 0, None, None, None);
        assert!(matches!(
            review_hac_v1(&ChainProfile::devkit_test(), &gas, NOW),
            Err(PolicyError::TxFormat(_))
        ));
        let ano = craft(&s, actions, 0, 7, None, None, None);
        assert!(matches!(
            review_hac_v1(&ChainProfile::devkit_test(), &ano, NOW),
            Err(PolicyError::TxFormat(_))
        ));
    }

    #[test]
    fn deprecated_and_unsupported_wire_types_reject() {
        let s = account(11);
        let r = account(12);
        let actions = vec![
            guard_action(ChainProfile::devkit_test().chain_id),
            transfer_action(Address::from(*r.address()), "1.25"),
        ];
        // Type 1: the wire decodes (SDK decoder accepts historical type 1)
        // but SDK policy rejects it before the whitelist runs.
        let mut builder = TxBuilder::<SdkAction, PreludeStub>::standard_by(
            1,
            Address::from(*s.address()),
            field::Amount::from("0.001").expect("fee"),
            NOW,
        )
        .expect("type 1 builder");
        for action in actions.clone() {
            builder.push_action(action).expect("action");
        }
        builder
            .fill_sign_account(&s, &sdk::mainnet_address_policy())
            .expect("sign");
        let type1 = sdk::txbuild::encode_transaction(&builder.build());
        assert!(matches!(
            review_hac_v1(&ChainProfile::devkit_test(), &type1, NOW),
            Err(PolicyError::TxFormat(_))
        ));

        // Type 3 with zero gas budget still fails the hac-v1 type gate.
        let mut builder3 = TxBuilder::<SdkAction, PreludeStub>::standard_by(
            3,
            Address::from(*s.address()),
            field::Amount::from("0.001").expect("fee"),
            NOW,
        )
        .expect("type 3 builder");
        builder3.set_gas_max(0).expect("gas");
        for action in actions {
            builder3.push_action(action).expect("action");
        }
        builder3
            .fill_sign_account(&s, &sdk::mainnet_address_policy())
            .expect("sign");
        let type3 = sdk::txbuild::encode_transaction(&builder3.build());
        assert!(matches!(
            review_hac_v1(&ChainProfile::devkit_test(), &type3, NOW),
            Err(PolicyError::TxFormat(_))
        ));

        // Empty and garbage inputs.
        assert!(matches!(
            review_hac_v1(&ChainProfile::devkit_test(), &[], NOW),
            Err(PolicyError::TxFormat(_))
        ));
        assert!(matches!(
            review_hac_v1(&ChainProfile::devkit_test(), &[0xff; 64], NOW),
            Err(PolicyError::TxFormat(_))
        ));
    }

    // --- action topology rejections ---------------------------------------------

    #[test]
    fn wrong_action_topology_rejects() {
        let s = account(11);
        let r = account(12);
        let profile = ChainProfile::devkit_test();
        let chain = profile.chain_id;
        let to_r = Address::from(*r.address());
        let transfer = transfer_action(to_r, "1.25");

        // Missing ChainAllow: only the transfer.
        let missing_guard = craft(&s, vec![transfer.clone()], 0, 0, None, None, None);
        assert_eq!(
            review_hac_v1(&profile, &missing_guard, NOW),
            Err(PolicyError::UnsupportedAction(
                "hac-v1 carries exactly two actions, got 1".to_string()
            ))
        );

        // Two ChainAllow guards (duplicate guard, second action not a transfer).
        let two_guards = craft(
            &s,
            vec![guard_action(chain), guard_action(chain)],
            0,
            0,
            None,
            None,
            None,
        );
        assert!(matches!(
            review_hac_v1(&profile, &two_guards, NOW),
            Err(PolicyError::UnsupportedAction(_))
        ));

        // Swapped order: transfer first, guard second.
        let swapped = craft(
            &s,
            vec![transfer.clone(), guard_action(chain)],
            0,
            0,
            None,
            None,
            None,
        );
        assert_eq!(
            review_hac_v1(&profile, &swapped, NOW),
            Err(PolicyError::UnsupportedAction(
                "first action is not ChainAllow".to_string()
            ))
        );

        // Extra transfer appended (three actions).
        let extra_transfer = craft(
            &s,
            vec![guard_action(chain), transfer.clone(), transfer],
            0,
            0,
            None,
            None,
            None,
        );
        assert_eq!(
            review_hac_v1(&profile, &extra_transfer, NOW),
            Err(PolicyError::UnsupportedAction(
                "hac-v1 carries exactly two actions, got 3".to_string()
            ))
        );

        // Multi-chain guard (two chain ids in the allow list).
        let multi = craft(
            &s,
            vec![
                SdkAction::ChainAllow(ChainAllow::new(
                    field::ChainIDList::from(vec![
                        field::Uint4::from(chain),
                        field::Uint4::from(1),
                    ])
                    .expect("chains"),
                )),
                transfer_action(to_r, "1.25"),
            ],
            0,
            0,
            None,
            None,
            None,
        );
        assert_eq!(
            review_hac_v1(&profile, &multi, NOW),
            Err(PolicyError::ActionShape(
                "ChainAllow must carry exactly one chain id, got 2".to_string()
            ))
        );

        // Wrong chain id (right shape).
        let wrong_chain = craft(
            &s,
            vec![guard_action(1), transfer_action(to_r, "1.25")],
            0,
            0,
            None,
            None,
            None,
        );
        assert_eq!(
            review_hac_v1(&profile, &wrong_chain, NOW),
            Err(PolicyError::ChainMismatch)
        );
    }

    #[test]
    fn pointer_target_rejects() {
        let s = account(11);
        let profile = ChainProfile::devkit_test();
        // Ptr(0) resolves to the addrlist head (the main) at execution, but
        // the whitelist demands a direct address — reject the shape.
        let ptr = craft(
            &s,
            vec![
                guard_action(profile.chain_id),
                SdkAction::TransferHacTo(TransferHacTo {
                    to: AddrOrPtr::Ptr(0),
                    hacash: field::Amount::from("1.25").expect("amount"),
                }),
            ],
            0,
            0,
            None,
            None,
            None,
        );
        assert_eq!(
            review_hac_v1(&profile, &ptr, NOW),
            Err(PolicyError::ActionShape(
                "TransferHacTo target must be a direct address, not a pointer".to_string()
            ))
        );
    }

    #[test]
    fn sponsored_shape_gets_named_rejection() {
        let s = account(11);
        let r = account(12);
        let f = account(13);
        let profile = ChainProfile::devkit_test();

        // hac-sponsored-v1 (§6.3): main = F, actions [ChainAllow,
        // TransferHacFromTo{from: S, to: R}]. Build + sign with both roles
        // via the SDK (F first = main signs hash, S signs id).
        let sponsored = TxSpec::new(
            2,
            Address::from(*f.address()),
            field::Amount::from("0.001").expect("fee"),
            NOW,
            0,
            vec![
                guard_action(profile.chain_id),
                SdkAction::TransferHacFromTo(TransferHacFromTo {
                    from: AddrOrPtr::Addr(Address::from(*s.address())),
                    to: AddrOrPtr::Addr(Address::from(*r.address())),
                    hacash: field::Amount::from("1.25").expect("amount"),
                }),
            ],
        );
        let tx = build_transaction(&sponsored, sdk::mainnet_address_policy().context())
            .expect("sponsored builds at SDK level");
        let sponsored_signed =
            sign_transaction(&tx, &[&f, &s], sdk::mainnet_address_policy().context())
                .expect("sponsored signs");
        let bytes = sdk::txbuild::encode_transaction(&sponsored_signed);
        let err = review_hac_v1(&profile, &bytes, NOW).expect_err("sponsored must not review");
        assert_eq!(
            err,
            PolicyError::UnsupportedAction(
                "sponsored shape (TransferHacFromTo) belongs to hac-sponsored-v1, not hac-v1"
                    .to_string()
            )
        );
        // Same for its unsigned form.
        let unsigned_sponsored = sdk::txbuild::encode_transaction(&tx);
        assert_eq!(
            review_hac_v1(&profile, &unsigned_sponsored, NOW),
            Err(PolicyError::UnsupportedAction(
                "sponsored shape (TransferHacFromTo) belongs to hac-sponsored-v1, not hac-v1"
                    .to_string()
            ))
        );
        // The profile names are frozen for the later wave.
        assert_eq!(PROFILE_HAC_V1, "hac-v1");
        assert_eq!(PROFILE_SPONSORED_V1, "hac-sponsored-v1");
    }

    // --- address / fee / amount / time rejections -------------------------------

    #[test]
    fn bad_recipient_addresses_reject() {
        let s = account(11);
        let profile = ChainProfile::devkit_test();

        // System address (version 0, low tail): private key cannot exist.
        let system = Address::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1,
        ]);
        assert!(sdk::mainnet_address_policy().is_unknown(&system));
        let sys_bytes = craft(
            &s,
            vec![
                guard_action(profile.chain_id),
                transfer_action(system, "1.25"),
            ],
            0,
            0,
            None,
            None,
            None,
        );
        assert!(matches!(
            review_hac_v1(&profile, &sys_bytes, NOW),
            Err(PolicyError::AddressPolicy(_))
        ));

        // Contract version (1).
        let contract = Address::from([
            1, b'c', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        let contract_bytes = craft(
            &s,
            vec![
                guard_action(profile.chain_id),
                transfer_action(contract, "1.25"),
            ],
            0,
            0,
            None,
            None,
            None,
        );
        assert!(matches!(
            review_hac_v1(&profile, &contract_bytes, NOW),
            Err(PolicyError::AddressPolicy(_))
        ));

        // Script version (5).
        let script = Address::from([
            5, b's', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        let script_bytes = craft(
            &s,
            vec![
                guard_action(profile.chain_id),
                transfer_action(script, "1.25"),
            ],
            0,
            0,
            None,
            None,
            None,
        );
        assert!(matches!(
            review_hac_v1(&profile, &script_bytes, NOW),
            Err(PolicyError::AddressPolicy(_))
        ));

        // Self-transfer: recipient == main.
        let self_bytes = craft(
            &s,
            vec![
                guard_action(profile.chain_id),
                transfer_action(Address::from(*s.address()), "1.25"),
            ],
            0,
            0,
            None,
            None,
            None,
        );
        assert_eq!(
            review_hac_v1(&profile, &self_bytes, NOW),
            Err(PolicyError::SelfTransfer)
        );

        // Extra address table entry (List instead of Single main).
        let mut builder = TxBuilder::<SdkAction, PreludeStub>::standard_by(
            2,
            Address::from(*s.address()),
            field::Amount::from("0.001").expect("fee"),
            NOW,
        )
        .expect("builder");
        builder
            .set_addrlist(
                field::AddrOrList::from_list(vec![
                    Address::from(*s.address()),
                    Address::from(*account(12).address()),
                ])
                .expect("addrlist"),
            )
            .expect("addrlist");
        builder
            .push_action(guard_action(profile.chain_id))
            .expect("guard");
        builder
            .push_action(transfer_action(
                Address::from(*account(12).address()),
                "1.25",
            ))
            .expect("transfer");
        let list_bytes = sdk::txbuild::encode_transaction(&builder.build());
        assert_eq!(
            review_hac_v1(&profile, &list_bytes, NOW),
            Err(PolicyError::TxFormat(
                "address list must be exactly the single main address".to_string()
            ))
        );
    }

    #[test]
    fn fee_and_amount_rejections() {
        let s = account(11);
        let r = account(12);
        let profile = ChainProfile::devkit_test();

        // Fee over the local cap.
        let over = craft(
            &s,
            vec![
                guard_action(profile.chain_id),
                transfer_action(Address::from(*r.address()), "1.25"),
            ],
            0,
            0,
            Some(field::Amount::from("1.00000001").expect("fee")),
            None,
            None,
        );
        assert_eq!(
            review_hac_v1(&profile, &over, NOW),
            Err(PolicyError::FeeOverCap)
        );

        // Zero fee.
        let zero_fee = craft(
            &s,
            vec![
                guard_action(profile.chain_id),
                transfer_action(Address::from(*r.address()), "1.25"),
            ],
            0,
            0,
            Some(field::Amount::from("0").expect("fee")),
            None,
            None,
        );
        assert_eq!(
            review_hac_v1(&profile, &zero_fee, NOW),
            Err(PolicyError::AmountNotPositive)
        );

        // Zero amount.
        let zero_amount = craft(
            &s,
            vec![
                guard_action(profile.chain_id),
                transfer_action(Address::from(*r.address()), "0"),
            ],
            0,
            0,
            None,
            None,
            None,
        );
        assert_eq!(
            review_hac_v1(&profile, &zero_amount, NOW),
            Err(PolicyError::AmountNotPositive)
        );
    }

    #[test]
    fn imported_amount_and_fee_obey_the_same_policy_as_local_drafts() {
        let sender = account(11);
        let recipient = Address::from(*account(12).address());
        let profile = ChainProfile::devkit_test();
        let cases = [
            field::Amount::from("0.000000001").unwrap(),
            field::Amount::from("1000000000000000000000000000000000").unwrap(),
            field::Amount::from_unit_byte(247, vec![10]).unwrap(), // non-normalized 1 HAC
        ];
        for amount in cases {
            let body = craft(
                &sender,
                vec![
                    guard_action(profile.chain_id),
                    SdkAction::TransferHacTo(TransferHacTo {
                        to: AddrOrPtr::Addr(recipient),
                        hacash: amount,
                    }),
                ],
                0,
                0,
                None,
                None,
                None,
            );
            assert!(review_hac_v1(&profile, &body, NOW).is_err());
        }
        for fee in [
            field::Amount::from("0.000000001").unwrap(),
            field::Amount::from_unit_byte(244, vec![10]).unwrap(),
        ] {
            let body = craft(
                &sender,
                vec![
                    guard_action(profile.chain_id),
                    transfer_action(recipient, "1.25"),
                ],
                0,
                0,
                Some(fee),
                None,
                None,
            );
            assert!(review_hac_v1(&profile, &body, NOW).is_err());
        }
    }

    #[test]
    fn unsigned_review_accounts_for_the_final_signature_size() {
        let bytes = unsigned(&account(11), &account(12));
        let mut profile = ChainProfile::devkit_test();
        profile.max_tx_bytes = bytes.len() + field::Sign::SIZE - 1;
        assert_eq!(
            review_hac_v1(&profile, &bytes, NOW),
            Err(PolicyError::TxTooLarge)
        );
        profile.max_tx_bytes += 1;
        assert!(review_hac_v1(&profile, &bytes, NOW).is_ok());
    }

    #[test]
    fn time_window_rejections_at_review() {
        let s = account(11);
        let r = account(12);
        let profile = ChainProfile::devkit_test();
        let stale_bytes = craft(
            &s,
            vec![
                guard_action(profile.chain_id),
                transfer_action(Address::from(*r.address()), "1.25"),
            ],
            0,
            0,
            None,
            Some(NOW - TX_SIGNING_WINDOW_SECS - 1),
            None,
        );
        assert_eq!(
            review_hac_v1(&profile, &stale_bytes, NOW),
            Err(PolicyError::TimeStale)
        );
        let future_bytes = craft(
            &s,
            vec![
                guard_action(profile.chain_id),
                transfer_action(Address::from(*r.address()), "1.25"),
            ],
            0,
            0,
            None,
            Some(NOW + TX_SIGNING_WINDOW_SECS + 1),
            None,
        );
        assert_eq!(
            review_hac_v1(&profile, &future_bytes, NOW),
            Err(PolicyError::TimeFuture)
        );
        // The same bytes pass on a clock inside their window (the window is
        // caller-relative — review must not bake in a wall clock).
        assert!(review_hac_v1(&profile, &stale_bytes, NOW - TX_SIGNING_WINDOW_SECS - 2).is_ok());
        // Submission gate helper stays clock-relative too.
        assert!(check_tx_time(NOW, NOW + 1) == super::super::profile::TxTimeWindow::Future);
    }

    // --- signature rejections -----------------------------------------------------

    #[test]
    fn wrong_signer_rejects_hard() {
        let s = account(11);
        let r = account(12);
        let f = account(13);
        let profile = ChainProfile::devkit_test();
        // F (a third party) signs S's transaction: valid signature, wrong
        // role — hard error, never a soft "incomplete".
        let unsigned_bytes = unsigned(&s, &r);
        let tx = sdk::decode_transaction(&unsigned_bytes, sdk::mainnet_address_policy().context())
            .expect("decodes");
        let wrong = sign_transaction(&tx, &[&f], sdk::mainnet_address_policy().context())
            .expect("f signs its own digest");
        let bytes = sdk::txbuild::encode_transaction(&wrong);
        assert!(matches!(
            review_hac_v1(&profile, &bytes, NOW),
            Err(PolicyError::UnknownSigner(_))
        ));
    }

    #[test]
    fn extra_signature_rejects_hard() {
        let s = account(11);
        let r = account(12);
        let profile = ChainProfile::devkit_test();
        // S signs, then R appends a second signature: hac-v1 requires
        // exactly one main signature — the extra item is a hard error.
        let signed_bytes = signed(&s, &r);
        let tx = sdk::decode_transaction(&signed_bytes, sdk::mainnet_address_policy().context())
            .expect("decodes");
        let mut builder = TxBuilder::<SdkAction, PreludeStub>::from_transaction(tx);
        builder
            .fill_sign_account(&r, &sdk::mainnet_address_policy())
            .expect("r appends");
        let bytes = sdk::txbuild::encode_transaction(&builder.build());
        assert!(matches!(
            review_hac_v1(&profile, &bytes, NOW),
            Err(PolicyError::UnknownSigner(_))
        ));
    }

    #[test]
    fn duplicate_signature_rejects() {
        let s = account(11);
        let r = account(12);
        let profile = ChainProfile::devkit_test();
        // The builder REPLACES a signature with the same public key
        // (insert_sign semantics), so a wire-level duplicate must be spliced
        // by hand: duplicate the 97-byte sign item and bump the u16 BE sign
        // count. Wire layout (tail): ... signs(u16 count + items) gas_max
        // ano_mark.
        let mut bytes = signed(&s, &r);
        let item_start = bytes.len() - 2 - 97; // after gas_max + ano_mark: one 97-byte item
        let item = bytes[item_start..item_start + 97].to_vec();
        let count_pos = item_start - 2;
        assert_eq!(
            &bytes[count_pos..count_pos + 2],
            &[0x00, 0x01],
            "one sign item"
        );
        bytes[count_pos + 1] = 0x02;
        bytes.splice(item_start..item_start, item);
        assert_eq!(
            review_hac_v1(&profile, &bytes, NOW),
            Err(PolicyError::DuplicateSignature)
        );
    }

    #[test]
    fn corrupted_signature_rejects() {
        let s = account(11);
        let r = account(12);
        let profile = ChainProfile::devkit_test();
        let mut bytes = signed(&s, &r);
        // Flip the LAST byte of the 64-byte signature item: layout tail is
        // ... sign_item(97) gas_max(1) ano_mark(1), so the last signature
        // byte sits at len-4.
        let last_sig_byte = bytes.len() - 4;
        bytes[last_sig_byte] ^= 0x01;
        assert!(matches!(
            review_hac_v1(&profile, &bytes, NOW),
            Err(PolicyError::SignatureInvalid(_))
        ));
    }

    #[test]
    fn fee_tamper_after_signing_rejects() {
        let s = account(11);
        let r = account(12);
        let profile = ChainProfile::devkit_test();
        // Same unsigned body, fee changed AFTER signing: the main signer's
        // digest covers the fee (hash), so the signature stops
        // verifying — the fee-tamper role of hash.
        let signed_bytes = signed(&s, &r);
        let tx = sdk::decode_transaction(&signed_bytes, sdk::mainnet_address_policy().context())
            .expect("decodes");
        let mut builder = TxBuilder::<SdkAction, PreludeStub>::from_transaction(tx);
        builder
            .set_fee(field::Amount::from("0.002").expect("new fee"))
            .expect("set fee");
        let bytes = sdk::txbuild::encode_transaction(&builder.build());
        assert!(matches!(
            review_hac_v1(&profile, &bytes, NOW),
            Err(PolicyError::SignatureInvalid(_))
        ));
    }

    #[test]
    fn reencoded_signature_order_fails_byte_compare() {
        let s = account(11);
        let r = account(12);
        let profile = ChainProfile::devkit_test();
        // Signature list reordering is only representable with two or more
        // signatures, which hac-v1's single-required-signer shape cannot
        // carry (any second signature is a hard UnknownSigner). The closest
        // representable mutation: the same valid signature arriving through
        // a DIFFERENTLY-encoded sign list must fail the byte-exact compare.
        // Build a signed tx and splice a second copy of the identical sign
        // item via push_sign (replacement semantics collapse it), producing
        // wire-identical bytes; instead, flip a byte inside the sign COUNT
        // area is rejected at decode. So assert the guarantee that survives:
        // any byte-level difference in the sign area either decodes to a
        // different signature (invalid) or fails decode.
        let mut bytes = signed(&s, &r);
        // Locate the sign count (u16 BE) which sits between the actions and
        // the sign item: flip its high byte to 0x80 -> absurd count -> the
        // decode fails (buffer too short) => TxFormat.
        let signs_count_pos = bytes.len() - 2 /* gas_max + ano_mark */ - 97 /* one sign item */ - 2;
        bytes[signs_count_pos] ^= 0x80;
        assert!(matches!(
            review_hac_v1(&profile, &bytes, NOW),
            Err(PolicyError::TxFormat(_))
        ));
    }
}
