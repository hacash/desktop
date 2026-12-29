//! Frozen chain profiles and the hac-v1 policy engine (WALLET-P2-PLAN.md
//! §3.1/§3.2; task T01).
//!
//! This module is PURE: no Tauri, no filesystem, no clock (`now_unix` is
//! always a parameter), no randomness. The same code runs on the online
//! machine (draft build) and the offline machine (independent review), so
//! every decision here is recomputed from raw bytes and explicit inputs.
//!
//! Contents:
//! - [`ChainProfile`]: the non-file-overridable local chain configuration
//!   (§3.1) with the frozen devkit test-chain identity;
//! - [`PolicyError`]: every policy rejection with a stable machine code;
//! - §3.2 decimal amount parsing/display and balance policy;
//! - §3.1.5 transaction time-window policy;
//! - [`build_hac_v1_unsigned`]: the full §3.1 hac-v1 whitelist build path;
//! - [`build_hac_sponsored_unsigned`]: the §6.3 hac-sponsored-v1 whitelist
//!   build path (S transfers, F pays the fee, R receives) and the P2b
//!   per-account balance policy.

// The consuming pipeline modules (draft/handoff/journal/signer/submit) land
// in later waves; until then this entire engine is exercised only by the
// T01 test suite, so the bin target sees it as dead code. The allow mirrors
// the scaffold's treatment of `wallet::Error` and is removed once the whole
// pipeline lands (T11). Every item is test-covered NOW.
#![allow(dead_code)]

use std::fmt;

use field::{AddrOrPtr, Address, Amount, ChainIDList, Encode, Timestamp, Uint4};
use protocol::guard::ChainAllow;
use protocol::transfer::{TransferHacFromTo, TransferHacTo};
use sdk::{build_transaction, decode_transaction, SdkAction, TxSpec};

/// Opt-in, single-signer HAC profile for the pinned mainnet.
pub(crate) const MAINNET: &str = "hac-mainnet-v1";
/// Candidate builds still require deliberate selection on each machine.
pub(crate) fn mainnet_enabled() -> bool {
    cfg!(feature = "mainnet-candidate")
        && std::env::args_os().any(|arg| arg == "--mainnet-payments")
}
pub(crate) const PROFILE_HAC_V1: &str = "hac-v1";

/// Frozen name of the P2b sponsored transaction profile (§6.3): S transfers,
/// F pays the fee, R receives; required set {F, S}; R never signs.
pub(crate) const PROFILE_SPONSORED_V1: &str = "hac-sponsored-v1";

/// Wire type of every transaction this policy accepts or builds (§3.1.1).
pub(crate) const HAC_V1_TX_TYPE: u8 = 2;

/// Signing/submission policy window around the local clock (§3.1.5): beyond
/// 24 hours in either direction the wallet stops creating NEW signatures.
pub(crate) const TX_SIGNING_WINDOW_SECS: u64 = 24 * 60 * 60;

/// Wire type-2 transactions never carry gas: `gas_max` and `ano_mark` are
/// fixed zero (§3.1.3) and are NOT covered by any signature digest, so they
/// are checked structurally on review instead of trusting hashes.
pub(crate) const HAC_V1_GAS_MAX: u8 = 0;
pub(crate) const HAC_V1_ANO_MARK: u8 = 0;

// --- frozen devkit test-chain identity --------------------------------------

/// Chain id of the canonical DevKit chain (`0x0000DE00`), asserted against the live assembly in the fixture tests.
pub(crate) const DEVKIT_TEST_CHAIN_ID: u32 = 56_832;

/// Genesis hash of the canonical DevKit assembly, frozen after the fixture
/// test verified that two fresh assemblies derive the identical hash (and
/// that adding genesis fixture rows does not move it: the genesis BLOCK is
/// built from compile-time constants only, fixture rows are state rows).
/// Re-derived on every run by `devkit_identity_is_frozen` in
/// `profile_vectors.rs`; see docs/status/a1-probe.md for the derivation.
pub(crate) const DEVKIT_TEST_GENESIS_HASH: [u8; 32] = [
    0x92, 0xef, 0xfd, 0x82, 0x27, 0x56, 0xc0, 0x5c, 0x87, 0x1b, 0xb6, 0x88, 0x19, 0xf9, 0x8a, 0x72,
    0x9b, 0x07, 0x88, 0x62, 0xee, 0x50, 0xfb, 0xe9, 0xce, 0x98, 0xb0, 0x3f, 0xf4, 0xdf, 0xa2, 0xeb,
];

/// Trusted-network declaration of the devkit test chain. The shell may use
/// it for consistency checks only; it never substitutes for the chain id +
/// genesis identity above (§3.1).
pub(crate) const DEVKIT_TEST_NETWORK: &str = "devkit";

/// Local absolute fee cap for the frozen test profile: 1.0 HAC (1e8 zhu).
/// Rationale (recorded in docs/status/a1-probe.md): the devkit chain's own
/// fee floor is far below one cent, so any legitimate test transfer stays
/// orders of magnitude under 1 HAC of fees; the cap exists to stop
/// fat-finger signing, not to mirror a chain limit. Files can never raise
/// it (§3.2).
pub(crate) const DEVKIT_TEST_MAX_FEE: &str = "1";

/// Local transaction byte cap, taken from the devkit ParamTable
/// (`protocol.params.max_tx_size = 4096`; ≤ the 16 KiB file contract limit).
pub(crate) const DEVKIT_TEST_MAX_TX_BYTES: usize = 4096;

/// Policy version of the frozen profile (§3.1 transaction policy version).
pub(crate) const HAC_V1_POLICY_VERSION: u32 = 1;

/// Maximum characters accepted for a decimal amount form field (§3.2
/// "overlong" guard). 64 digits reaches far past the u128 zhu overflow
/// bound, so nothing legitimate is rejected.
const AMOUNT_MAX_CHARS: usize = 64;

/// Maximum decimal places accepted by the P2 form policy: 8 (zhu scale).
const AMOUNT_MAX_DECIMALS: usize = 8;

// --- frozen profile ----------------------------------------------------------

/// The non-file-overridable local chain configuration (§3.1): policy
/// version, chain id, 32-byte genesis hash, absolute fee cap, trusted
/// network name and byte cap. A machine holds one profile per known chain;
/// handoff files and node answers can only be CHECKED against it, never
/// extend it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChainProfile {
    /// Local configuration name (`hac-v1` for the frozen P2a profile).
    pub name: &'static str,
    /// Chain id the transaction's `ChainAllow` action must carry.
    pub chain_id: u32,
    /// 32-byte genesis hash of the configured chain. NOTE (§3.1.4):
    /// `ChainAllow` signs the chain id only — the genesis hash is a LOCAL
    /// replay guard, never part of the transaction or its signatures.
    pub genesis_hash: [u8; 32],
    /// Local transaction policy version.
    pub policy_version: u32,
    /// Absolute local fee cap; exceeding it never signs (§3.2).
    pub max_fee: Amount,
    /// Trusted-network declaration (consistency checks only).
    pub trusted_network: &'static str,
    /// Local encoded-transaction byte cap.
    pub max_tx_bytes: usize,
}

impl ChainProfile {
    /// The frozen devkit test-chain profile (§3.1: test-chain identity is
    /// derived from the real assembly and preloaded identically on both
    /// test machines; it is never learned from the first imported
    /// transaction).
    pub(crate) fn mainnet() -> Self {
        Self {
            name: MAINNET,
            policy_version: HAC_V1_POLICY_VERSION,
            chain_id: crate::next_read::MAINNET_CHAIN_ID,
            genesis_hash: crate::next_read::GENESIS_HASH,
            trusted_network: "Hacash MAINNET",
            max_tx_bytes: 4096,
            max_fee: Amount::mei(1),
        }
    }
    pub(crate) fn devkit_test() -> Self {
        ChainProfile {
            name: PROFILE_HAC_V1,
            chain_id: DEVKIT_TEST_CHAIN_ID,
            genesis_hash: DEVKIT_TEST_GENESIS_HASH,
            policy_version: HAC_V1_POLICY_VERSION,
            max_fee: Amount::from(DEVKIT_TEST_MAX_FEE).expect("frozen max fee constant parses"),
            trusted_network: DEVKIT_TEST_NETWORK,
            max_tx_bytes: DEVKIT_TEST_MAX_TX_BYTES,
        }
    }

    /// The same frozen chain identity under the P2b sponsored profile name
    /// (§6.3): chain id, genesis hash, fee cap and byte cap are properties
    /// of the CHAIN and are shared verbatim; only the transaction-policy
    /// label changes. Both machines derive the same name from the wire
    /// shape, so review fingerprints agree across the handoff.
    pub(crate) fn devkit_test_sponsored() -> Self {
        Self::devkit_test().with_profile_name(PROFILE_SPONSORED_V1)
    }

    /// Relabel this profile with one of the two known transaction-policy
    /// names (§5.1 field table). The name selects the whitelist that reviews
    /// a transaction; it never relaxes any chain limit (§3.2: files and
    /// labels cannot raise a cap).
    pub(crate) fn with_profile_name(&self, name: &'static str) -> Self {
        debug_assert!(
            name == PROFILE_HAC_V1 || name == PROFILE_SPONSORED_V1 || name == MAINNET,
            "profile label must be a known name"
        );
        let mut relabelled = self.clone();
        relabelled.name = name;
        relabelled
    }
}

// --- policy error ------------------------------------------------------------

/// Every rejection this policy layer can produce. `code()` strings are
/// stable machine-facing codes (mapped 1:1 onto the wallet `Error` enum by
/// the IPC layer); `Display` strings are human-facing English details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PolicyError {
    /// Decimal input is not a canonical unsigned HAC amount (§3.2).
    AmountFormat(String),
    /// Decimal input parses but exceeds the zhu-u128 wire/store range.
    AmountOverflow,
    /// Decimal input (or built amount/fee) is zero or negative.
    AmountNotPositive,
    /// Fee exceeds the profile's absolute local cap (§3.2).
    FeeOverCap,
    /// Encoded transaction exceeds the profile byte cap.
    TxTooLarge,
    /// Timestamp beyond the wire u40 range (`TxBuilder::set_timestamp`
    /// silently truncates; this policy range-checks BEFORE building).
    TimestampRange,
    /// Timestamp more than 24h ahead of the local clock: no new signing
    /// (§3.1.5; an offline slow clock should be hinted).
    TimeFuture,
    /// Timestamp more than 24h behind the local clock: no new signing,
    /// prompt a rebuild (§3.1.5).
    TimeStale,
    /// Transaction chain id does not equal the local profile's (§3.1.4).
    ChainMismatch,
    /// An address violates the normal-privkey rule (system address,
    /// contract/script version, unsupported version).
    AddressPolicy(String),
    /// Payer and recipient are the same address (§3.1.1: no self-transfer).
    SelfTransfer,
    /// Action topology violates the exact hac-v1 whitelist (count, order,
    /// duplicates, pointer targets, multi-chain guard).
    ActionShape(String),
    /// A known protocol action (e.g. the sponsored shape of §6.3) outside
    /// the hac-v1 whitelist. Never silently stripped.
    UnsupportedAction(String),
    /// Bytes failed full SDK decode, carried a rejected type, or violated a
    /// fixed structural field (trailing bytes, gas_max/ano_mark nonzero).
    TxFormat(String),
    /// Byte-exact re-verification failed: the rebuilt transaction is not
    /// the reviewed input (§3.1.3).
    UnsignedMismatch(String),
    /// The same public key appears twice in the signature list.
    DuplicateSignature,
    /// A signature's key resolves to an address outside the required set.
    UnknownSigner(String),
    /// A signature fails verification against its role digest, or the
    /// builder refuses a re-insertion (poisoned builder rule, §3.1.3).
    SignatureInvalid(String),
    /// amount + fee exceeds the known balance (§3.2 P2a semantics).
    InsufficientBalance,
    /// Internal invariant violation while handling an already-validated
    /// shape. Should be unreachable; kept explicit instead of panicking.
    Internal(String),
}

impl PolicyError {
    /// Stable machine code for IPC error mapping (§7.2). Consumed by the
    /// IPC layer landing in a later wave of the pipeline; the codes are
    /// frozen now so test vectors can pin them.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            PolicyError::AmountFormat(_) => "amount_format",
            PolicyError::AmountOverflow => "amount_overflow",
            PolicyError::AmountNotPositive => "amount_not_positive",
            PolicyError::FeeOverCap => "fee_over_cap",
            PolicyError::TxTooLarge => "tx_too_large",
            PolicyError::TimestampRange => "timestamp_range",
            PolicyError::TimeFuture => "time_future",
            PolicyError::TimeStale => "tx_expired",
            PolicyError::ChainMismatch => "chain_mismatch",
            PolicyError::AddressPolicy(_) => "address_policy",
            PolicyError::SelfTransfer => "self_transfer",
            PolicyError::ActionShape(_) => "action_shape",
            PolicyError::UnsupportedAction(_) => "unsupported_action",
            PolicyError::TxFormat(_) => "tx_format",
            PolicyError::UnsignedMismatch(_) => "unsigned_mismatch",
            PolicyError::DuplicateSignature => "duplicate_signature",
            PolicyError::UnknownSigner(_) => "non_signer_account",
            PolicyError::SignatureInvalid(_) => "signature_invalid",
            PolicyError::InsufficientBalance => "insufficient_balance",
            PolicyError::Internal(_) => "internal",
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::AmountFormat(s) => write!(f, "amount format invalid: {s}"),
            PolicyError::AmountOverflow => write!(f, "amount exceeds the supported range"),
            PolicyError::AmountNotPositive => write!(f, "amount must be positive"),
            PolicyError::FeeOverCap => write!(f, "fee exceeds the local cap"),
            PolicyError::TxTooLarge => write!(f, "encoded transaction exceeds the byte cap"),
            PolicyError::TimestampRange => write!(f, "timestamp outside the wire range"),
            PolicyError::TimeFuture => write!(f, "timestamp more than 24h in the future"),
            PolicyError::TimeStale => write!(f, "timestamp more than 24h stale; rebuild"),
            PolicyError::ChainMismatch => write!(f, "transaction targets a different chain id"),
            PolicyError::AddressPolicy(s) => write!(f, "address rejected by policy: {s}"),
            PolicyError::SelfTransfer => write!(f, "payer and recipient are the same address"),
            PolicyError::ActionShape(s) => write!(f, "action topology rejected: {s}"),
            PolicyError::UnsupportedAction(kind) => {
                write!(f, "action not supported by this profile: {kind}")
            }
            PolicyError::TxFormat(s) => write!(f, "transaction format rejected: {s}"),
            PolicyError::UnsignedMismatch(s) => {
                write!(f, "rebuilt transaction differs from input: {s}")
            }
            PolicyError::DuplicateSignature => write!(f, "duplicate signature public key"),
            PolicyError::UnknownSigner(s) => {
                write!(f, "signature from a non-required signer: {s}")
            }
            PolicyError::SignatureInvalid(s) => write!(f, "signature invalid: {s}"),
            PolicyError::InsufficientBalance => write!(f, "amount plus fee exceeds balance"),
            PolicyError::Internal(s) => write!(f, "internal policy error: {s}"),
        }
    }
}

impl std::error::Error for PolicyError {}

// --- §3.2 decimal amounts ----------------------------------------------------

/// Parse a decimal HAC amount under the §3.2 form policy: ASCII digits with
/// exactly one optional `.`; at least one integer digit and (when a dot is
/// present) at least one fraction digit; at most 8 decimal places; no sign,
/// exponent, grouping, whitespace, empty or overlong input; zero rejected.
/// Plain char logic IS the front check (the plan allows a regex only as an
/// additional front check). The value must then survive the canonical wire
/// parse, positivity, exact zhu conversion and the store-size check, so any
/// overflow or hidden precision is rejected here rather than downstream.
pub(crate) fn parse_amount_decimal(s: &str) -> Result<Amount, PolicyError> {
    if s.is_empty() || s.len() > AMOUNT_MAX_CHARS {
        return Err(PolicyError::AmountFormat(s.to_string()));
    }
    let mut dot: Option<usize> = None;
    for (i, &b) in s.as_bytes().iter().enumerate() {
        match b {
            b'0'..=b'9' => {}
            b'.' if dot.is_none() => dot = Some(i),
            // Rejects a second dot, '+', '-', 'e'/'E', ',', spaces and any
            // non-ASCII byte in one arm.
            _ => return Err(PolicyError::AmountFormat(s.to_string())),
        }
    }
    let (int_part, frac_part) = match dot {
        Some(i) => (&s[..i], &s[i + 1..]),
        None => (s, ""),
    };
    if int_part.is_empty() {
        return Err(PolicyError::AmountFormat(s.to_string()));
    }
    if dot.is_some() && frac_part.is_empty() {
        // "1." is a malformed form field, not an amount.
        return Err(PolicyError::AmountFormat(s.to_string()));
    }
    if frac_part.len() > AMOUNT_MAX_DECIMALS {
        return Err(PolicyError::AmountFormat(s.to_string()));
    }
    if !s.bytes().any(|b| b != b'0' && b != b'.') {
        return Err(PolicyError::AmountNotPositive);
    }
    let amount = Amount::from(s).map_err(|_| PolicyError::AmountFormat(s.to_string()))?;
    check_amount_policy(&amount)?;
    Ok(amount)
}

/// Apply the same amount restrictions to imported wire values and locally
/// parsed form values. SDK decoding intentionally also accepts historical
/// non-normalized mantissas.
pub(crate) fn check_amount_policy(amount: &Amount) -> Result<u128, PolicyError> {
    if !amount.is_positive() {
        return Err(PolicyError::AmountNotPositive);
    }
    let zhu = amount
        .to_zhu_u128_exact()
        .map_err(|_| PolicyError::AmountOverflow)?;
    amount
        .check_store_long()
        .map_err(|_| PolicyError::AmountOverflow)?;
    let canonical =
        Amount::from(&amount.to_fin_string()).map_err(|_| PolicyError::AmountOverflow)?;
    if canonical.encode() != amount.encode() {
        return Err(PolicyError::AmountFormat(
            "non-canonical wire amount".into(),
        ));
    }
    Ok(zhu)
}

pub(crate) fn check_payment_policy(
    amount: &Amount,
    fee: &Amount,
    profile: &ChainProfile,
) -> Result<(), PolicyError> {
    let amount_zhu = check_amount_policy(amount)?;
    let fee_zhu = check_amount_policy(fee)?;
    if fee > &profile.max_fee {
        return Err(PolicyError::FeeOverCap);
    }
    amount_zhu
        .checked_add(fee_zhu)
        .ok_or(PolicyError::AmountOverflow)?;
    Ok(())
}

/// [`parse_amount_decimal`] plus the profile's absolute local fee cap
/// (§3.2: over the cap never signs, and files cannot raise the cap).
pub(crate) fn parse_fee_decimal(s: &str, profile: &ChainProfile) -> Result<Amount, PolicyError> {
    let fee = parse_amount_decimal(s)?;
    if fee > profile.max_fee {
        return Err(PolicyError::FeeOverCap);
    }
    Ok(fee)
}

/// Exact decimal HAC display string (§3.2: amounts and fees are displayed
/// as HAC and canonical unit form). Canonicalization decision: trailing
/// zeros in the fraction are trimmed and a bare integer amount carries no
/// decimal point, so 1.25 -> "1.25", 1 HAC -> "1", 1 zhu -> "0.00000001",
/// zero -> "0". The value is exact: digits come from the amount's own wire
/// mantissa, never from floating point.
pub(crate) fn format_hac(amount: &Amount) -> String {
    let fin = amount.to_fin_string();
    let Some((num, unit_str)) = fin.split_once(':') else {
        return fin;
    };
    let negative = num.starts_with('-');
    let digits = num.trim_start_matches('-');
    let unit: i64 = unit_str.parse().unwrap_or(i64::from(field::UNIT_ZHU));
    // value = digits * 10^(unit - 248) HAC.
    let exp = unit - i64::from(field::UNIT_MEI);
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if exp >= 0 {
        out.push_str(digits);
        for _ in 0..exp {
            out.push('0');
        }
        return out;
    }
    let frac_len = (-exp) as usize;
    let (int, frac) = if digits.len() > frac_len {
        let split = digits.len() - frac_len;
        (digits[..split].to_string(), digits[split..].to_string())
    } else {
        (
            "0".to_string(),
            format!("{}{}", "0".repeat(frac_len - digits.len()), digits),
        )
    };
    let int = int.trim_start_matches('0');
    let int = if int.is_empty() { "0" } else { int };
    out.push_str(int);
    let frac = frac.trim_end_matches('0');
    if !frac.is_empty() {
        out.push('.');
        out.push_str(frac);
    }
    out
}

/// Canonical unit form "125:246" (mantissa:unit), exactly the wire's own
/// finite-decimal notation (§3.2). Zero renders as "0:0".
pub(crate) fn unit_form(amount: &Amount) -> String {
    amount.to_fin_string()
}

// --- §3.2 balance policy (P2a semantics) -------------------------------------

/// Outcome of [`check_spend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpendCheck {
    /// Known balance covers amount + fee.
    Covered,
    /// Balance unknown: NOT an error. The caller decides how to proceed
    /// (§4.3: drafts may be saved as "unverified", but this never bypasses
    /// the broadcast-time balance check).
    Unverified,
}

/// P2a balance policy: the payer's balance must cover amount + fee in exact
/// zhu (§3.2: "P2a judges the balance by transfer amount + fee"). An unknown
/// balance yields [`SpendCheck::Unverified`], never a silent pass.
pub(crate) fn check_spend(
    amount_zhu: u128,
    fee_zhu: u128,
    balance_zhu: Option<u128>,
) -> Result<SpendCheck, PolicyError> {
    let Some(balance) = balance_zhu else {
        return Ok(SpendCheck::Unverified);
    };
    let total = amount_zhu
        .checked_add(fee_zhu)
        .ok_or(PolicyError::InsufficientBalance)?;
    if total > balance {
        return Err(PolicyError::InsufficientBalance);
    }
    Ok(SpendCheck::Covered)
}

// --- §3.2 balance policy (P2b hac-sponsored-v1 semantics) --------------------

/// Per-account outcome of [`check_sponsored_balances`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SponsorBalanceSide {
    /// Known balance covers this account's exact obligation.
    Covered,
    /// Balance unknown: NOT an error by itself (§4.3 "unverified" rule — the
    /// caller decides; this never bypasses the broadcast-time check).
    Unverified,
    /// Known balance is short by exactly this many zhu.
    ShortBy(u128),
}

/// Per-account result of the P2b balance check (§3.2: "P2b checks S's amount
/// and F's fee separately"). Two independent obligations on two accounts: S pays
/// the amount; F pays the fee and RECEIVES NOTHING in this transaction (the
/// fee is not a credit to anyone in the action set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SponsoredBalanceCheck {
    /// Sender S: obligation = the transferred amount.
    pub sender: SponsorBalanceSide,
    /// Fee payer F: obligation = the fee alone.
    pub fee_payer: SponsorBalanceSide,
}

impl SponsoredBalanceCheck {
    /// True when both known balances cover their obligations; unknown
    /// balances are not covered (the caller shows "unverified" instead).
    pub(crate) fn fully_covered(&self) -> bool {
        matches!(self.sender, SponsorBalanceSide::Covered)
            && matches!(self.fee_payer, SponsorBalanceSide::Covered)
    }

    /// True when any known balance is short (§3.2: "show the shortfall per account and
    /// block underfunded submission" — the draft/export layer blocks and shows the
    /// per-account shortfall).
    pub(crate) fn any_shortfall(&self) -> bool {
        matches!(self.sender, SponsorBalanceSide::ShortBy(_))
            || matches!(self.fee_payer, SponsorBalanceSide::ShortBy(_))
    }
}

/// P2b balance policy: S's balance is checked against the amount and F's
/// balance against the fee, SEPARATELY (§3.2; unlike [`check_spend`] the two
/// obligations never pool into one total — different accounts pay them).
/// Unknown balances yield [`SponsorBalanceSide::Unverified`] per side, never
/// a silent pass.
pub(crate) fn check_sponsored_balances(
    amount_zhu: u128,
    fee_zhu: u128,
    s_balance_zhu: Option<u128>,
    f_balance_zhu: Option<u128>,
) -> SponsoredBalanceCheck {
    let side = |obligation: u128, balance: Option<u128>| match balance {
        None => SponsorBalanceSide::Unverified,
        Some(balance) if balance >= obligation => SponsorBalanceSide::Covered,
        Some(balance) => SponsorBalanceSide::ShortBy(obligation - balance),
    };
    SponsoredBalanceCheck {
        sender: side(amount_zhu, s_balance_zhu),
        fee_payer: side(fee_zhu, f_balance_zhu),
    }
}

// --- §3.1.5 time policy ------------------------------------------------------

/// Classification of a transaction timestamp against the local clock.
///
/// Mapping (§3.1.5: future times stop submission by default; beyond 24
/// hours stops new signing and prompts a rebuild):
/// - [`TxTimeWindow::Future`] — `tx_timestamp > now`: the SUBMISSION gate
///   plus UI-hint state. A draft dated slightly ahead (offline machine
///   with a slow clock) is still signable; callers stop submitting and
///   hint at clock skew. Beyond +24h the transaction additionally fails
///   [`tx_time_signable`], which build and review enforce.
/// - [`TxTimeWindow::Stale24h`] — `tx_timestamp < now - 24h`: no new
///   signing, prompt a rebuild. Already-signed stale drafts may still be
///   submitted by their holder; the wallet never displays "expired on
///   chain" and re-checks state instead.
/// - [`TxTimeWindow::Ok`] — inside the window and not ahead of the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TxTimeWindow {
    Ok,
    Future,
    Stale24h,
}

/// Classify `tx_timestamp` against `now_unix` (pure; the clock is a
/// parameter). Future is checked first so any ahead-of-clock timestamp —
/// including one beyond the +24h signing boundary — surfaces as
/// [`TxTimeWindow::Future`]; the hard signing boundary itself lives in
/// [`tx_time_signable`].
pub(crate) fn check_tx_time(now_unix: u64, tx_timestamp: u64) -> TxTimeWindow {
    if tx_timestamp > now_unix {
        return TxTimeWindow::Future;
    }
    if tx_timestamp < now_unix.saturating_sub(TX_SIGNING_WINDOW_SECS) {
        return TxTimeWindow::Stale24h;
    }
    TxTimeWindow::Ok
}

/// Signing-window check used by build and review: reject timestamps more
/// than 24h ahead (no new signing; an offline slow clock gets a hint) or
/// more than 24h behind (no new signing; prompt rebuild).
pub(crate) fn tx_time_signable(now_unix: u64, tx_timestamp: u64) -> Result<(), PolicyError> {
    if tx_timestamp > now_unix.saturating_add(TX_SIGNING_WINDOW_SECS) {
        return Err(PolicyError::TimeFuture);
    }
    if tx_timestamp < now_unix.saturating_sub(TX_SIGNING_WINDOW_SECS) {
        return Err(PolicyError::TimeStale);
    }
    Ok(())
}

/// Submission gate (§3.1.5 "future times stop submission by default"):
/// true when the transaction is dated ahead of the local clock. Callers
/// must not submit while this is true; it does NOT affect signability.
pub(crate) fn tx_time_is_future(now_unix: u64, tx_timestamp: u64) -> bool {
    tx_timestamp > now_unix
}

// --- §3.1 hac-v1 build path --------------------------------------------------

/// Everything needed to build one hac-v1 unsigned transaction (§3.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnsignedParams {
    /// Paying account address (also the transaction main address).
    pub payer: Address,
    /// Recipient address (plain privkey address, different from payer).
    pub recipient: Address,
    /// Transferred HAC amount (positive, zhu-exact).
    pub amount: Amount,
    /// Offered fee (positive, within the profile cap).
    pub fee: Amount,
    /// Construction-time Unix seconds (wire u40; policy-window checked).
    pub timestamp: u64,
}

/// Address rule (§3.1.1): normal version-0 privkey address only — contract
/// (1) and script (5) versions are rejected, as is the system address
/// (`is_privkey_unknown`, whose private key cannot exist).
pub(crate) fn check_address_policy(addr: &Address) -> Result<(), PolicyError> {
    if !sdk::mainnet_address_policy().is_signer(&addr) {
        return Err(PolicyError::AddressPolicy(format!(
            "version {} is not a normal privkey address",
            addr.version()
        )));
    }
    if sdk::mainnet_address_policy().is_unknown(&addr) {
        return Err(PolicyError::AddressPolicy(
            "system address (unknown private key)".to_string(),
        ));
    }
    Ok(())
}

/// Build the exact §3.1 hac-v1 unsigned transaction and return its encoded
/// bytes. The whitelist is total — anything else must never reach the SDK
/// build step:
///
/// 1. payer and recipient are normal privkey addresses (§3.1.1) and differ
///    (no self-transfer);
/// 2. timestamp inside the wire u40 range AND the 24h signing window
///    (§3.1.5). `TxBuilder::set_timestamp` would silently truncate an
///    out-of-range value, so [`Timestamp::from_checked`] runs first — the
///    truncation hazard is defended by policy, not by the builder;
/// 3. fee positive and within the profile cap (§3.2); amount positive;
/// 4. actions exactly `[ChainAllow(single local chain id),
///    TransferHacTo(recipient, amount)]` in that order (§3.1.2);
/// 5. `TxSpec::new(2, payer, fee, timestamp, 0, actions)` with zero
///    `gas_max`/`ano_mark` (§3.1.3);
/// 6. encoded size within the profile cap, then a full re-decode +
///    re-encode round trip as defense in depth (signed review repeats this
///    from raw bytes; here the builder is still the trusted input).
pub(crate) fn build_hac_v1_unsigned(
    profile: &ChainProfile,
    params: &UnsignedParams,
    now_unix: u64,
) -> Result<Vec<u8>, PolicyError> {
    check_address_policy(&params.payer)?;
    check_address_policy(&params.recipient)?;
    if params.payer == params.recipient {
        return Err(PolicyError::SelfTransfer);
    }
    Timestamp::from_checked(params.timestamp).map_err(|_| PolicyError::TimestampRange)?;
    tx_time_signable(now_unix, params.timestamp)?;
    check_payment_policy(&params.amount, &params.fee, profile)?;
    // §3.1.2: single-chain guard carrying exactly the local chain id. The
    // guard signs the chain ID only — the genesis hash stays local (§3.1.4).
    let chains = ChainIDList::from(vec![Uint4::from(profile.chain_id)])
        .map_err(|e| PolicyError::Internal(format!("chain id list construction failed: {e}")))?;
    let actions = vec![
        SdkAction::ChainAllow(ChainAllow::new(chains)),
        SdkAction::TransferHacTo(TransferHacTo {
            to: AddrOrPtr::Addr(params.recipient),
            hacash: params.amount.clone(),
        }),
    ];
    let spec = TxSpec::new(
        HAC_V1_TX_TYPE,
        params.payer,
        params.fee.clone(),
        params.timestamp,
        HAC_V1_GAS_MAX,
        actions,
    );
    let tx = build_transaction(&spec, sdk::mainnet_address_policy().context())
        .map_err(|e| PolicyError::Internal(format!("sdk rejected the whitelisted shape: {e}")))?;
    let bytes = sdk::txbuild::encode_transaction(&tx);
    if bytes.len() + field::Sign::SIZE > profile.max_tx_bytes {
        return Err(PolicyError::TxTooLarge);
    }
    // Defense in depth: the bytes must survive a full SDK decode and encode
    // back identically (canonical wire, no trailing garbage).
    let back = decode_transaction(&bytes, sdk::mainnet_address_policy().context())
        .map_err(|e| PolicyError::Internal(format!("built tx does not re-decode: {e}")))?;
    if sdk::txbuild::encode_transaction(&back) != bytes {
        return Err(PolicyError::Internal(
            "built tx does not re-encode identically".to_string(),
        ));
    }
    Ok(bytes)
}

// --- §6.3 hac-sponsored-v1 build path ----------------------------------------

/// Everything needed to build one hac-sponsored-v1 unsigned transaction
/// (§6.3: S transfers, F pays the fee, R receives; three distinct parties).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SponsoredParams {
    /// Fee payer F: the transaction MAIN address (§6.3 `main=F`). Signs
    /// `hash()`, i.e. its authorization covers the fee.
    pub fee_payer: Address,
    /// Sender S: the `from` of the `TransferHacFromTo` action. Signs `hash`
    /// — its signature does NOT bind the fee amount.
    pub sender: Address,
    /// Recipient R: the `to` of the transfer. NEVER signs (§6.3 R does not sign).
    pub recipient: Address,
    /// Transferred HAC amount (positive, zhu-exact).
    pub amount: Amount,
    /// Offered fee (positive, within the profile cap).
    pub fee: Amount,
    /// Construction-time Unix seconds (wire u40; policy-window checked).
    pub timestamp: u64,
}

/// Build the exact §6.3 hac-sponsored-v1 unsigned transaction: type 2,
/// `main = F`, actions EXACTLY `[ChainAllow(single local chain id),
/// TransferHacFromTo{from: S, to: R, hacash}]` in that order. The whitelist
/// strictness mirrors [`build_hac_v1_unsigned`] in every dimension:
///
/// 1. all three addresses are normal privkey addresses (§3.1.1) and pairwise
///    distinct — S, F and R are three different parties (§6.3 all three differ);
/// 2. timestamp inside the wire u40 range AND the 24h signing window
///    (§3.1.5), defended BEFORE the silently-truncating builder;
/// 3. fee positive and within the profile cap (§3.2), amount positive;
/// 4. action kind 14 `TransferHacFromTo` with DIRECT addresses (no
///    pointers), not kind 13 `TransferHacFrom` (§6.3 action 13 transfers to main
///    and must not be used here), no extra actions;
/// 5. `TxSpec::new(2, F, fee, timestamp, 0, actions)` with zero
///    `gas_max`/`ano_mark` (§3.1.3);
/// 6. encoded size within the profile cap, then a full re-decode + re-encode
///    round trip as defense in depth (same as hac-v1).
pub(crate) fn build_hac_sponsored_unsigned(
    profile: &ChainProfile,
    params: &SponsoredParams,
    now_unix: u64,
) -> Result<Vec<u8>, PolicyError> {
    check_address_policy(&params.fee_payer)?;
    check_address_policy(&params.sender)?;
    check_address_policy(&params.recipient)?;
    if params.fee_payer == params.sender
        || params.fee_payer == params.recipient
        || params.sender == params.recipient
    {
        // §6.3 all three differ: any collision collapses the two-signer shape into a
        // single-signer one, which hac-sponsored-v1 does not describe.
        return Err(PolicyError::SelfTransfer);
    }
    Timestamp::from_checked(params.timestamp).map_err(|_| PolicyError::TimestampRange)?;
    tx_time_signable(now_unix, params.timestamp)?;
    check_payment_policy(&params.amount, &params.fee, profile)?;
    // §3.1.2/§6.3: single-chain guard carrying exactly the local chain id.
    let chains = ChainIDList::from(vec![Uint4::from(profile.chain_id)])
        .map_err(|e| PolicyError::Internal(format!("chain id list construction failed: {e}")))?;
    let actions = vec![
        SdkAction::ChainAllow(ChainAllow::new(chains)),
        SdkAction::TransferHacFromTo(TransferHacFromTo {
            from: AddrOrPtr::Addr(params.sender),
            to: AddrOrPtr::Addr(params.recipient),
            hacash: params.amount.clone(),
        }),
    ];
    let spec = TxSpec::new(
        HAC_V1_TX_TYPE,
        params.fee_payer,
        params.fee.clone(),
        params.timestamp,
        HAC_V1_GAS_MAX,
        actions,
    );
    let tx = build_transaction(&spec, sdk::mainnet_address_policy().context())
        .map_err(|e| PolicyError::Internal(format!("sdk rejected the whitelisted shape: {e}")))?;
    let bytes = sdk::txbuild::encode_transaction(&tx);
    if bytes.len() + 2 * field::Sign::SIZE > profile.max_tx_bytes {
        return Err(PolicyError::TxTooLarge);
    }
    // Defense in depth: the bytes must survive a full SDK decode and encode
    // back identically (canonical wire, no trailing garbage).
    let back = decode_transaction(&bytes, sdk::mainnet_address_policy().context())
        .map_err(|e| PolicyError::Internal(format!("built tx does not re-decode: {e}")))?;
    if sdk::txbuild::encode_transaction(&back) != bytes {
        return Err(PolicyError::Internal(
            "built tx does not re-encode identically".to_string(),
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "profile_vectors.rs"]
mod profile_vectors;

#[cfg(test)]
#[path = "sponsored_tests.rs"]
mod sponsored_tests;

#[cfg(test)]
mod amount_tests {
    use super::*;

    const NOW: u64 = 1_766_300_000;

    fn profile() -> ChainProfile {
        ChainProfile::devkit_test()
    }

    // --- accepted forms -----------------------------------------------------

    #[test]
    fn canonical_example_amounts_parse() {
        let amount = parse_amount_decimal("1.25").expect("1.25 parses");
        assert_eq!(unit_form(&amount), "125:246");
        assert_eq!(format_hac(&amount), "1.25");
        assert_eq!(amount.to_zhu_u128_exact().expect("exact"), 125_000_000);

        let fee = parse_fee_decimal("0.001", &profile()).expect("fee parses");
        assert_eq!(unit_form(&fee), "1:245");
        assert_eq!(format_hac(&fee), "0.001");
        assert_eq!(fee.to_zhu_u128_exact().expect("exact"), 100_000);
    }

    #[test]
    fn integer_and_zhu_boundary_forms_parse() {
        let one = parse_amount_decimal("1").expect("1 parses");
        assert_eq!(format_hac(&one), "1");
        assert_eq!(unit_form(&one), "1:248");

        let zhu = parse_amount_decimal("0.00000001").expect("1 zhu parses");
        assert_eq!(zhu.to_zhu_u128_exact().expect("exact"), 1);
        assert_eq!(format_hac(&zhu), "0.00000001");

        let padded = parse_amount_decimal("0.50000000").expect("8 decimals parse");
        assert_eq!(format_hac(&padded), "0.5");
        // Leading zeros in the integer part carry no meaning; value equality
        // is by amount, not by form.
        let leading = parse_amount_decimal("007.5").expect("leading zeros parse");
        assert_eq!(leading.to_zhu_u128_exact().expect("exact"), 750_000_000);
    }

    #[test]
    fn max_fee_boundary_is_inclusive() {
        let p = profile();
        assert_eq!(unit_form(&p.max_fee), "1:248");
        assert!(parse_fee_decimal("1", &p).is_ok(), "cap is inclusive");
        assert_eq!(
            parse_fee_decimal("1.00000001", &p),
            Err(PolicyError::FeeOverCap)
        );
    }

    // --- rejected forms -----------------------------------------------------

    #[test]
    fn malformed_decimal_forms_reject() {
        for bad in [
            "", " 1.25", "1.25 ", "+1.25", "-1.25", "1e3", "1E3", "1,250", "1.2.5", ".5", "1.",
            ".", "0x10", "١٢٣", "1.25\n",
        ] {
            assert_eq!(
                parse_amount_decimal(bad),
                Err(PolicyError::AmountFormat(bad.to_string())),
                "{bad:?} must reject"
            );
        }
    }

    #[test]
    fn zero_and_extra_precision_reject() {
        assert_eq!(
            parse_amount_decimal("0"),
            Err(PolicyError::AmountNotPositive)
        );
        assert_eq!(
            parse_amount_decimal("0.00000000"),
            Err(PolicyError::AmountNotPositive)
        );
        assert_eq!(
            parse_amount_decimal("0.000000000"),
            Err(PolicyError::AmountFormat("0.000000000".to_string())),
            "9 decimals reject"
        );
        assert_eq!(
            parse_amount_decimal("1.000000000"),
            Err(PolicyError::AmountFormat("1.000000000".to_string()))
        );
    }

    #[test]
    fn overflow_rejects() {
        // 10^41 zhu exceeds the u128 zhu range.
        let huge = "340282366920938463463374607431768211456"; // > u128::MAX
        assert_eq!(
            parse_amount_decimal(huge),
            Err(PolicyError::AmountOverflow),
            "huge overflow rejects"
        );
        // 64 chars of digits: beyond u128 but inside the char cap.
        let overlong = format!("1{}", "0".repeat(40));
        assert_eq!(
            parse_amount_decimal(&overlong),
            Err(PolicyError::AmountOverflow)
        );
        // Over the character cap itself.
        let toolong = "1".repeat(AMOUNT_MAX_CHARS + 1);
        assert_eq!(
            parse_amount_decimal(&toolong),
            Err(PolicyError::AmountFormat(toolong.clone()))
        );
    }

    // --- balance policy -----------------------------------------------------

    #[test]
    fn spend_check_semantics() {
        // Canonical example: 1.25 + 0.001 against 10 HAC.
        assert_eq!(
            check_spend(125_000_000, 100_000, Some(1_000_000_000)),
            Ok(SpendCheck::Covered)
        );
        // Short by exactly one zhu.
        assert_eq!(
            check_spend(125_000_000, 100_000, Some(125_099_999)),
            Err(PolicyError::InsufficientBalance)
        );
        // Exact fit is covered.
        assert_eq!(
            check_spend(125_000_000, 100_000, Some(125_100_000)),
            Ok(SpendCheck::Covered)
        );
        // Unknown balance is an explicit outcome, not an error.
        assert_eq!(
            check_spend(125_000_000, 100_000, None),
            Ok(SpendCheck::Unverified)
        );
        // Checked addition: a total beyond u128 can never be covered.
        assert_eq!(
            check_spend(u128::MAX, 1, Some(u128::MAX)),
            Err(PolicyError::InsufficientBalance)
        );
    }

    // --- display ------------------------------------------------------------

    #[test]
    fn display_helpers_are_exact() {
        for (fin, hac) in [
            ("0:0", "0"),
            ("1:248", "1"),
            ("125:246", "1.25"),
            ("1:245", "0.001"),
            ("1:240", "0.00000001"),
            ("1:232", "0.0000000000000001"), // 1 shuo: sub-zhu precision still exact
            ("123456789:248", "123456789"),
            ("1:255", "10000000"), // unit above HAC: integer with zeros
            ("-125:246", "-1.25"),
        ] {
            let amount = Amount::from(fin).expect(fin);
            assert_eq!(format_hac(&amount), hac, "format_hac({fin})");
            assert_eq!(unit_form(&amount), fin, "unit_form({fin})");
        }
    }

    // --- time policy --------------------------------------------------------

    #[test]
    fn time_window_mapping() {
        // Fixed golden timestamp classifies against its own build clock.
        assert_eq!(check_tx_time(NOW, NOW), TxTimeWindow::Ok);
        // Any ahead-of-clock timestamp is Future (submission gate).
        assert_eq!(check_tx_time(NOW, NOW + 1), TxTimeWindow::Future);
        // Exactly at the +24h boundary: still signable, still Future.
        assert_eq!(
            check_tx_time(NOW, NOW + TX_SIGNING_WINDOW_SECS),
            TxTimeWindow::Future
        );
        assert!(tx_time_signable(NOW, NOW + TX_SIGNING_WINDOW_SECS).is_ok());
        // One second beyond the window: no new signing.
        assert_eq!(
            tx_time_signable(NOW, NOW + TX_SIGNING_WINDOW_SECS + 1),
            Err(PolicyError::TimeFuture)
        );
        assert_eq!(
            check_tx_time(NOW, NOW + TX_SIGNING_WINDOW_SECS + 1),
            TxTimeWindow::Future
        );
        // Stale boundary: exactly -24h is inside the window; one second
        // beyond it stops new signing.
        assert!(tx_time_signable(NOW, NOW - TX_SIGNING_WINDOW_SECS).is_ok());
        assert_eq!(
            check_tx_time(NOW, NOW - TX_SIGNING_WINDOW_SECS),
            TxTimeWindow::Ok
        );
        assert_eq!(
            tx_time_signable(NOW, NOW - TX_SIGNING_WINDOW_SECS - 1),
            Err(PolicyError::TimeStale)
        );
        assert_eq!(
            check_tx_time(NOW, NOW - TX_SIGNING_WINDOW_SECS - 1),
            TxTimeWindow::Stale24h
        );
        // Submission gate is independent of signability.
        assert!(tx_time_is_future(NOW, NOW + 1));
        assert!(!tx_time_is_future(NOW, NOW));
        assert!(!tx_time_is_future(NOW, NOW - 1));
        // Saturating windows: a zero clock never panics.
        assert_eq!(check_tx_time(0, 0), TxTimeWindow::Ok);
        assert!(tx_time_signable(0, 0).is_ok());
    }

    // --- fee cap ------------------------------------------------------------

    #[test]
    fn build_rejects_fee_over_cap_and_zero_fee() {
        let p = profile();
        let payer = test_account(11);
        let recipient = test_account(12);
        let base = UnsignedParams {
            payer: Address::from(*payer.address()),
            recipient: Address::from(*recipient.address()),
            amount: Amount::from("1.25").expect("amount"),
            fee: Amount::from("1.001").expect("fee"),
            timestamp: NOW,
        };
        assert_eq!(
            build_hac_v1_unsigned(&p, &base, NOW),
            Err(PolicyError::FeeOverCap)
        );
        let zero = UnsignedParams {
            fee: Amount::from("0").expect("zero"),
            ..base
        };
        assert_eq!(
            build_hac_v1_unsigned(&p, &zero, NOW),
            Err(PolicyError::AmountNotPositive)
        );
    }

    // --- build whitelist ----------------------------------------------------

    #[test]
    fn build_rejects_bad_addresses_and_self_transfer() {
        let p = profile();
        let payer = test_account(11);
        let amount = Amount::from("1.25").expect("amount");
        let fee = Amount::from("0.001").expect("fee");
        let mk = |recipient: Address| UnsignedParams {
            payer: Address::from(*payer.address()),
            recipient,
            amount: amount.clone(),
            fee: fee.clone(),
            timestamp: NOW,
        };

        // Recipient == payer.
        assert_eq!(
            build_hac_v1_unsigned(&p, &mk(Address::from(*payer.address())), NOW),
            Err(PolicyError::SelfTransfer)
        );

        // System address (is_privkey_unknown): version 0 with a low tail.
        let system = Address::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1,
        ]);
        assert!(sdk::mainnet_address_policy().is_unknown(&system));
        assert!(
            matches!(
                build_hac_v1_unsigned(&p, &mk(system), NOW),
                Err(PolicyError::AddressPolicy(_))
            ),
            "system address recipient rejects"
        );

        // Contract version (1) and script version (5) recipients.
        let contract = Address::from([
            1, b'c', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        assert_eq!(
            build_hac_v1_unsigned(&p, &mk(contract), NOW),
            Err(PolicyError::AddressPolicy(format!(
                "version {} is not a normal privkey address",
                1
            )))
        );
        let script = Address::from([
            5, b's', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        assert_eq!(script.version(), 5);
        assert!(matches!(
            build_hac_v1_unsigned(&p, &mk(script), NOW),
            Err(PolicyError::AddressPolicy(_))
        ));

        // Payer itself must satisfy the same rule.
        assert!(matches!(
            check_address_policy(&contract),
            Err(PolicyError::AddressPolicy(_))
        ));
    }

    #[test]
    fn build_rejects_out_of_window_and_u40_overflow_timestamps() {
        let p = profile();
        let payer = test_account(11);
        let recipient = test_account(12);
        let mk = |ts| UnsignedParams {
            payer: Address::from(*payer.address()),
            recipient: Address::from(*recipient.address()),
            amount: Amount::from("1.25").expect("amount"),
            fee: Amount::from("0.001").expect("fee"),
            timestamp: ts,
        };
        // More than 24h ahead: reject at build.
        assert_eq!(
            build_hac_v1_unsigned(&p, &mk(NOW + TX_SIGNING_WINDOW_SECS + 1), NOW),
            Err(PolicyError::TimeFuture)
        );
        // More than 24h stale: reject at build.
        assert_eq!(
            build_hac_v1_unsigned(&p, &mk(NOW - TX_SIGNING_WINDOW_SECS - 1), NOW),
            Err(PolicyError::TimeStale)
        );
        // Beyond the wire u40 range: Timestamp::from_checked rejects BEFORE
        // the builder would silently truncate it.
        let beyond_u40 = (1u64 << 40) + 1;
        assert_eq!(
            build_hac_v1_unsigned(&p, &mk(beyond_u40), NOW),
            Err(PolicyError::TimestampRange)
        );
        // Slightly ahead (inside +24h): builds fine, submission gate applies.
        assert!(build_hac_v1_unsigned(&p, &mk(NOW + 60), NOW).is_ok());
    }

    #[test]
    fn build_rejects_wrong_chain_profile() {
        let p = profile();
        let payer = test_account(11);
        let recipient = test_account(12);
        let mut wrong = p.clone();
        wrong.chain_id = 1;
        let params = UnsignedParams {
            payer: Address::from(*payer.address()),
            recipient: Address::from(*recipient.address()),
            amount: Amount::from("1.25").expect("amount"),
            fee: Amount::from("0.001").expect("fee"),
            timestamp: NOW,
        };
        // The build itself succeeds (the local profile chose the id), but the
        // produced bytes target chain 1, and review against THIS profile must
        // reject the mismatch — checked in the review matrix.
        let bytes = build_hac_v1_unsigned(&wrong, &params, NOW).expect("builds under its profile");
        let err = crate::wallet::tx::review::review_hac_v1(&p, &bytes, NOW)
            .expect_err("wrong chain id must not review");
        assert_eq!(err, PolicyError::ChainMismatch);
    }

    #[test]
    fn build_rejects_zero_amount() {
        let p = profile();
        let payer = test_account(11);
        let recipient = test_account(12);
        let params = UnsignedParams {
            payer: Address::from(*payer.address()),
            recipient: Address::from(*recipient.address()),
            amount: Amount::from("0").expect("zero"),
            fee: Amount::from("0.001").expect("fee"),
            timestamp: NOW,
        };
        assert_eq!(
            build_hac_v1_unsigned(&p, &params, NOW),
            Err(PolicyError::AmountNotPositive)
        );
    }

    /// Deterministic test keypairs (fixed seeds; never random).
    pub(crate) fn test_account(seed: u8) -> sys::Account {
        sys::Account::create_by_secret_key_value([seed; 32]).expect("seed account")
    }
}
