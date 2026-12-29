//! Offline cold-signing sessions on the B machine (WALLET-P2-PLAN.md §5.3
//! unique pipeline, §6 authorization boundary; task T06; P2b multi-signer
//! append/merge §6.3 task T10).
//!
//! Session lifecycle (§6.2): a session is opened ONCE from a shell file or
//! raw TxBody hex (both strict §5 entry points), the ORIGINAL transaction
//! bytes are frozen in memory (never re-read from disk), and an immutable
//! public review snapshot is recomputed by the same policy code the A
//! machine uses. Since T10 the profile is INFERRED from the decoded wire
//! shape (§5.3 infer the only allowed configuration): `[ChainAllow, TransferHacFromTo]` is
//! hac-sponsored-v1 (required set {F, S}, §6.3), `[ChainAllow,
//! TransferHacTo]` stays hac-v1; a shell's declared `profile` is only
//! consistency-checked against the inference. Sessions hold public data
//! only — no decrypted secret ever enters this module's state.
//!
//! Signing (§6.2.2–§6.2.4) runs as a three-phase flow driven by the
//! command layer; every phase that touches wallet state holds the state
//! lock, and the native confirmation window runs OUTSIDE it so the window
//! can never block wallet commands:
//!
//! 1. [`authorize_append`] (lock held): only a signing account of the
//!    unlocked vault that is required-but-unsigned may issue a 90-second
//!    token bound to {operation=append, window label, session generation,
//!    vault revision, account, chain id, full current tx bytes hash,
//!    expiry}. One token at a time; a new authorize replaces the previous.
//! 2. native confirm window (no lock): the command layer renders the full
//!    payment semantics from [`SigningSession::confirm_payload`] and hands
//!    the user's explicit decision in as a [`ConfirmStep`].
//! 3. [`append_signature`] (lock held, ONE critical section): re-check
//!    token/lock/revocation/snapshot, fetch the vault secret ONLY inside
//!    the call, re-derive the public address from it (§6.2.4 check), sign
//!    the per-role digest, insert through a temporary builder with
//!    `push_sign_checked` (any failure destroys the builder, no output),
//!    verify old signatures byte-preserved in order plus exactly one new
//!    item and a byte-exact re-review, then publish into the session and
//!    record the §5.2.4 local receipt. Cancel/timeout/lock/close paths all
//!    return before the publish, so no output file can exist.
//!
//! [`merge_sessions`] is keyless (§6.3): identical unsigned bytes and
//! chain identity required, draft bindings checked explicitly, base order
//! kept, verified items appended through the same temporary-builder rule.
//! A version whose FEE differs from the base draft is rejected with
//! [`Error::FeeChanged`] (§6.3: the Desktop refuses to merge or return any
//! fee-changed version — a WALLET policy; the protocol itself only needs F
//! to re-sign, which review would happily accept on its own).
//!
//! Pure-module rule: no Tauri types, no clock, no randomness in the API —
//! `now_unix`, session ids, tokens and the local UTC offset are injected
//! parameters. The native egui window itself is exercised by the OS-level
//! harness (see `docs/status/c1-signer.md`); cargo tests drive the exact
//! same session/token/state logic with synthetic confirm decisions.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
};

use base::types::{sign_hash_for, TxBuilder, TxProtocol as _};
use field::{Address, Fixed, Hash, Sign};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::super::{
    vault::{checked_address, Unlocked},
    Error, Result,
};
use super::{
    handoff::{self, Stage, TxShell, MAX_SHELL_BYTES},
    profile::{
        check_tx_time, format_hac, tx_time_signable, unit_form, ChainProfile, PolicyError,
        TxTimeWindow, PROFILE_SPONSORED_V1,
    },
    review::{infer_profile_name, review_for_history, review_for_profile, TxReview},
};
use crate::wallet::{
    account::{public_identity, sign_transaction_digest},
    prompt::ConfirmTxPayload,
};

/// Window label a token is bound to (§6.2.2: the offline wallet window).
pub(crate) const WINDOW_OFFLINE: &str = "offline";

/// Authorization-token lifetime, mirroring the P1 90-second preview TTL
/// (§6.2.2). The native confirm window may outlive a token; a late
/// confirmation fails the expiry re-check and produces no output.
pub(crate) const AUTH_TTL_SECS: u64 = 90;

/// Receipt store subdirectory of the offline wallet data dir (§5.2.4).
const RECEIPTS_DIR: &str = "tx-sign-receipts";
const RECEIPTS_FILE: &str = "sign-receipts.jsonl";
const RECEIPTS_LOCK: &str = "receipts.lock";
/// Bounded per-receipt size. The complete local history can grow beyond
/// one megabyte without preventing further transaction inspection.
const MAX_RECEIPT_LINE: usize = 1024;
#[cfg(test)]
const MAX_RECEIPTS_FILE: usize = 1024 * 1024;

/// §5.3: the raw-hex paste channel is capped on the invoke parameter text
/// itself (the shell document cap applies to both entry points).
pub(crate) const MAX_SOURCE_TEXT: usize = MAX_SHELL_BYTES;

/// Wire shape of one sign item for byte-level comparisons.
type SignBytes = ([u8; 33], [u8; 64]);

// ---------------------------------------------------------------------------
// entry points (§5.3: two explicit inputs, no format guessing, no fallback)
// ---------------------------------------------------------------------------

/// One of the two §5.3 entry points. `File` carries the raw shell document
/// bytes from the single import read; `RawHex` carries the size-capped hex
/// text from the dedicated paste channel.
#[derive(Clone, Debug)]
pub(crate) enum TxSource {
    File(Vec<u8>),
    RawHex(String),
    LocalDraft(Vec<u8>),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct OfflineDraftParams {
    sender: String,
    recipient: String,
    fee_payer: Option<String>,
    amount_hac: String,
    fee_hac: String,
}

/// T12 local draft construction. This operates on public data only, uses
/// the same two whitelisted payment builders, and produces an unbound
/// transaction because there is no corresponding observation-machine
/// draft yet.
pub(crate) fn create_offline_draft(
    params: OfflineDraftParams,
    profile: ChainProfile,
    now_unix: u64,
    utc_offset_seconds: i32,
    id: [u8; 16],
    receipts: &ReceiptStore,
) -> Result<SigningSession> {
    use super::profile::{
        build_hac_sponsored_unsigned, build_hac_v1_unsigned, parse_amount_decimal,
        parse_fee_decimal, SponsoredParams, UnsignedParams,
    };
    let parse_address = |text: &str| {
        let canonical = checked_address(text)?;
        Address::from_readable(&canonical, sdk::mainnet_address_policy().context())
            .map_err(|_| Error::InvalidAccount)
    };
    let sender = parse_address(&params.sender)?;
    let recipient = parse_address(&params.recipient)?;
    let fee_payer = params
        .fee_payer
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(parse_address)
        .transpose()?
        .unwrap_or(sender);
    let amount = parse_amount_decimal(&params.amount_hac).map_err(policy_error)?;
    let fee = parse_fee_decimal(&params.fee_hac, &profile).map_err(policy_error)?;
    let bytes = if fee_payer == sender {
        build_hac_v1_unsigned(
            &profile,
            &UnsignedParams {
                payer: sender,
                recipient,
                amount,
                fee,
                timestamp: now_unix,
            },
            now_unix,
        )
    } else {
        build_hac_sponsored_unsigned(
            &profile,
            &SponsoredParams {
                fee_payer,
                sender,
                recipient,
                amount,
                fee,
                timestamp: now_unix,
            },
            now_unix,
        )
    }
    .map_err(policy_error)?;
    open_session(
        TxSource::LocalDraft(bytes),
        profile,
        now_unix,
        utc_offset_seconds,
        id,
        receipts,
    )
}

// ---------------------------------------------------------------------------
// public DTOs (serialized exactly as the ui/src/wallet.ts contract expects)
// ---------------------------------------------------------------------------

/// §6.1/§6.2 public review snapshot for the offline window. Field names and
/// shapes match `InspectReport` in `ui/src/wallet.ts`; `tx_hex` is the one
/// documented extension (see `docs/status/c1-signer.md`): the FULL current
/// transaction hex including all verified signatures, needed for the
/// explicit copy-to-clipboard action after signing (§5.3).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InspectReport {
    pub(crate) review_short_code: String,
    pub(crate) profile: &'static str,
    pub(crate) draft_id: Option<String>,
    pub(crate) source_is_file: bool,
    pub(crate) created_locally: bool,
    pub(crate) chain_id: String,
    pub(crate) genesis_hash: String,
    /// Asset source (§6.1): the hac-v1 main, or the sponsored
    /// transfer sender S (§6.3).
    pub(crate) payer: String,
    /// Fee payer (§6.1): the transaction main — the hac-v1 payer
    /// itself, or the sponsored fee payer F.
    pub(crate) fee_payer: String,
    pub(crate) recipient: String,
    pub(crate) amount_zhu: String,
    pub(crate) fee_zhu: String,
    pub(crate) timestamp_sec: u64,
    /// Addresses behind the verified signatures, in wire order.
    pub(crate) signatures_done: Vec<String>,
    /// Required signers still missing.
    pub(crate) signatures_missing: Vec<String>,
    pub(crate) stage: &'static str,
    /// Whether the ASSET SOURCE's signature binds the fee amount (§6.1
    /// "this authorization" line): true for hac-v1 (the main signs `hash()` —
    /// "this authorization includes the fee"), false for hac-sponsored-v1 (S signs `hash` —
    /// "this signature does not bind the fee amount"). The fee payer F's authorization ALWAYS
    /// covers the fee for a type-2 main signature; this flag describes the
    /// payer/asset-source role shown on the authorization line. Per-role
    /// correctness: the fee-payer row above carries the fee, the
    /// signatures_done/missing rows name each role's address, so S vs F
    /// authorization scopes stay distinguishable without a second flag
    /// (documented in docs/status/d3-sponsored.md).
    pub(crate) covers_fee: bool,
    /// Stable warning codes (see `docs/status/c1-signer.md` for the list).
    pub(crate) warnings: Vec<String>,
    pub(crate) tx_hex: String,
}

/// `wallet_tx_inspect` payload: the report plus the opaque session handle.
/// Serialized under the historical `reviewToken` key so the UI DTO keeps
/// its shape; the value is the session id (a session outlives a one-shot
/// token and carries no secret).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InspectOutcome {
    pub(crate) report: InspectReport,
    #[serde(rename = "reviewToken")]
    pub(crate) session_id: String,
    pub(crate) unsigned_hex: String,
    pub(crate) review_id: String,
}

/// §5.2.4 minimal local signing receipt (one JSONL line).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ReceiptLine {
    pub(crate) version: u32,
    pub(crate) review_id: String,
    pub(crate) chain_id: u32,
    /// Address that produced the signature.
    pub(crate) role: String,
    pub(crate) signed_at: u64,
    pub(crate) stage: String,
}

/// Result of a successful [`append_signature`]. The fields are the
/// §6.2.5/§5.2.4 result surface (tests assert them now; the OS harness and
/// later waves consume them through the command layer), so the bin target
/// itself does not read every one yet — removed at T11 like the pipeline
/// allows above.
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub(crate) struct AppendOutcome {
    pub(crate) bytes: Vec<u8>,
    pub(crate) stage: Stage,
    pub(crate) signatures_done: usize,
    pub(crate) signatures_missing: usize,
    pub(crate) review_short_code: String,
}

/// Result of a successful [`merge_sessions`] (same forward-surface note as
/// [`AppendOutcome`]).
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub(crate) struct MergeOutcome {
    pub(crate) bytes: Vec<u8>,
    pub(crate) stage: Stage,
}

/// The user's decision from the native confirm window (phase 2), handed
/// into the phase-3 critical section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfirmStep {
    Confirmed,
    Cancelled,
}

/// Export payload: bound shells re-serialize as the §5.1 document; raw
/// sessions output raw transaction hex (§5.3 "purely raw input outputs a raw transaction body by default";
/// the `.hachex` suffix is a new local convention, recorded in the status
/// log).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ExportPayload {
    Shell(Vec<u8>),
    RawHex(String),
}

/// Map a frozen-profile policy rejection onto the wallet error codes
/// (§7.2 code granularity). Signature-verification and structural decoding
/// failures are file-format rejections at this layer.
pub(crate) fn policy_error(error: PolicyError) -> Error {
    use PolicyError as P;
    match error {
        P::ChainMismatch => Error::ChainMismatch,
        P::TxTooLarge => Error::TxTooLarge,
        P::TimeFuture | P::TimeStale => Error::TxExpired,
        P::UnsupportedAction(_) | P::ActionShape(_) => Error::UnsupportedAction,
        P::UnsignedMismatch(_) => Error::UnsignedMismatch,
        P::DuplicateSignature => Error::DuplicateSignature,
        P::UnknownSigner(_) => Error::NonSignerAccount,
        P::InsufficientBalance => Error::InsufficientBalance,
        P::Internal(_) => Error::IoFailed,
        // Amount/fee/address/decode/signature-verify rejections have no
        // dedicated §7.2 code; they are all "format error".
        P::AmountFormat(_)
        | P::AmountOverflow
        | P::AmountNotPositive
        | P::FeeOverCap
        | P::TimestampRange
        | P::AddressPolicy(_)
        | P::SelfTransfer
        | P::TxFormat(_)
        | P::SignatureInvalid(_) => Error::TxFormat,
    }
}

// ---------------------------------------------------------------------------
// session
// ---------------------------------------------------------------------------

/// Shell metadata kept from the import document (genesis declaration and
/// draft binding). The LIVE stage is always recomputed from the actual
/// signatures, never adopted from the document.
#[derive(Clone, Debug)]
struct ShellMeta {
    genesis_hash: [u8; 32],
    draft_id: Option<[u8; 16]>,
}

/// Post-append / post-merge state: the new authoritative bytes with their
/// own re-verified review. The stage is always recomputed from the review,
/// and the signing time lives in the §5.2.4 receipt.
#[derive(Clone, Debug)]
struct ResultState {
    bytes: Vec<u8>,
    review: TxReview,
}

/// One B-machine signing session. Holds the frozen import bytes, the
/// immutable review snapshot of those bytes, and (after a successful
/// append or merge) the verified result bytes. Never holds a decrypted
/// secret; everything here dies with the process (§5.2.4).
#[derive(Clone, Debug)]
pub(crate) struct SigningSession {
    id: [u8; 16],
    /// The frozen local profile this session is reviewed under: the local
    /// chain identity relabelled with the SHA-INFERRED profile name (hac-v1
    /// or hac-sponsored-v1; §5.3).
    profile: ChainProfile,
    /// Original transaction bytes from the single import read (§6.2.1).
    frozen_bytes: Vec<u8>,
    from_file: bool,
    created_locally: bool,
    shell: Option<ShellMeta>,
    /// Review of `frozen_bytes` (§6.2.1 snapshot).
    snapshot: TxReview,
    /// Clock reading captured at open (time-skew display only).
    captured_now: u64,
    utc_offset_seconds: i32,
    warnings: Vec<&'static str>,
    /// Records an exported result. A completed result cannot be signed
    /// again; an exported unsigned or partial handoff can still receive
    /// a missing signer's separately authorized signature.
    exported: bool,
    current: Option<ResultState>,
}

/// Stable warning codes surfaced in [`InspectReport::warnings`].
pub(crate) mod warnings {
    pub(crate) const RAW_HEX_UNBOUND: &str = "raw_hex_unbound";
    pub(crate) const UNBOUND_DRAFT: &str = "unbound_draft";
    pub(crate) const DUPLICATE_RECEIPT: &str = "duplicate_receipt";
    pub(crate) const CLOCK_BEHIND: &str = "clock_behind";
    pub(crate) const SIGNING_EXPIRED: &str = "signing_expired";
    pub(crate) const RECEIPT_UNRECORDED: &str = "receipt_unrecorded";
}

/// Open a session from either §5.3 entry point (§6.2.1): strict parse,
/// shape inference of the unique allowed profile, full review under that
/// profile, then freeze the ORIGINAL bytes. `profile` is the B-selected
/// local chain configuration; its NAME is replaced by the inferred one
/// (§5.3 infer the only allowed configuration — the wire shape decides, never the shell). A
/// file shell's declared profile is only consistency-checked against the
/// inference (a mismatched declaration is a format error). `id` is the
/// caller's randomly generated session id. A receipt match only adds a
/// warning (§5.2.4 duplicate-signing hint); it never blocks the review.
pub(crate) fn open_session(
    source: TxSource,
    profile: ChainProfile,
    now_unix: u64,
    utc_offset_seconds: i32,
    id: [u8; 16],
    receipts: &ReceiptStore,
) -> Result<SigningSession> {
    let created_locally = matches!(&source, TxSource::LocalDraft(_));
    let (frozen_bytes, from_file, shell, declared) = match source {
        TxSource::File(document) => {
            let shell = handoff::parse_shell_bytes(&document, &|name: &str| {
                name == profile.name || name == PROFILE_SPONSORED_V1
            })?;
            if shell.chain_id != profile.chain_id || shell.genesis_hash != profile.genesis_hash {
                // The shell's network declaration is consistency-checked
                // against the local configuration only (§3.1).
                return Err(Error::ChainMismatch);
            }
            let declared = Some((shell.profile.clone(), shell.stage));
            (
                shell.tx_bytes.clone(),
                true,
                Some(ShellMeta {
                    genesis_hash: shell.genesis_hash,
                    draft_id: shell.draft_id,
                }),
                declared,
            )
        }
        TxSource::RawHex(text) => {
            let bytes = handoff::from_raw_hex(&text, profile.max_tx_bytes)?;
            (bytes, false, None, None)
        }
        TxSource::LocalDraft(bytes) => (
            bytes,
            false,
            Some(ShellMeta {
                genesis_hash: profile.genesis_hash,
                draft_id: None,
            }),
            None,
        ),
    };
    // §5.3: infer the unique allowed profile from the decoded shape; an
    // undecodable or foreign shape falls back to hac-v1 review, which
    // returns the precise structural rejection.
    let inferred = infer_profile_name(&frozen_bytes).unwrap_or(profile.name);
    if (profile.name == super::profile::MAINNET) != (inferred == super::profile::MAINNET) {
        return Err(Error::ChainMismatch);
    }
    let session_profile = profile.with_profile_name(inferred);
    if let Some((declared_profile, _)) = &declared {
        if declared_profile != inferred {
            // Declaration and bytes disagree: reject without reinterpreting
            // the document (§5.3 no automatic shell-stripping retry).
            return Err(Error::TxFormat);
        }
    }
    // The single decode pipeline: the review is recomputed from the raw
    // bytes alone — nothing is adopted from the shell or the UI (§5.3).
    let snapshot = review_for_history(&session_profile, &frozen_bytes).map_err(policy_error)?;
    if declared
        .as_ref()
        .is_some_and(|(_, stage)| *stage != stage_of(&snapshot))
    {
        return Err(Error::TxFormat);
    }

    let mut warnings = Vec::new();
    if shell.is_none() {
        warnings.push(warnings::RAW_HEX_UNBOUND);
    } else if shell.as_ref().is_some_and(|meta| meta.draft_id.is_none()) {
        warnings.push(warnings::UNBOUND_DRAFT);
    }
    if check_tx_time(now_unix, snapshot.timestamp()) == TxTimeWindow::Future {
        // Dated ahead of this machine's clock: hint at clock skew (§3.1.5).
        // Never a rejection on B; submission is A's gate.
        warnings.push(warnings::CLOCK_BEHIND);
    }
    if tx_time_signable(now_unix, snapshot.timestamp()).is_err() {
        warnings.push(warnings::SIGNING_EXPIRED);
    }
    match receipts.contains(&review_id_hex(&session_profile, &snapshot)) {
        Ok(true) => warnings.push(warnings::DUPLICATE_RECEIPT),
        Ok(false) => {}
        Err(_) => warnings.push(warnings::RECEIPT_UNRECORDED),
    }

    Ok(SigningSession {
        id,
        profile: session_profile,
        frozen_bytes,
        from_file,
        created_locally,
        shell,
        snapshot,
        captured_now: now_unix,
        utc_offset_seconds,
        warnings,
        exported: false,
        current: None,
    })
}

impl SigningSession {
    pub(crate) fn id_hex(&self) -> String {
        hex::encode(self.id)
    }

    pub(crate) fn mark_exported(&mut self) {
        self.exported = true;
    }

    /// The authoritative review: the post-append/merge review once a
    /// result exists, otherwise the frozen import snapshot.
    fn review(&self) -> &TxReview {
        match &self.current {
            Some(state) => &state.review,
            None => &self.snapshot,
        }
    }

    /// The authoritative transaction bytes (see [`SigningSession::review`]).
    pub(crate) fn bytes(&self) -> &[u8] {
        match &self.current {
            Some(state) => &state.bytes,
            None => &self.frozen_bytes,
        }
    }

    /// Live stage recomputed from the actual signature state (§6.2.5).
    pub(crate) fn stage(&self) -> Stage {
        stage_of(self.review())
    }

    /// The full 64-hex review fingerprint of the live bytes.
    pub(crate) fn review_id_hex(&self) -> String {
        review_id_hex(&self.profile, self.review())
    }

    /// The grouped 12-hex short code (§5.1: locate the same transaction on
    /// both machines; never a proof of authenticity).
    pub(crate) fn review_short_code(&self) -> String {
        self.review_id_hex()[..12].to_owned()
    }

    /// The §6.1/§6.2 public snapshot for the UI (and `wallet_tx_append`'s
    /// return value after a successful append).
    pub(crate) fn inspect_outcome(&self) -> InspectOutcome {
        let review = self.review();
        let review_id = self.review_id_hex();
        let done: Vec<String> = review
            .signatures()
            .iter()
            .map(|item| item.address.to_readable())
            .collect();
        let missing: Vec<String> = review
            .required()
            .iter()
            .filter(|addr| {
                !review
                    .signatures()
                    .iter()
                    .any(|item| &item.address == *addr)
            })
            .map(|addr| addr.to_readable())
            .collect();
        let report = InspectReport {
            review_short_code: self.review_short_code(),
            profile: self.profile.name,
            draft_id: self
                .shell
                .as_ref()
                .and_then(|meta| meta.draft_id)
                .map(hex::encode),
            source_is_file: self.from_file,
            created_locally: self.created_locally,
            chain_id: review.chain_id().to_string(),
            genesis_hash: hex::encode(self.genesis_hash()),
            // §6.1 asset source / fee payer: hac-v1 names the main twice; the
            // sponsored profile names S (sender) and F (main) separately.
            payer: review.sender().to_readable(),
            fee_payer: review.main().to_readable(),
            recipient: review.recipient().to_readable(),
            amount_zhu: amount_zhu_string(review.amount()),
            fee_zhu: amount_zhu_string(review.fee()),
            timestamp_sec: review.timestamp(),
            signatures_done: done,
            signatures_missing: missing,
            stage: stage_of(review).as_str(),
            covers_fee: self.covers_fee(),
            warnings: self.warnings.iter().map(|w| (*w).to_owned()).collect(),
            tx_hex: hex::encode(self.bytes()),
        };
        InspectOutcome {
            report,
            session_id: self.id_hex(),
            unsigned_hex: hex::encode(review.unsigned_bytes()),
            review_id,
        }
    }

    fn genesis_hash(&self) -> [u8; 32] {
        match &self.shell {
            Some(meta) => meta.genesis_hash,
            None => self.profile.genesis_hash,
        }
    }

    /// True when the ASSET SOURCE's signature binds the fee (§6.1 "this authorization"):
    /// a type-2 main signature always covers the fee (§3.3), so the payer
    /// authorization is fee-bound exactly when the asset source IS the main
    /// — hac-v1. For hac-sponsored-v1 the sender S signs `hash`, so S's
    /// authorization does NOT bind the fee ("this signature does not bind the fee amount") while
    /// the fee payer F's own signature always does.
    fn covers_fee(&self) -> bool {
        let review = self.review();
        review.sender() == review.main()
    }

    /// The §6.2.3 full payment semantics for the native confirm window.
    /// Built from the immutable snapshot right before the window opens;
    /// the critical section re-derives everything it acts on.
    pub(crate) fn confirm_payload(&self, account_id: &str) -> Result<ConfirmTxPayload> {
        let review = self.review();
        let selected = Address::from_readable(account_id, sdk::mainnet_address_policy().context())
            .map_err(|_| Error::NonSignerAccount)?;
        if !review.required().contains(&selected)
            || review
                .signatures()
                .iter()
                .any(|item| item.address == selected)
        {
            return Err(Error::NonSignerAccount);
        }
        let mut payload =
            confirmation_payload_for_review(&self.profile, review, self.bytes(), self.captured_now);
        payload.source_is_file = self.from_file;
        payload.created_locally = self.created_locally;
        payload.authorized_signer = Some(selected.to_readable());
        payload.covers_fee = selected == review.main();
        if self.utc_offset_seconds.abs_diff(0) <= 24 * 60 * 60 {
            payload.timestamp_local = Some(format_civil(
                review.timestamp() as i64 + self.utc_offset_seconds as i64,
            ));
        }
        payload.duplicate_receipt = self.warnings.contains(&warnings::DUPLICATE_RECEIPT);
        payload.unbound_draft = self.warnings.contains(&warnings::UNBOUND_DRAFT)
            || self.warnings.contains(&warnings::RAW_HEX_UNBOUND);
        Ok(payload)
    }

    /// Export suffix for the live stage (§6.2.5: the stage decides; an
    /// incomplete transaction can only ever export as unsigned/partial).
    pub(crate) fn export_suffix(&self) -> Result<&'static str> {
        if self.shell.is_some() {
            let stage = self.stage();
            handoff::validate_stage(self.profile.name, stage)?;
            Ok(handoff::suffix_for(stage))
        } else {
            Ok(".hachex")
        }
    }

    /// Export payload + suffix (§6.2.5/§5.2.4). Re-export of the same
    /// result is allowed; exporting never re-signs or mutates the session.
    pub(crate) fn export_payload(&self) -> Result<(ExportPayload, &'static str)> {
        if let Some(meta) = &self.shell {
            let stage = self.stage();
            handoff::validate_stage(self.profile.name, stage)?;
            let shell = TxShell {
                profile: self.profile.name.to_owned(),
                stage,
                chain_id: self.review().chain_id(),
                genesis_hash: meta.genesis_hash,
                draft_id: meta.draft_id,
                tx_bytes: self.bytes().to_vec(),
            };
            Ok((
                ExportPayload::Shell(shell.to_shell_bytes()?),
                handoff::suffix_for(stage),
            ))
        } else {
            Ok((ExportPayload::RawHex(hex::encode(self.bytes())), ".hachex"))
        }
    }

    #[cfg(test)]
    /// Test hook: replace the frozen bytes AFTER an authorization, to
    /// simulate a snapshot change between the confirm window and the
    /// critical section (§6.2.4 re-check).
    pub(crate) fn test_replace_bytes(&mut self, bytes: Vec<u8>) {
        self.frozen_bytes = bytes;
    }
}

/// Build the native payment review from the authoritative transaction
/// review. The offline caller adds the selected signer; the online
/// broadcast dialog adds its verified destination node.
pub(crate) fn confirmation_payload_for_review(
    profile: &ChainProfile,
    review: &TxReview,
    bytes: &[u8],
    now_unix: u64,
) -> ConfirmTxPayload {
    let review_id_hex = review_id_hex(profile, review);
    let amount_zhu = review
        .amount()
        .to_zhu_u128_exact()
        .expect("review validates amount");
    let fee_zhu = review
        .fee()
        .to_zhu_u128_exact()
        .expect("review validates fee");
    let total_zhu = amount_zhu
        .checked_add(fee_zhu)
        .expect("review validates total");
    ConfirmTxPayload {
        source_is_file: false,
        created_locally: false,
        review_code: review_id_hex[..12].to_owned(),
        review_id_hex,
        tx_hex: hex::encode(bytes),
        chain_id: review.chain_id().to_string(),
        genesis_hex: hex::encode(profile.genesis_hash),
        timestamp_utc: format_civil(review.timestamp() as i64),
        timestamp_local: None,
        clock_skew_seconds: (review.timestamp() as i64).saturating_sub(now_unix as i64),
        fee_payer: review.main().to_readable(),
        payer: review.sender().to_readable(),
        recipient: review.recipient().to_readable(),
        amount_hac: format_hac(review.amount()),
        amount_unit: unit_form(review.amount()),
        fee_hac: format_hac(review.fee()),
        fee_unit: unit_form(review.fee()),
        total_hac: format_zhu(total_zhu),
        covers_fee: false,
        authorized_signer: None,
        broadcast_source: None,
        high_fee: fee_zhu > amount_zhu / 100,
        actions: vec![
            ConfirmTxPayload::chain_allow(review.chain_id()),
            ConfirmTxPayload::transfer(
                review.sender().to_readable(),
                review.recipient().to_readable(),
                format_hac(review.amount()),
            ),
        ],
        signed_done: review
            .signatures()
            .iter()
            .map(|item| item.address.to_readable())
            .collect(),
        signed_missing: review
            .required()
            .iter()
            .filter(|addr| {
                !review
                    .signatures()
                    .iter()
                    .any(|item| &item.address == *addr)
            })
            .map(|addr| addr.to_readable())
            .collect(),
        duplicate_receipt: false,
        unbound_draft: false,
        future_dated: review.timestamp() > now_unix,
    }
}

fn stage_of(review: &TxReview) -> Stage {
    if review.complete() {
        Stage::Signed
    } else if review.signatures().is_empty() {
        Stage::Unsigned
    } else {
        Stage::Partial
    }
}

fn review_id_hex(profile: &ChainProfile, review: &TxReview) -> String {
    hex::encode(handoff::compute_review_id(
        profile.name,
        review.chain_id(),
        &profile.genesis_hash,
        review.unsigned_bytes(),
    ))
}

fn amount_zhu_string(amount: &field::Amount) -> String {
    amount
        .to_zhu_u128_exact()
        .map(|zhu| zhu.to_string())
        .unwrap_or_default()
}

/// Exact zhu → decimal HAC rendering (§3.2: integer math only).
fn format_zhu(zhu: u128) -> String {
    let whole = (zhu / 100_000_000).to_string();
    let frac = zhu % 100_000_000;
    if frac == 0 {
        whole
    } else {
        format!("{whole}.{:08}", frac)
            .trim_end_matches('0')
            .to_owned()
    }
}

/// `YYYY-MM-DD HH:MM:SS` from Unix seconds (proleptic Gregorian; no clock,
/// no timezone database — the local offset is an injected parameter).
fn format_civil(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

// ---------------------------------------------------------------------------
// authorization token (§6.2.2)
// ---------------------------------------------------------------------------

/// One pending authorization (§6.2.2). Stored in the wallet state, one at
/// a time — a new authorize replaces the previous token, matching the P1
/// preview semantics. The token is an in-process capability only; it never
/// crosses IPC and is zeroized when dropped.
#[derive(Clone)]
pub(crate) struct PendingAuth {
    /// The opaque capability value; it exists so the binding is a real
    /// random secret (§6.2.2) and is never compared or exported — hence
    /// "unread" outside its construction (removed at T11).
    #[allow(dead_code)]
    pub(crate) token: Zeroizing<[u8; 32]>,
    pub(crate) session_id: [u8; 16],
    /// Vault account id (canonical address string).
    pub(crate) account_id: String,
    pub(crate) account_address: Address,
    pub(crate) window: &'static str,
    /// Session-book generation at authorize time (bumped by every
    /// revoke-all, such as a re-import or a wallet lock).
    pub(crate) generation: u64,
    pub(crate) vault_revision: u64,
    pub(crate) chain_id: u32,
    /// SHA-256 over the FULL current transaction bytes including existing
    /// signatures — the snapshot-unchanged proof (§6.2.3).
    pub(crate) tx_bytes_hash: [u8; 32],
    pub(crate) expires_at_unix: u64,
}

impl std::fmt::Debug for PendingAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingAuth")
            .field("session_id", &hex::encode(self.session_id))
            .field("account_id", &self.account_id)
            .field("window", &self.window)
            .field("generation", &self.generation)
            .field("vault_revision", &self.vault_revision)
            .field("chain_id", &self.chain_id)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish_non_exhaustive()
    }
}

/// Caller-injected authorization context (pure-module rule: clock value,
/// registry generation and the window label come from the command layer).
#[derive(Clone, Copy, Debug)]
pub(crate) struct AuthContext {
    pub(crate) now_unix: u64,
    pub(crate) generation: u64,
    pub(crate) window: &'static str,
}

/// Phase 1 (§6.2.2): issue the limited authorization for one signing
/// account. The vault must be unlocked; the account must be a vault
/// SIGNING account (watch accounts may inspect, never authorize), its
/// address must sit in the required set and must not have signed yet.
/// `token` is caller-generated randomness (32 bytes).
pub(in crate::wallet) fn authorize_append(
    pending: &mut Option<PendingAuth>,
    session: &SigningSession,
    unlocked: &Unlocked,
    account_id: &str,
    context: AuthContext,
    token: [u8; 32],
) -> Result<()> {
    if session.exported && session.review().complete() {
        return Err(Error::ExpiredPreview);
    }
    // The account id namespace is the canonical address string (P1
    // convention); canonicalize before matching.
    let account_id = checked_address(account_id)?;
    let address = Address::from_readable(&account_id, sdk::mainnet_address_policy().context())
        .map_err(|_| Error::InvalidAccount)?;
    // Watch accounts may inspect but never authorize (§6.2.2).
    if !unlocked.contains(&account_id) {
        return Err(Error::NonSignerAccount);
    }
    let review = session.review();
    tx_time_signable(context.now_unix, review.timestamp()).map_err(policy_error)?;
    if !review.required().contains(&address) {
        return Err(Error::NonSignerAccount);
    }
    if review
        .signatures()
        .iter()
        .any(|item| item.address == address)
    {
        return Err(Error::DuplicateSignature);
    }
    *pending = Some(PendingAuth {
        token: Zeroizing::new(token),
        session_id: session.id,
        account_id,
        account_address: address,
        window: context.window,
        generation: context.generation,
        vault_revision: unlocked.revision(),
        chain_id: review.chain_id(),
        tx_bytes_hash: bytes_hash(session.bytes()),
        expires_at_unix: context.now_unix.saturating_add(AUTH_TTL_SECS),
    });
    Ok(())
}

// ---------------------------------------------------------------------------
// append: the §6.2.4 critical section
// ---------------------------------------------------------------------------

/// Phase 3 (§6.2.3/§6.2.4): consume the authorization, add exactly one
/// verified signature, publish into the session. Every binding is
/// re-checked here — after the confirm window, nothing between phase 1
/// and this call is trusted:
///
/// - token: window/generation/revision/expiry/session alive;
/// - snapshot: the full current bytes hash must still match (a re-import,
///   a merge or any byte change fails with [`Error::UnsignedMismatch`]);
/// - decision: only an explicit confirm proceeds;
/// - secret: fetched from the vault ONLY inside this call, the public
///   address is re-derived from it and compared (§6.2.4 check);
/// - output: temporary builder + `push_sign_checked`, any failure destroys
///   the builder and returns before the session is touched, so a
///   cancelled, expired, locked or failed append can never yield bytes.
pub(in crate::wallet) fn append_signature(
    session: &mut SigningSession,
    auth: PendingAuth,
    unlocked: &Unlocked,
    now_unix: u64,
    generation: u64,
    step: ConfirmStep,
    receipts: &ReceiptStore,
) -> Result<AppendOutcome> {
    // --- token binding re-checks ------------------------------------------
    if auth.window != WINDOW_OFFLINE
        || auth.session_id != session.id
        || auth.generation != generation
        || auth.vault_revision != unlocked.revision()
        || now_unix >= auth.expires_at_unix
    {
        return Err(Error::ExpiredPreview);
    }
    if session.exported && session.review().complete() {
        return Err(Error::ExpiredPreview);
    }
    if auth.chain_id != session.review().chain_id() {
        return Err(Error::ChainMismatch);
    }
    if bytes_hash(session.bytes()) != auth.tx_bytes_hash {
        // The snapshot moved after the authorization (re-import, merge,
        // tampered bytes): refuse instead of signing the wrong thing.
        return Err(Error::UnsignedMismatch);
    }
    if step != ConfirmStep::Confirmed {
        // Explicit cancel (or a non-confirming window close): the token is
        // consumed (moved in) and nothing is produced (§6.2.4).
        return Err(Error::Cancelled);
    }
    let old_review = session.review().clone();
    tx_time_signable(now_unix, old_review.timestamp()).map_err(policy_error)?;
    let address = auth.account_address;
    // --- account re-checks (post-prompt) -----------------------------------
    if !old_review.required().contains(&address) {
        return Err(Error::NonSignerAccount);
    }
    if old_review
        .signatures()
        .iter()
        .any(|item| item.address == address)
    {
        return Err(Error::DuplicateSignature);
    }

    // --- vault secret, only inside the call (§6.2.4) ------------------------
    let secret = unlocked.signing_secret(&auth.account_id)?;
    // Re-derive the public identity from the secret and compare with the
    // authorized account before any signature exists.
    let identity = public_identity(&secret).map_err(Error::from)?;
    if identity.address != auth.account_id {
        return Err(Error::InvalidAccount);
    }
    let old_bytes = session.bytes().to_vec();
    let sign_result = sign_once(
        &old_bytes,
        &old_review,
        &secret,
        &address,
        &session.profile,
        now_unix,
    );
    // `secret` and every derived copy die with this call; nothing
    // sensitive is stored on the session.
    drop(secret);
    let (new_bytes, new_review) = sign_result?;

    // --- publish + receipt (§6.2.4/§5.2.4) ----------------------------------
    let stage = stage_of(&new_review);
    let outcome = AppendOutcome {
        review_short_code: review_id_hex(&session.profile, &new_review)[..12].to_owned(),
        signatures_done: new_review.signatures().len(),
        signatures_missing: new_review.required().len() - new_review.signatures().len(),
        stage,
        bytes: new_bytes.clone(),
    };
    session.current = Some(ResultState {
        bytes: new_bytes,
        review: new_review,
    });
    session.exported = false;
    let receipt = ReceiptLine {
        version: 1,
        review_id: session.review_id_hex(),
        chain_id: session.review().chain_id(),
        role: auth.account_id,
        signed_at: now_unix,
        stage: stage.as_str().to_owned(),
    };
    if receipts.record(&receipt).is_err() {
        // The signature stands; the missing receipt surfaces as a warning
        // (the duplicate-signing hint depends on it).
        session.warnings.push(warnings::RECEIPT_UNRECORDED);
    }
    Ok(outcome)
}

/// Build ONE new signature for `address` over the per-role digest and
/// verify it onto a temporary builder (§6.2.4): the builder lives only
/// inside this function, any failure destroys it and returns before the
/// caller publishes, and the returned bytes pass the full re-review (old
/// signatures byte-preserved in order, exactly one item added, unsigned
/// identity intact).
fn sign_once(
    current_bytes: &[u8],
    old_review: &TxReview,
    secret: &[u8; 32],
    address: &Address,
    profile: &ChainProfile,
    now_unix: u64,
) -> Result<(Vec<u8>, TxReview)> {
    let old_tx = sdk::decode_transaction(current_bytes, sdk::mainnet_address_policy().context())
        .map_err(|_| Error::TxFormat)?;
    let old_signs: Vec<SignBytes> = sign_items(&old_tx);

    // The P1 account path accepts the entire valid scalar range. Reuse
    // that key parser and shared secp256k1 context; the role digest is
    // still selected by the protocol, not by the wallet.
    let digest: Hash = sign_hash_for(&old_tx, address);
    let new_sign = sign_transaction_digest(secret, &digest, address).map_err(Error::from)?;

    // Pre-check replacement semantics (§6.3: never run an inserting path
    // that could overwrite an existing public key without checking first).
    if old_tx
        .signs()
        .iter()
        .any(|sign| sign.publickey.as_array() == new_sign.publickey.as_array())
    {
        return Err(Error::DuplicateSignature);
    }

    // Temporary builder: any failure below destroys it (the value drops at
    // the end of this block) and nothing is published.
    let new_bytes = {
        let mut builder = TxBuilder::<sdk::SdkAction, sdk::PreludeStub>::from_transaction(old_tx);
        builder
            .push_sign_checked(new_sign, &sdk::mainnet_address_policy())
            .map_err(|_| Error::TxFormat)?;
        sdk::txbuild::encode_transaction(&builder.build())
    };

    // --- verification before publication (§6.2.4) ---------------------------
    let new_tx = sdk::decode_transaction(&new_bytes, sdk::mainnet_address_policy().context())
        .map_err(|_| Error::TxFormat)?;
    let new_signs: Vec<SignBytes> = sign_items(&new_tx);
    if new_signs.len() != old_signs.len() + 1 {
        return Err(Error::UnsignedMismatch);
    }
    // Old signatures byte-preserved, in the original order.
    if new_signs[..old_signs.len()] != old_signs[..] {
        return Err(Error::UnsignedMismatch);
    }
    // Byte-exact re-review under the same frozen profile, against the
    // live caller clock (§3.1.5: no new signatures outside the window).
    let new_review = review_for_profile(profile, &new_bytes, now_unix).map_err(policy_error)?;
    if new_review.unsigned_bytes() != old_review.unsigned_bytes() {
        return Err(Error::UnsignedMismatch);
    }
    if new_review.signatures().len() != old_signs.len() + 1 {
        return Err(Error::UnsignedMismatch);
    }
    Ok((new_bytes, new_review))
}

fn sign_items(tx: &sdk::SdkTransaction) -> Vec<SignBytes> {
    tx.signs()
        .iter()
        .map(|sign| (*sign.publickey.as_array(), *sign.signature.as_array()))
        .collect()
}

fn bytes_hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

// ---------------------------------------------------------------------------
// merge (§6.3, keyless — V08 groundwork, generic over the sign lists)
// ---------------------------------------------------------------------------

/// (public key, signature) pair behind one verified sign item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SigBytes {
    pub(crate) public_key: [u8; 33],
    pub(crate) signature: [u8; 64],
}

impl SigBytes {
    fn from_bytes(pair: SignBytes) -> Self {
        Self {
            public_key: pair.0,
            signature: pair.1,
        }
    }

    fn to_sign(self) -> Sign {
        Sign {
            publickey: Fixed::from(self.public_key),
            signature: Fixed::from(self.signature),
        }
    }
}

/// Combine two VERIFIED sign lists (§6.3 parallel merge): base order kept, cross-
/// file identical signatures are idempotent, the same signer with
/// different signature bytes is a hard [`Error::HandoffConflict`], and a
/// duplicate inside one input file is rejected outright (§6.3 duplicates within
/// a source file are always rejected; the review layer already enforces this — the check
/// below defends the combination itself).
pub(crate) fn merge_sign_lists(base: &[SigBytes], incoming: &[SigBytes]) -> Result<Vec<SigBytes>> {
    for list in [base, incoming] {
        for (index, item) in list.iter().enumerate() {
            if list[..index]
                .iter()
                .any(|kept| kept.public_key == item.public_key)
            {
                return Err(Error::DuplicateSignature);
            }
        }
    }
    let mut combined = base.to_vec();
    for item in incoming {
        match combined
            .iter()
            .find(|kept| kept.public_key == item.public_key)
        {
            Some(kept) if kept.signature == item.signature => continue,
            Some(_) => return Err(Error::HandoffConflict),
            None => combined.push(*item),
        }
    }
    Ok(combined)
}

/// Shared keyless wire merge for both wallet modes. Wrapper chain identity
/// and draft bindings are checked by the caller. Aged handoffs remain
/// mergeable: no new signature is produced.
pub(crate) fn merge_signed_bytes(
    profile: &ChainProfile,
    existing: &[u8],
    incoming: &[u8],
    _now_unix: u64,
) -> Result<Vec<u8>> {
    let base_review = review_for_history(profile, existing).map_err(policy_error)?;
    let incoming_review = review_for_history(profile, incoming).map_err(policy_error)?;
    if base_review.unsigned_bytes() != incoming_review.unsigned_bytes()
        || base_review.id() != incoming_review.id()
        || base_review.hash() != incoming_review.hash()
    {
        if base_review.fee() != incoming_review.fee() {
            return Err(Error::FeeChanged);
        }
        return Err(Error::HandoffConflict);
    }

    let base_tx = sdk::decode_transaction(existing, sdk::mainnet_address_policy().context())
        .map_err(|_| Error::TxFormat)?;
    let base_signs: Vec<SigBytes> = sign_items(&base_tx)
        .into_iter()
        .map(SigBytes::from_bytes)
        .collect();
    let incoming_tx = sdk::decode_transaction(incoming, sdk::mainnet_address_policy().context())
        .map_err(|_| Error::TxFormat)?;
    let incoming_signs: Vec<SigBytes> = sign_items(&incoming_tx)
        .into_iter()
        .map(SigBytes::from_bytes)
        .collect();
    let combined = merge_sign_lists(&base_signs, &incoming_signs)?;
    let mut builder = TxBuilder::<sdk::SdkAction, sdk::PreludeStub>::from_transaction(base_tx);
    // Existing items were already validated; only append missing entries.
    for item in &combined[base_signs.len()..] {
        builder
            .push_sign_checked(item.to_sign(), &sdk::mainnet_address_policy())
            .map_err(|_| Error::TxFormat)?;
    }
    let merged = sdk::txbuild::encode_transaction(&builder.build());
    let reviewed = review_for_history(profile, &merged).map_err(policy_error)?;
    let merged_tx = sdk::decode_transaction(&merged, sdk::mainnet_address_policy().context())
        .map_err(|_| Error::TxFormat)?;
    let expected: Vec<SignBytes> = combined
        .iter()
        .map(|item| (item.public_key, item.signature))
        .collect();
    if sign_items(&merged_tx) != expected
        || reviewed.unsigned_bytes() != base_review.unsigned_bytes()
    {
        return Err(Error::UnsignedMismatch);
    }
    Ok(merged)
}

/// Keyless merge of two sessions over the SAME unsigned transaction
/// (§6.3): same profile/chain/genesis, byte-identical unsigned bytes,
/// explicit draft-binding rules (two non-null ids must match; any unbound
/// side requires `confirm_unbound`; the output inherits the BASE
/// binding), every signature re-verified on both sides, base order kept.
/// Any builder failure destroys the temporary builder and fails the merge.
pub(crate) fn merge_sessions(
    base: &mut SigningSession,
    incoming: &SigningSession,
    now_unix: u64,
    confirm_unbound: bool,
) -> Result<MergeOutcome> {
    if base.profile.name != incoming.profile.name {
        return Err(Error::TxFormat);
    }
    let base_review = base.review();
    let incoming_review = incoming.review();
    if base_review.chain_id() != incoming_review.chain_id()
        || base.genesis_hash() != incoming.genesis_hash()
    {
        return Err(Error::ChainMismatch);
    }
    if base_review.unsigned_bytes() != incoming_review.unsigned_bytes() {
        // §6.3 (Desktop refuses to merge or return any version with a changed fee): F may legitimately
        // change the fee and re-sign per protocol (F's digest covers the
        // fee, S's does not), but THIS wallet refuses to merge or forward
        // such a version — merging needs byte-identical unsigned bodies,
        // and a fee change means a different draft. Documented as a WALLET
        // policy, not a protocol limit (docs/status/d3-sponsored.md).
        if base_review.fee() != incoming_review.fee() {
            return Err(Error::FeeChanged);
        }
        return Err(Error::HandoffConflict);
    }
    // Draft binding rules (§6.3): two non-null ids must be equal; if
    // either side is unbound the caller must have confirmed explicitly;
    // the output inherits the base binding (nothing to copy — the result
    // stays on the base session).
    let base_draft = base.shell.as_ref().and_then(|meta| meta.draft_id);
    let incoming_draft = incoming.shell.as_ref().and_then(|meta| meta.draft_id);
    match (base_draft, incoming_draft) {
        (Some(a), Some(b)) if a != b => return Err(Error::DraftConflict),
        (None, _) | (_, None) if !confirm_unbound => return Err(Error::DraftConflict),
        _ => {}
    }
    let merged_bytes = merge_signed_bytes(&base.profile, base.bytes(), incoming.bytes(), now_unix)?;
    let merged_review = review_for_history(&base.profile, &merged_bytes).map_err(policy_error)?;
    let stage = stage_of(&merged_review);
    base.current = Some(ResultState {
        bytes: merged_bytes.clone(),
        review: merged_review,
    });
    base.exported = false;
    Ok(MergeOutcome {
        bytes: merged_bytes,
        stage,
    })
}

// ---------------------------------------------------------------------------
// session registry (§6.2.1: WalletState book, revoke-all on re-import/lock)
// ---------------------------------------------------------------------------

/// Live sessions of the offline wallet, keyed by session id, with the
/// generation counter tokens bind to. Revoked sessions are removed;
/// re-imports and wallet locks clear the whole book and bump the
/// generation so outstanding tokens stop validating.
#[derive(Default)]
pub(crate) struct SessionBook {
    sessions: Vec<SigningSession>,
    generation: u64,
}

impl SessionBook {
    pub(crate) fn new() -> Self {
        Self {
            sessions: Vec::new(),
            generation: 1,
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Revoke every live session (file re-import, wallet lock, §6.2.1/
    /// §6.2.4) and invalidate all outstanding tokens.
    pub(crate) fn revoke_all(&mut self) {
        self.sessions.clear();
        self.generation = self.generation.saturating_add(1);
    }

    /// Insert a freshly opened session. Callers revoke all sessions first
    /// (a new import replaces every live session).
    pub(crate) fn insert(&mut self, session: SigningSession) {
        self.sessions.push(session);
    }

    pub(crate) fn get(&self, id: &str) -> Result<&SigningSession> {
        let id = parse_session_id(id)?;
        self.sessions
            .iter()
            .find(|session| session.id == id)
            .ok_or(Error::NotFound)
    }

    pub(crate) fn get_mut(&mut self, id: &str) -> Result<&mut SigningSession> {
        let id = parse_session_id(id)?;
        self.sessions
            .iter_mut()
            .find(|session| session.id == id)
            .ok_or(Error::NotFound)
    }

    /// Revoke one session; unknown ids are tolerated (cancel is
    /// idempotent). Returns whether a session was removed.
    pub(crate) fn revoke(&mut self, id: &str) -> bool {
        match parse_session_id(id) {
            Ok(id) => {
                let before = self.sessions.len();
                self.sessions.retain(|session| session.id != id);
                before != self.sessions.len()
            }
            Err(_) => false,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.sessions.len()
    }
}

fn parse_session_id(id: &str) -> Result<[u8; 16]> {
    let bytes = hex::decode(id).map_err(|_| Error::NotFound)?;
    if bytes.len() != 16 || id.len() != 32 {
        return Err(Error::NotFound);
    }
    bytes.try_into().map_err(|_| Error::NotFound)
}

// ---------------------------------------------------------------------------
// receipts (§5.2.4 minimal local signing record)
// ---------------------------------------------------------------------------

/// The B machine's local signing receipts: one JSONL file under
/// `<offline wallet dir>/<RECEIPTS_DIR>/`, directory-flocked (single
/// writer), appended under an fsync, bounded reads. Owned by the signer;
/// used only for the duplicate-signing hint on re-import.
pub(crate) struct ReceiptStore {
    dir: PathBuf,
}

impl ReceiptStore {
    pub(crate) fn new(wallet_data_dir: &Path) -> Self {
        Self {
            dir: wallet_data_dir.join(RECEIPTS_DIR),
        }
    }

    /// Append one receipt atomically (dir lock + single append write +
    /// fsync). Never overwrites existing lines.
    pub(crate) fn record(&self, line: &ReceiptLine) -> Result<()> {
        let encoded = serde_json::to_vec(line).map_err(|_| Error::IoFailed)?;
        if encoded.len() > MAX_RECEIPT_LINE {
            return Err(Error::InvalidFile);
        }
        // A process interrupt may leave a torn final record. Start the
        // next append at a line boundary so that receipt remains readable.
        let mut payload = Vec::with_capacity(encoded.len() + 2);
        payload.push(b'\n');
        payload.extend_from_slice(&encoded);
        payload.push(b'\n');
        let _lock = lock_directory(&self.dir, RECEIPTS_LOCK)?;
        let path = self.dir.join(RECEIPTS_FILE);
        #[cfg(unix)]
        let mut file = {
            use rustix::fs::{open, Mode, OFlags};
            File::from(
                open(
                    &path,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::APPEND
                        | OFlags::NONBLOCK
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::RUSR | Mode::WUSR,
                )
                .map_err(|_| Error::IoFailed)?,
            )
        };
        #[cfg(not(unix))]
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|_| Error::IoFailed)?;
        if !file.metadata().map_err(|_| Error::IoFailed)?.is_file() {
            return Err(Error::InvalidFile);
        }
        file.write_all(&payload)
            .and_then(|()| file.sync_all())
            .map_err(|_| Error::IoFailed)?;
        Ok(())
    }

    /// Whether a receipt with this review fingerprint exists (§5.2.4
    /// duplicate-signing hint). Damaged lines are skipped, never fatal.
    pub(crate) fn contains(&self, review_id_hex: &str) -> Result<bool> {
        let path = self.dir.join(RECEIPTS_FILE);
        let file = match open_regular(&path) {
            Ok(file) => file,
            Err(Error::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        let mut oversized = false;
        loop {
            let buffer = reader.fill_buf().map_err(|_| Error::IoFailed)?;
            if buffer.is_empty() {
                return Ok(false);
            }
            let newline = buffer.iter().position(|byte| *byte == b'\n');
            let consumed = newline.map_or(buffer.len(), |index| index + 1);
            if !oversized {
                if line.len() + consumed > MAX_RECEIPT_LINE + 1 {
                    oversized = true;
                    line.clear();
                } else {
                    line.extend_from_slice(&buffer[..consumed]);
                }
            }
            reader.consume(consumed);
            if newline.is_some() {
                if !oversized
                    && serde_json::from_slice::<ReceiptLine>(&line)
                        .is_ok_and(|entry| entry.review_id == review_id_hex)
                {
                    return Ok(true);
                }
                line.clear();
                oversized = false;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn line_count(&self) -> Result<usize> {
        let bytes = match read_bounded(&self.dir.join(RECEIPTS_FILE), MAX_RECEIPTS_FILE) {
            Ok(bytes) => bytes,
            Err(Error::NotFound) => return Ok(0),
            Err(error) => return Err(error),
        };
        Ok(String::from_utf8(bytes)
            .map_err(|_| Error::InvalidFile)?
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count())
    }
}

// ---------------------------------------------------------------------------
// storage helpers (local copies of the P1 vault/journal patterns so
// vault.rs stays untouched; see docs/status/c1-signer.md)
// ---------------------------------------------------------------------------

/// Read an import file with the §5.1 64 KiB document cap.
pub(crate) fn read_import_file(path: &Path) -> Result<Vec<u8>> {
    let file = open_regular(path)?;
    if file.metadata().map_err(|_| Error::IoFailed)?.len() > MAX_SHELL_BYTES as u64 {
        return Err(Error::TxTooLarge);
    }
    let mut result = Vec::new();
    file.take(MAX_SHELL_BYTES as u64 + 1)
        .read_to_end(&mut result)
        .map_err(|_| Error::IoFailed)?;
    if result.len() > MAX_SHELL_BYTES {
        return Err(Error::TxTooLarge);
    }
    Ok(result)
}

fn open_regular(path: &Path) -> Result<File> {
    let meta = fs::symlink_metadata(path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => Error::NotFound,
        _ => Error::IoFailed,
    })?;
    if !meta.is_file() {
        return Err(Error::InvalidFile);
    }
    #[cfg(unix)]
    let file = {
        use rustix::fs::{open, Mode, OFlags};
        File::from(
            open(
                path,
                OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| Error::IoFailed)?,
        )
    };
    #[cfg(not(unix))]
    let file = File::open(path).map_err(|_| Error::IoFailed)?;
    if !file.metadata().map_err(|_| Error::IoFailed)?.is_file() {
        return Err(Error::InvalidFile);
    }
    Ok(file)
}

/// The native picker identifies the file format by its explicit extension.
/// A raw export can be read again; a mislabeled shell cannot downgrade to hex.
pub(crate) fn read_tx_source(path: &Path) -> Result<TxSource> {
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .ok_or(Error::InvalidFile)?;
    match extension {
        "hachex" => {
            let bytes = read_import_file(path)?;
            Ok(TxSource::RawHex(
                String::from_utf8(bytes).map_err(|_| Error::TxFormat)?,
            ))
        }
        "hacunsigned" | "hacpartial" | "hacsigned" => {
            let bytes = read_import_file(path)?;
            let shell = handoff::parse_shell_bytes(&bytes, &|name| {
                super::commands_support::chain_profile(name).is_ok()
            })?;
            if handoff::suffix_for(shell.stage).trim_start_matches('.') != extension {
                return Err(Error::TxFormat);
            }
            Ok(TxSource::File(bytes))
        }
        _ => Err(Error::InvalidFile),
    }
}

/// Publish export bytes with the §5.1 rules: temp file in the target
/// directory, fsync, NO-OVERWRITE rename, parent fsync. An existing
/// destination fails with [`Error::DestinationExists`] (the user picks a
/// new path); a rename that succeeded without a confirmed parent fsync
/// surfaces [`Error::DurabilityUnknown`] ("persistence unconfirmed", §6.2.4).
pub(crate) fn publish_export(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or(Error::IoFailed)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(|_| Error::IoFailed)?;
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
    Ok(())
}

#[cfg(test)]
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

fn lock_directory(directory: &Path, filename: &str) -> Result<File> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(directory).map_err(|_| Error::IoFailed)?;
    if !fs::symlink_metadata(directory)
        .map_err(|_| Error::IoFailed)?
        .is_dir()
    {
        return Err(Error::InvalidFile);
    }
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

// ---------------------------------------------------------------------------
// tests (V06 single-signer rows + V08 merge groundwork; the native egui
// confirm window itself is harness-verified later, see docs/status)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::tx::review::review_hac_v1;
    use crate::wallet::{
        account::parse_import,
        vault::{Record, Vault},
    };
    use field::Amount;
    use zeroize::Zeroizing;

    const NOW: u64 = 1_766_300_000;
    const PASSWORD: &[u8] = b"cold-signing-test-passphrase";
    const PAYER: u8 = 11;
    const RECIPIENT: u8 = 12;
    const DRAFT: [u8; 16] = [0x42; 16];

    fn account(seed: u8) -> sys::Account {
        sys::Account::create_by_secret_key_value([seed; 32]).expect("seed account")
    }

    fn address_of(seed: u8) -> Address {
        Address::from(*account(seed).address())
    }

    fn readable(seed: u8) -> String {
        address_of(seed).to_readable()
    }

    fn profile() -> ChainProfile {
        ChainProfile::devkit_test()
    }

    fn unsigned_params() -> super::super::profile::UnsignedParams {
        super::super::profile::UnsignedParams {
            payer: address_of(PAYER),
            recipient: address_of(RECIPIENT),
            amount: Amount::from("1.25").expect("amount"),
            fee: Amount::from("0.001").expect("fee"),
            timestamp: NOW,
        }
    }

    fn unsigned_bytes() -> Vec<u8> {
        build_unsigned(&unsigned_params())
    }

    fn build_unsigned(params: &super::super::profile::UnsignedParams) -> Vec<u8> {
        super::super::profile::build_hac_v1_unsigned(&profile(), params, NOW).expect("builds")
    }

    /// Sign the canonical §3.1 shape with the SDK (main signs
    /// hash()).
    fn signed_bytes() -> Vec<u8> {
        let unsigned = unsigned_bytes();
        let tx = sdk::decode_transaction(&unsigned, sdk::mainnet_address_policy().context())
            .expect("decodes");
        let signed = sdk::sign_transaction(
            &tx,
            &[&account(PAYER)],
            sdk::mainnet_address_policy().context(),
        )
        .expect("signs");
        sdk::txbuild::encode_transaction(&signed)
    }

    fn shell_document(tx_bytes: &[u8], draft: Option<[u8; 16]>, stage: Stage) -> Vec<u8> {
        TxShell {
            profile: profile().name.to_owned(),
            stage,
            chain_id: profile().chain_id,
            genesis_hash: profile().genesis_hash,
            draft_id: draft,
            tx_bytes: tx_bytes.to_vec(),
        }
        .to_shell_bytes()
        .expect("shell serializes")
    }

    fn is_known(name: &str) -> bool {
        name == "hac-v1" || name == "hac-sponsored-v1"
    }

    fn ctx(now: u64, generation: u64) -> AuthContext {
        AuthContext {
            now_unix: now,
            generation,
            window: WINDOW_OFFLINE,
        }
    }

    fn receipts_fixture() -> (tempfile::TempDir, ReceiptStore) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ReceiptStore::new(dir.path());
        (dir, store)
    }

    fn open_file(
        bytes: &[u8],
        draft: Option<[u8; 16]>,
        stage: Stage,
        receipts: &ReceiptStore,
    ) -> SigningSession {
        open_session(
            TxSource::File(shell_document(bytes, draft, stage)),
            profile(),
            NOW,
            8 * 3600,
            [0xAA; 16],
            receipts,
        )
        .expect("session opens")
    }

    fn open_raw(hex_text: String, receipts: &ReceiptStore) -> SigningSession {
        open_session(
            TxSource::RawHex(hex_text),
            profile(),
            NOW,
            8 * 3600,
            [0xAA; 16],
            receipts,
        )
        .expect("session opens")
    }

    /// Synthetic vault: `seeds` become signing accounts, `watches` become
    /// watch-only accounts (§6.2.2: watch may inspect, never authorize).
    fn vault_with(seeds: &[u8], watches: &[u8]) -> (tempfile::TempDir, Vault, Unlocked) {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = Vault::new(dir.path().join("wallet"));
        let mut active = vault.create(PASSWORD).expect("vault creates");
        for seed in seeds {
            let imported = parse_import(&Zeroizing::new(hex::encode([*seed; 32]))).expect("key");
            vault
                .add(
                    &mut active,
                    Record::from_import(&imported, format!("S{seed}")).expect("valid record"),
                )
                .expect("signing account added");
        }
        for seed in watches {
            vault
                .add(
                    &mut active,
                    Record::watch(&readable(*seed), String::new()).expect("valid watch"),
                )
                .expect("watch account added");
        }
        (dir, vault, active)
    }

    fn authorize(
        session: &SigningSession,
        unlocked: &Unlocked,
        now: u64,
        generation: u64,
    ) -> PendingAuth {
        let mut pending = None;
        authorize_append(
            &mut pending,
            session,
            unlocked,
            &readable(PAYER),
            AuthContext {
                now_unix: now,
                generation,
                window: WINDOW_OFFLINE,
            },
            [0x11; 32],
        )
        .expect("authorizes");
        pending.expect("token stored")
    }

    // --- session open: both §5.3 entries agree ------------------------------

    #[test]
    fn shell_file_and_raw_hex_entries_produce_the_same_core() {
        let (_dir, receipts) = receipts_fixture();
        let unsigned = unsigned_bytes();

        let file_session = open_file(&unsigned, Some(DRAFT), Stage::Unsigned, &receipts);
        let raw_session = open_raw(hex::encode(&unsigned), &receipts);
        let file_view = file_session.inspect_outcome();
        let raw_view = raw_session.inspect_outcome();

        assert_eq!(file_view.review_id, raw_view.review_id);
        assert_eq!(file_view.unsigned_hex, raw_view.unsigned_hex);
        assert_eq!(file_view.session_id, raw_view.session_id);
        for (a, b) in [
            (
                file_view.report.review_short_code.as_str(),
                raw_view.report.review_short_code.as_str(),
            ),
            (
                file_view.report.payer.as_str(),
                raw_view.report.payer.as_str(),
            ),
            (
                file_view.report.recipient.as_str(),
                raw_view.report.recipient.as_str(),
            ),
            (
                file_view.report.amount_zhu.as_str(),
                raw_view.report.amount_zhu.as_str(),
            ),
            (
                file_view.report.fee_zhu.as_str(),
                raw_view.report.fee_zhu.as_str(),
            ),
            (file_view.report.stage, raw_view.report.stage),
        ] {
            assert_eq!(a, b);
        }
        assert_eq!(file_view.report.amount_zhu, "125000000");
        assert_eq!(file_view.report.fee_zhu, "100000");
        assert!(
            file_view.report.covers_fee,
            "hac-v1 main signature covers the fee"
        );
        assert_eq!(file_view.report.fee_payer, file_view.report.payer);
        assert_eq!(file_view.report.signatures_done, Vec::<String>::new());
        assert_eq!(file_view.report.signatures_missing, vec![readable(PAYER)]);
        assert_eq!(
            file_view.report.genesis_hash,
            hex::encode(profile().genesis_hash)
        );
        // Entry-specific warnings only.
        assert!(file_view.report.warnings.is_empty());
        assert!(raw_view
            .report
            .warnings
            .contains(&warnings::RAW_HEX_UNBOUND.to_string()));
        // The unbound shell marks itself too.
        let unbound = open_file(&unsigned, None, Stage::Unsigned, &receipts);
        assert!(unbound
            .inspect_outcome()
            .report
            .warnings
            .contains(&warnings::UNBOUND_DRAFT.to_string()));
        // Grouped short code is the review id prefix.
        assert!(file_view
            .review_id
            .starts_with(&file_view.report.review_short_code));
    }

    #[test]
    fn shell_network_declarations_are_consistency_checked_only() {
        let (_dir, receipts) = receipts_fixture();
        let unsigned = unsigned_bytes();

        // Wrong declared chain id (self-consistent document).
        let shell = TxShell {
            profile: profile().name.to_owned(),
            stage: Stage::Unsigned,
            chain_id: 1,
            genesis_hash: profile().genesis_hash,
            draft_id: Some(DRAFT),
            tx_bytes: unsigned.clone(),
        };
        assert!(matches!(
            open_session(
                TxSource::File(shell.to_shell_bytes().unwrap()),
                profile(),
                NOW,
                0,
                [0; 16],
                &receipts
            ),
            Err(Error::ChainMismatch)
        ));

        // Wrong declared genesis hash.
        let shell = TxShell {
            profile: profile().name.to_owned(),
            stage: Stage::Unsigned,
            chain_id: profile().chain_id,
            genesis_hash: [0xEE; 32],
            draft_id: Some(DRAFT),
            tx_bytes: unsigned.clone(),
        };
        assert!(matches!(
            open_session(
                TxSource::File(shell.to_shell_bytes().unwrap()),
                profile(),
                NOW,
                0,
                [0; 16],
                &receipts
            ),
            Err(Error::ChainMismatch)
        ));

        // A known-but-unsupported profile for this wave.
        let shell = TxShell {
            profile: "hac-sponsored-v1".to_owned(),
            stage: Stage::Unsigned,
            chain_id: profile().chain_id,
            genesis_hash: profile().genesis_hash,
            draft_id: Some(DRAFT),
            tx_bytes: unsigned.clone(),
        };
        assert!(matches!(
            open_session(
                TxSource::File(shell.to_shell_bytes().unwrap()),
                profile(),
                NOW,
                0,
                [0; 16],
                &receipts
            ),
            Err(Error::TxFormat)
        ));

        // A tampered review id never reaches the session (recomputed).
        let mut document =
            String::from_utf8(shell_document(&unsigned, Some(DRAFT), Stage::Unsigned)).unwrap();
        let start = document.len() - 2 - 64; // first hex char of review_id
        assert_eq!(document.as_bytes()[start - 1], b'"');
        document.replace_range(start..start + 64, &"ff".repeat(32));
        assert!(matches!(
            open_session(
                TxSource::File(document.into_bytes()),
                profile(),
                NOW,
                0,
                [0; 16],
                &receipts
            ),
            Err(Error::HandoffConflict)
        ));

        // Overlong raw input is capped at the §5.3 channel limit.
        let huge = format!("{}{}", "ab".repeat(MAX_SOURCE_TEXT / 2), "ab");
        assert!(matches!(
            open_session(
                TxSource::RawHex(huge),
                profile(),
                NOW,
                0,
                [0; 16],
                &receipts
            ),
            Err(Error::TxTooLarge)
        ));
    }

    #[test]
    fn civil_clock_and_confirm_payload_fields() {
        assert_eq!(format_civil(0), "1970-01-01 00:00:00");
        assert_eq!(format_civil(951_782_400), "2000-02-29 00:00:00");
        assert_eq!(format_civil(1_234_567_890), "2009-02-13 23:31:30");

        let (_dir, receipts) = receipts_fixture();
        let session = open_file(&unsigned_bytes(), Some(DRAFT), Stage::Unsigned, &receipts);
        let payload = session
            .confirm_payload(&readable(PAYER))
            .expect("authorized payer payload");
        assert_eq!(payload.timestamp_utc, format_civil(NOW as i64));
        assert_eq!(
            payload.timestamp_local,
            Some(format_civil(NOW as i64 + 8 * 3600))
        );
        assert_eq!(payload.clock_skew_seconds, 0);
        assert_eq!(payload.amount_hac, "1.25");
        assert_eq!(payload.amount_unit, "125:246");
        assert_eq!(payload.fee_hac, "0.001");
        assert_eq!(payload.fee_unit, "1:245");
        assert_eq!(payload.total_hac, "1.251");
        assert_eq!(payload.actions.len(), 2);
        assert_eq!(payload.signed_missing, vec![readable(PAYER)]);
        assert!(payload.covers_fee);
        assert!(!payload.duplicate_receipt);

        // A transaction dated ahead of the B clock warns (§3.1.5 slow-clock
        // hint), and the skew lands in the confirm payload.
        let future = build_unsigned(&super::super::profile::UnsignedParams {
            timestamp: NOW + 120,
            ..unsigned_params()
        });
        let session = open_file(&future, Some(DRAFT), Stage::Unsigned, &receipts);
        let payload = session
            .confirm_payload(&readable(PAYER))
            .expect("authorized payer payload");
        assert_eq!(payload.clock_skew_seconds, 120);
        assert!(payload.future_dated);
        assert!(session
            .inspect_outcome()
            .report
            .warnings
            .contains(&warnings::CLOCK_BEHIND.to_string()));
    }

    #[test]
    fn ff_prefix_account_survives_backup_restore_and_signs_the_same_address() {
        let directory = tempfile::tempdir().unwrap();
        let original = Vault::new(directory.path().join("original"));
        let restored = Vault::new(directory.path().join("restored"));
        let mut active = original.create(PASSWORD).unwrap();
        let mut key = Zeroizing::new([0u8; 32]);
        key[..4].fill(0xff);
        let imported = parse_import(&Zeroizing::new(hex::encode(key.as_slice()))).unwrap();
        let payer = imported.address.clone();
        original
            .add(
                &mut active,
                Record::from_import(&imported, "boundary".into()).unwrap(),
            )
            .unwrap();
        let backup = directory.path().join("fixture.hacbackup");
        original.export_backup(&mut active, &backup).unwrap();
        drop(active);
        drop(imported);
        let opened = restored.preview_restore(&backup, PASSWORD).unwrap();
        let active = restored.restore(opened).unwrap();
        let body = build_unsigned(&super::super::profile::UnsignedParams {
            payer: Address::from_readable(&payer, sdk::mainnet_address_policy().context()).unwrap(),
            ..unsigned_params()
        });
        let (_receipt_dir, receipts) = receipts_fixture();
        let mut session = open_file(&body, Some(DRAFT), Stage::Unsigned, &receipts);
        let mut pending = None;
        authorize_append(
            &mut pending,
            &session,
            &active,
            &payer,
            ctx(NOW, 1),
            [31; 32],
        )
        .unwrap();
        let result = append_signature(
            &mut session,
            pending.unwrap(),
            &active,
            NOW,
            1,
            ConfirmStep::Confirmed,
            &receipts,
        )
        .unwrap();
        let reviewed = review_for_history(&profile(), &result.bytes).unwrap();
        assert!(reviewed.complete());
        assert_eq!(
            reviewed.required(),
            &[Address::from_readable(&payer, sdk::mainnet_address_policy().context()).unwrap()]
        );
        assert_eq!(reviewed.signatures()[0].address.to_readable(), payer);
    }

    #[test]
    fn historical_handoff_stays_inspectable_but_cannot_gain_new_signatures() {
        let (_vault_dir, _vault, active) = vault_with(&[PAYER], &[]);
        let (_receipt_dir, receipts) = receipts_fixture();
        let later = NOW + super::super::profile::TX_SIGNING_WINDOW_SECS + 1;
        let session = open_session(
            TxSource::RawHex(hex::encode(unsigned_bytes())),
            profile(),
            later,
            0,
            [22; 16],
            &receipts,
        )
        .unwrap();
        assert!(session
            .inspect_outcome()
            .report
            .warnings
            .contains(&warnings::SIGNING_EXPIRED.to_owned()));
        let mut pending = None;
        assert_eq!(
            authorize_append(
                &mut pending,
                &session,
                &active,
                &readable(PAYER),
                ctx(later, 1),
                [4; 32]
            ),
            Err(Error::TxExpired)
        );
        assert!(pending.is_none());
    }

    #[test]
    fn native_file_import_handles_hex_and_requires_the_actual_shell_suffix() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = unsigned_bytes();
        let hex_path = directory.path().join("draft.hachex");
        fs::write(&hex_path, hex::encode(&bytes)).unwrap();
        assert!(matches!(read_tx_source(&hex_path), Ok(TxSource::RawHex(_))));
        let wrong = directory.path().join("draft.hacsigned");
        fs::write(&wrong, shell_document(&bytes, Some(DRAFT), Stage::Unsigned)).unwrap();
        assert!(matches!(read_tx_source(&wrong), Err(Error::TxFormat)));
        let valid = directory.path().join("draft.hacunsigned");
        fs::write(&valid, shell_document(&bytes, Some(DRAFT), Stage::Unsigned)).unwrap();
        assert!(matches!(read_tx_source(&valid), Ok(TxSource::File(_))));
    }

    #[test]
    fn long_receipt_history_and_torn_line_do_not_disable_inspection() {
        let (_directory, receipts) = receipts_fixture();
        fs::create_dir_all(&receipts.dir).unwrap();
        let path = receipts.dir.join(RECEIPTS_FILE);
        let review = "42".repeat(32);
        let line = ReceiptLine {
            version: 1,
            review_id: review.clone(),
            chain_id: profile().chain_id,
            role: readable(PAYER),
            signed_at: NOW,
            stage: "signed".into(),
        };
        receipts.record(&line).unwrap();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&vec![b'x'; MAX_RECEIPTS_FILE + 1]).unwrap();
        drop(file);
        assert!(receipts.contains(&review).unwrap());
        let next = ReceiptLine {
            review_id: "43".repeat(32),
            ..line
        };
        receipts.record(&next).unwrap();
        assert!(receipts.contains(&next.review_id).unwrap());
        assert!(!receipts.contains(&"44".repeat(32)).unwrap());
    }

    #[test]
    fn offline_manual_draft_uses_the_whitelisted_profiles_and_unbound_shell() {
        let (_receipt_dir, receipts) = receipts_fixture();
        for (fee_payer, signer_count) in [(None, 1), (Some(readable(13)), 2)] {
            let params = OfflineDraftParams {
                sender: readable(PAYER),
                recipient: readable(RECIPIENT),
                fee_payer,
                amount_hac: "1.25".into(),
                fee_hac: "0.001".into(),
            };
            let draft =
                create_offline_draft(params, profile(), NOW, 0, [19; 16], &receipts).unwrap();
            let report = draft.inspect_outcome().report;
            assert!(report.created_locally);
            assert_eq!(report.draft_id, None);
            assert_eq!(report.stage, "unsigned");
            assert_eq!(report.signatures_missing.len(), signer_count);
            let (payload, suffix) = draft.export_payload().unwrap();
            assert_eq!(suffix, ".hacunsigned");
            let ExportPayload::Shell(bytes) = payload else {
                panic!("expected unbound shell")
            };
            let shell = handoff::parse_shell_bytes(&bytes, &is_known).unwrap();
            assert_eq!(shell.draft_id, None);
            assert_eq!(shell.tx_bytes, draft.bytes());
        }
        let invalid = OfflineDraftParams {
            sender: readable(PAYER),
            recipient: readable(RECIPIENT),
            fee_payer: Some(readable(RECIPIENT)),
            amount_hac: "1.25".into(),
            fee_hac: "0.001".into(),
        };
        assert!(create_offline_draft(invalid, profile(), NOW, 0, [20; 16], &receipts).is_err());
    }

    // --- the §6.2.2–§6.2.4 append flow ---------------------------------------

    #[test]
    fn authorize_then_append_happy_path_and_export_roundtrip() {
        let (_vault_dir, _vault, active) = vault_with(&[PAYER], &[]);
        let (_receipt_dir, receipts) = receipts_fixture();
        let unsigned = unsigned_bytes();
        let mut session = open_file(&unsigned, Some(DRAFT), Stage::Unsigned, &receipts);
        assert_eq!(session.stage(), Stage::Unsigned);

        let auth = authorize(&session, &active, NOW, 1);
        assert_eq!(auth.expires_at_unix, NOW + AUTH_TTL_SECS);
        assert_eq!(auth.chain_id, profile().chain_id);

        let outcome = append_signature(
            &mut session,
            auth,
            &active,
            NOW + 1,
            1,
            ConfirmStep::Confirmed,
            &receipts,
        )
        .expect("append publishes");
        assert_eq!(outcome.stage, Stage::Signed);
        assert_eq!(outcome.signatures_done, 1);
        assert_eq!(outcome.signatures_missing, 0);

        // The produced bytes re-review COMPLETE with exactly one signature
        // for the authorized account.
        let review = review_hac_v1(&profile(), &outcome.bytes, NOW + 1).expect("re-reviews");
        assert!(review.complete());
        assert_eq!(review.signatures().len(), 1);
        assert_eq!(review.signatures()[0].address, address_of(PAYER));
        assert_eq!(review.unsigned_bytes(), unsigned.as_slice());

        // Session moved to the signed result; receipt recorded exactly once.
        assert_eq!(session.stage(), Stage::Signed);
        assert_eq!(session.bytes(), outcome.bytes.as_slice());
        assert!(receipts
            .contains(&session.review_id_hex())
            .expect("receipt read"));
        assert_eq!(receipts.line_count().expect("line count"), 1);

        // Export: stage suffix, strict re-parse, byte-identical transaction.
        let (payload, suffix) = session.export_payload().expect("export payload");
        assert_eq!(suffix, ".hacsigned");
        let shell_bytes = match payload {
            ExportPayload::Shell(bytes) => bytes,
            other => panic!("expected shell export, got {other:?}"),
        };
        let shell = handoff::parse_shell_bytes(&shell_bytes, &is_known).expect("re-parses");
        assert_eq!(shell.tx_bytes, outcome.bytes);
        assert_eq!(shell.stage, Stage::Signed);
        assert_eq!(shell.draft_id, Some(DRAFT));

        // The public snapshot reflects the signed state.
        let view = session.inspect_outcome();
        assert_eq!(view.report.stage, "signed");
        assert_eq!(view.report.tx_hex, hex::encode(&outcome.bytes));
        assert_eq!(view.report.signatures_done, vec![readable(PAYER)]);
        assert!(view.report.signatures_missing.is_empty());
    }

    #[test]
    fn cancelled_confirm_consumes_the_token_and_produces_nothing() {
        let (_vault_dir, _vault, active) = vault_with(&[PAYER], &[]);
        let (_receipt_dir, receipts) = receipts_fixture();
        let unsigned = unsigned_bytes();
        let mut session = open_file(&unsigned, Some(DRAFT), Stage::Unsigned, &receipts);

        let auth = authorize(&session, &active, NOW, 1);
        assert!(matches!(
            append_signature(
                &mut session,
                auth,
                &active,
                NOW + 1,
                1,
                ConfirmStep::Cancelled,
                &receipts
            ),
            Err(Error::Cancelled)
        ));
        // Nothing was produced: stage, bytes and receipts untouched.
        assert_eq!(session.stage(), Stage::Unsigned);
        assert_eq!(session.bytes(), unsigned.as_slice());
        assert_eq!(receipts.line_count().expect("count"), 0);
        // A fresh authorization for the same account works (§6.2.2).
        let auth = authorize(&session, &active, NOW + 2, 1);
        append_signature(
            &mut session,
            auth,
            &active,
            NOW + 2,
            1,
            ConfirmStep::Confirmed,
            &receipts,
        )
        .expect("second attempt succeeds");
        assert_eq!(session.stage(), Stage::Signed);
    }

    #[test]
    fn expired_token_is_rejected_without_output() {
        let (_vault_dir, _vault, active) = vault_with(&[PAYER], &[]);
        let (_receipt_dir, receipts) = receipts_fixture();
        let mut session = open_file(&unsigned_bytes(), Some(DRAFT), Stage::Unsigned, &receipts);
        let auth = authorize(&session, &active, NOW, 1);
        // One second past the TTL.
        assert!(matches!(
            append_signature(
                &mut session,
                auth,
                &active,
                NOW + AUTH_TTL_SECS + 1,
                1,
                ConfirmStep::Confirmed,
                &receipts
            ),
            Err(Error::ExpiredPreview)
        ));
        assert_eq!(session.stage(), Stage::Unsigned);
        assert_eq!(receipts.line_count().expect("count"), 0);
    }

    #[test]
    fn vault_revision_change_between_authorize_and_append_is_rejected() {
        let (_vault_dir, vault, mut active) = vault_with(&[PAYER], &[]);
        let (_receipt_dir, receipts) = receipts_fixture();
        let mut session = open_file(&unsigned_bytes(), Some(DRAFT), Stage::Unsigned, &receipts);
        let revision_at_authorize = active.revision();
        let auth = authorize(&session, &active, NOW, 1);
        // Mid-flow change: a new account raises the vault revision (the
        // unlock/lock cycle itself is caught at the command layer by the
        // Missing-`Unlocked` check; the revision binds content changes).
        vault
            .add(
                &mut active,
                Record::watch(&readable(RECIPIENT), String::new()).expect("valid watch"),
            )
            .expect("revision bump");
        assert_ne!(active.revision(), revision_at_authorize);
        assert!(matches!(
            append_signature(
                &mut session,
                auth,
                &active,
                NOW + 1,
                1,
                ConfirmStep::Confirmed,
                &receipts
            ),
            Err(Error::ExpiredPreview)
        ));
        assert_eq!(session.stage(), Stage::Unsigned);
        assert_eq!(receipts.line_count().expect("count"), 0);
    }

    #[test]
    fn generation_change_between_authorize_and_append_is_rejected() {
        let (_vault_dir, _vault, active) = vault_with(&[PAYER], &[]);
        let (_receipt_dir, receipts) = receipts_fixture();
        let mut book = SessionBook::new();
        let session = open_file(&unsigned_bytes(), Some(DRAFT), Stage::Unsigned, &receipts);
        let id = session.id_hex();
        book.insert(session);

        let mut pending = None;
        {
            let live = book.get(&id).expect("live");
            authorize_append(
                &mut pending,
                live,
                &active,
                &readable(PAYER),
                AuthContext {
                    now_unix: NOW,
                    generation: book.generation(),
                    window: WINDOW_OFFLINE,
                },
                [0x11; 32],
            )
            .expect("authorizes");
        }
        let auth = pending.expect("token");
        // A re-import revokes every session and bumps the generation.
        book.revoke_all();
        assert_eq!(book.generation(), 2);
        // Same id after the re-import (same entry), new generation.
        let session = open_file(&unsigned_bytes(), Some(DRAFT), Stage::Unsigned, &receipts);
        book.insert(session);
        let generation = book.generation();
        let live = book.get_mut(&id).expect("re-imported");
        assert!(matches!(
            append_signature(
                live,
                auth,
                &active,
                NOW + 1,
                generation,
                ConfirmStep::Confirmed,
                &receipts
            ),
            Err(Error::ExpiredPreview)
        ));
        assert_eq!(receipts.line_count().expect("count"), 0);
    }

    #[test]
    fn wrong_accounts_never_authorize() {
        // Watch-only copy of the required signer (§6.2.2: inspect only).
        let (_dir, _vault, active) = vault_with(&[], &[PAYER]);
        let (_receipt_dir, receipts) = receipts_fixture();
        let session = open_file(&unsigned_bytes(), Some(DRAFT), Stage::Unsigned, &receipts);
        let mut pending = None;
        assert_eq!(
            authorize_append(
                &mut pending,
                &session,
                &active,
                &readable(PAYER),
                ctx(NOW, 1),
                [0; 32]
            ),
            Err(Error::NonSignerAccount)
        );

        // A signing account that is NOT a required signer (the recipient).
        let (_dir2, _vault2, active2) = vault_with(&[RECIPIENT], &[]);
        assert_eq!(
            authorize_append(
                &mut pending,
                &session,
                &active2,
                &readable(RECIPIENT),
                ctx(NOW, 1),
                [0; 32]
            ),
            Err(Error::NonSignerAccount)
        );

        // An unknown (but valid) account id.
        assert_eq!(
            authorize_append(
                &mut pending,
                &session,
                &active2,
                &readable(99),
                ctx(NOW, 1),
                [0; 32]
            ),
            Err(Error::NonSignerAccount)
        );

        // Already-signed: a signed session cannot re-authorize its signer.
        let (_dir3, _vault3, active3) = vault_with(&[PAYER], &[]);
        let signed = signed_bytes();
        let session = open_file(&signed, Some(DRAFT), Stage::Signed, &receipts);
        assert_eq!(session.stage(), Stage::Signed);
        assert_eq!(
            authorize_append(
                &mut pending,
                &session,
                &active3,
                &readable(PAYER),
                ctx(NOW, 1),
                [0; 32]
            ),
            Err(Error::DuplicateSignature)
        );
    }

    #[test]
    fn tampered_bytes_after_authorize_are_rejected() {
        let (_vault_dir, _vault, active) = vault_with(&[PAYER], &[]);
        let (_receipt_dir, receipts) = receipts_fixture();
        let unsigned = unsigned_bytes();
        let mut session = open_file(&unsigned, Some(DRAFT), Stage::Unsigned, &receipts);
        let auth = authorize(&session, &active, NOW, 1);
        // Simulate the snapshot moving after the confirm window (re-import,
        // merge or a swapped file): flip one byte of the frozen bytes.
        let mut tampered = unsigned.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        session.test_replace_bytes(tampered);
        assert!(matches!(
            append_signature(
                &mut session,
                auth,
                &active,
                NOW + 1,
                1,
                ConfirmStep::Confirmed,
                &receipts
            ),
            Err(Error::UnsignedMismatch)
        ));
        assert_eq!(receipts.line_count().expect("count"), 0);
    }

    #[test]
    fn duplicate_import_of_a_signed_result_warns() {
        let (_vault_dir, _vault, active) = vault_with(&[PAYER], &[]);
        let (_receipt_dir, receipts) = receipts_fixture();
        let mut session = open_file(&unsigned_bytes(), Some(DRAFT), Stage::Unsigned, &receipts);
        let auth = authorize(&session, &active, NOW, 1);
        append_signature(
            &mut session,
            auth,
            &active,
            NOW + 1,
            1,
            ConfirmStep::Confirmed,
            &receipts,
        )
        .expect("signed");
        let signed = session.bytes().to_vec();

        // Re-importing the same fingerprint (file or raw) warns, but still
        // reviews (§5.2.4: non-blocking hint).
        let again = open_file(&signed, Some(DRAFT), Stage::Signed, &receipts);
        assert!(again
            .inspect_outcome()
            .report
            .warnings
            .contains(&warnings::DUPLICATE_RECEIPT.to_string()));
        let raw_again = open_raw(hex::encode(&signed), &receipts);
        let raw_warnings = raw_again.inspect_outcome().report.warnings;
        assert!(raw_warnings.contains(&warnings::DUPLICATE_RECEIPT.to_string()));
        assert!(raw_warnings.contains(&warnings::RAW_HEX_UNBOUND.to_string()));

        // A different transaction does not inherit the warning.
        let other = build_unsigned(&super::super::profile::UnsignedParams {
            amount: Amount::from("2").expect("amount"),
            ..unsigned_params()
        });
        let fresh = open_file(&other, Some(DRAFT), Stage::Unsigned, &receipts);
        assert!(!fresh
            .inspect_outcome()
            .report
            .warnings
            .contains(&warnings::DUPLICATE_RECEIPT.to_string()));
    }

    #[test]
    fn exported_unsigned_session_can_still_authorize_its_missing_signer() {
        let (_vault_dir, _vault, active) = vault_with(&[PAYER], &[]);
        let (_receipt_dir, receipts) = receipts_fixture();
        let unsigned = unsigned_bytes();
        let mut session = open_file(&unsigned, Some(DRAFT), Stage::Unsigned, &receipts);
        // Export BEFORE signing: the unsigned shell round-trips (§5.2.4
        // re-export) and the stage suffix is unsigned.
        let (payload, suffix) = session.export_payload().expect("export");
        assert_eq!(suffix, ".hacunsigned");
        let shell = handoff::parse_shell_bytes(
            match &payload {
                ExportPayload::Shell(bytes) => bytes.as_slice(),
                other => panic!("expected shell export, got {other:?}"),
            },
            &is_known,
        )
        .expect("re-parses");
        assert_eq!(shell.tx_bytes, unsigned);
        assert_eq!(shell.draft_id, Some(DRAFT));
        // Re-export is byte-identical (§5.2.4 re-export yields the same result).
        let (payload2, _) = session.export_payload().expect("re-export");
        assert_eq!(payload, payload2);

        session.mark_exported();
        // Exporting an unsigned draft does not authorize signing it and
        // must not prevent a later explicit native authorization.
        let auth = authorize(&session, &active, NOW, 1);
        append_signature(
            &mut session,
            auth,
            &active,
            NOW,
            1,
            ConfirmStep::Confirmed,
            &receipts,
        )
        .unwrap();
        assert_eq!(session.stage(), Stage::Signed);
    }

    // --- merge (§6.3, keyless) -----------------------------------------------

    #[test]
    fn merge_is_idempotent_for_identical_signatures_and_keeps_base_binding() {
        let (_receipt_dir, receipts) = receipts_fixture();
        let signed = signed_bytes();
        let mut base = open_file(&signed, Some(DRAFT), Stage::Signed, &receipts);
        let incoming = open_file(&signed, Some(DRAFT), Stage::Signed, &receipts);
        let outcome = merge_sessions(&mut base, &incoming, NOW + 1, false).expect("merges");
        assert_eq!(outcome.stage, Stage::Signed);
        assert_eq!(outcome.bytes, signed);
        assert_eq!(base.bytes(), signed.as_slice());
        // The merged result still re-reviews complete.
        let review = review_hac_v1(&profile(), base.bytes(), NOW + 1).expect("re-reviews");
        assert!(review.complete());
        // Export inherits the base binding.
        let (payload, _) = base.export_payload().expect("export");
        let shell = handoff::parse_shell_bytes(
            match &payload {
                ExportPayload::Shell(bytes) => bytes.as_slice(),
                other => panic!("expected shell export, got {other:?}"),
            },
            &is_known,
        )
        .expect("re-parses");
        assert_eq!(shell.draft_id, Some(DRAFT));
    }

    #[test]
    fn merge_rejects_different_transactions_and_draft_mismatches() {
        let (_receipt_dir, receipts) = receipts_fixture();
        let signed = signed_bytes();
        let other = build_unsigned(&super::super::profile::UnsignedParams {
            amount: Amount::from("2").expect("amount"),
            ..unsigned_params()
        });
        let mut base = open_file(&signed, Some(DRAFT), Stage::Signed, &receipts);
        let incoming = open_file(&other, Some(DRAFT), Stage::Unsigned, &receipts);
        assert!(matches!(
            merge_sessions(&mut base, &incoming, NOW + 1, false),
            Err(Error::HandoffConflict)
        ));

        // Draft ids: two non-null ids must match.
        let other_draft = [0x77; 16];
        let incoming = open_file(&signed, Some(other_draft), Stage::Signed, &receipts);
        assert!(matches!(
            merge_sessions(&mut base, &incoming, NOW + 1, false),
            Err(Error::DraftConflict)
        ));

        // Any unbound side requires the explicit confirmation flag.
        let unbound_base = open_file(&signed, None, Stage::Signed, &receipts);
        let incoming = open_file(&signed, Some(DRAFT), Stage::Signed, &receipts);
        let mut unbound_base = unbound_base;
        assert!(matches!(
            merge_sessions(&mut unbound_base, &incoming, NOW + 1, false),
            Err(Error::DraftConflict)
        ));
        merge_sessions(&mut unbound_base, &incoming, NOW + 1, true)
            .expect("confirmed unbound merges");
        // The output inherits the base's UNBOUND state.
        let (payload, _) = unbound_base.export_payload().expect("export");
        let shell = handoff::parse_shell_bytes(
            match &payload {
                ExportPayload::Shell(bytes) => bytes.as_slice(),
                other => panic!("expected shell export, got {other:?}"),
            },
            &is_known,
        )
        .expect("re-parses");
        assert_eq!(shell.draft_id, None);
    }

    #[test]
    fn sign_list_combination_rules() {
        let item = |fill: u8| SigBytes {
            public_key: [fill; 33],
            signature: [fill; 64],
        };
        // Disjoint lists append in order.
        assert_eq!(
            merge_sign_lists(&[item(1)], &[item(2)]).expect("disjoint"),
            vec![item(1), item(2)]
        );
        // Identical signature on both sides is idempotent.
        assert_eq!(
            merge_sign_lists(&[item(1)], &[item(1)]).expect("idempotent"),
            vec![item(1)]
        );
        // Same signer, different signature bytes: conflict.
        let mut other = item(1);
        other.signature[0] ^= 0x01;
        assert_eq!(
            merge_sign_lists(&[item(1)], &[other]),
            Err(Error::HandoffConflict)
        );
        // Duplicates within one input file are rejected outright.
        assert_eq!(
            merge_sign_lists(&[], &[item(3), item(3)]),
            Err(Error::DuplicateSignature)
        );
    }

    // --- registry -------------------------------------------------------------

    #[test]
    fn registry_revokes_by_id_and_clears_everything_on_reimport() {
        let (_receipt_dir, receipts) = receipts_fixture();
        let mut book = SessionBook::new();
        let unsigned = unsigned_bytes();
        let one = open_session(
            TxSource::File(shell_document(&unsigned, Some(DRAFT), Stage::Unsigned)),
            profile(),
            NOW,
            0,
            [0x01; 16],
            &receipts,
        )
        .expect("opens");
        let two = open_session(
            TxSource::RawHex(hex::encode(&unsigned)),
            profile(),
            NOW,
            0,
            [0x02; 16],
            &receipts,
        )
        .expect("opens");
        assert_ne!(one.id_hex(), two.id_hex());
        let id_one = one.id_hex();
        let id_two = two.id_hex();
        book.insert(one);
        book.insert(two);
        assert_eq!(book.len(), 2);
        assert!(book.revoke(&id_one));
        assert_eq!(book.len(), 1);
        assert!(book.get(&id_one).is_err());
        assert!(book.get(&id_two).is_ok());
        // Unknown or malformed ids are not found.
        assert!(matches!(book.get(&id_one), Err(Error::NotFound)));
        assert!(matches!(book.get("zz"), Err(Error::NotFound)));
        // Cancel is idempotent.
        assert!(!book.revoke(&id_one));
        // A re-import clears everything and bumps the generation.
        book.revoke_all();
        assert_eq!(book.len(), 0);
        assert_eq!(book.generation(), 2);
        assert!(book.get(&id_two).is_err());
    }

    #[test]
    fn inspect_snapshot_never_needs_the_vault() {
        // §6.1/§6.2: inspecting public content works with the vault locked
        // — no vault object exists in this test at all.
        let (_receipt_dir, receipts) = receipts_fixture();
        let raw = open_raw(hex::encode(signed_bytes()), &receipts);
        let view = raw.inspect_outcome();
        assert_eq!(view.report.stage, "signed");
        assert_eq!(view.report.signatures_done, vec![readable(PAYER)]);
    }
}
