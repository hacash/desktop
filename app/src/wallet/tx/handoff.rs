//! T05 handoff codec (WALLET-P2-PLAN.md §5): the v1 shell JSON for
//! `.hacunsigned` / `.hacpartial` / `.hacsigned` files and the raw TxBody
//! hex entry of §5.3.
//!
//! Pure module: no file I/O, no clock, no randomness, no Tauri, no network.
//! Callers own file reading and atomic writing; this layer turns bytes and
//! text into typed values and back. Every failure is a returned error, so
//! parsing never requests passwords, mutates files or touches the network.
//!
//! Strictness contract (§5.1):
//! - shell documents are capped at [`MAX_SHELL_BYTES`] and transactions at
//!   [`MAX_TX_BYTES`] before any further processing;
//! - exactly one UTF-8 JSON object, no duplicate keys, no unknown keys, all
//!   nine fields present and strongly typed;
//! - `draft_id` distinguishes a missing key (reject) from an explicit `null`
//!   (unbound);
//! - `tx_hex` is canonical lowercase hex without whitespace or prefix;
//! - the shell's `review_id` is only trusted after recomputation over the
//!   derived unsigned transaction bytes.
//!
//! The `dead_code` allowance is the same forward declaration the
//! pre-declared `wallet::Error` codes use: the pipeline callers (draft
//! export T04, cold signing T06, return-to-A T07) land in later waves.

#![allow(dead_code)]

use std::fmt::Write as _;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};

use crate::wallet::{Error, Result};

/// Maximum shell document size (§5.1): larger inputs are rejected before
/// parsing.
pub(crate) const MAX_SHELL_BYTES: usize = 65536;

/// Maximum transaction body size in any handoff channel (§5.1).
pub(crate) const MAX_TX_BYTES: usize = 16384;

/// Literal `format` field value of the v1 shell (§5.1).
const FORMAT_LITERAL: &str = "hacash-desktop-tx";

/// The P2a single-signature profile: it never carries a `partial` stage.
/// The P2b `hac-sponsored-v1` profile (§6.3) carries a two-signer required
/// set, so all three stages are legal for it — handled by the negative rule
/// below (only hac-v1 is restricted).
const SINGLE_SIGNATURE_PROFILE: &str = "hac-v1";

/// The P2b sponsored profile name (§6.3). Present here so the stage rule
/// documents both supported names explicitly; introducing a THIRD profile
/// later must revisit `validate_stage`.
const SPONSORED_PROFILE: &str = "hac-sponsored-v1";

/// ASCII domain tag of the review fingerprint (§5.1).
const REVIEW_ID_DOMAIN: &[u8] = b"hacash-desktop/tx-review/v1";

const SHELL_FIELDS: [&str; 9] = [
    "format",
    "version",
    "profile",
    "stage",
    "chain_id",
    "genesis_hash",
    "draft_id",
    "tx_hex",
    "review_id",
];

const F_FORMAT: u16 = 1 << 0;
const F_VERSION: u16 = 1 << 1;
const F_PROFILE: u16 = 1 << 2;
const F_STAGE: u16 = 1 << 3;
const F_CHAIN_ID: u16 = 1 << 4;
const F_GENESIS: u16 = 1 << 5;
const F_DRAFT_ID: u16 = 1 << 6;
const F_TX_HEX: u16 = 1 << 7;
const F_REVIEW_ID: u16 = 1 << 8;
const ALL_FIELDS: u16 = F_FORMAT
    | F_VERSION
    | F_PROFILE
    | F_STAGE
    | F_CHAIN_ID
    | F_GENESIS
    | F_DRAFT_ID
    | F_TX_HEX
    | F_REVIEW_ID;

/// Handoff stage of the wrapped transaction (§5.1 field table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// No signatures attached.
    Unsigned,
    /// At least one signature, required set not yet complete.
    Partial,
    /// Signature collection complete per the profile's required set.
    Signed,
}

impl Stage {
    fn parse(value: &str) -> Option<Stage> {
        match value {
            "unsigned" => Some(Stage::Unsigned),
            "partial" => Some(Stage::Partial),
            "signed" => Some(Stage::Signed),
            _ => None,
        }
    }

    /// Canonical JSON spelling of the stage.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Stage::Unsigned => "unsigned",
            Stage::Partial => "partial",
            Stage::Signed => "signed",
        }
    }
}

impl<'de> Deserialize<'de> for Stage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct StageVisitor;
        impl<'de> Visitor<'de> for StageVisitor {
            type Value = Stage;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(formatter, "\"unsigned\", \"partial\" or \"signed\"")
            }
            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
                Stage::parse(value).ok_or_else(|| E::custom("unknown stage"))
            }
        }
        deserializer.deserialize_str(StageVisitor)
    }
}

/// A parsed (and decode-verified) shell document. `tx_bytes` is the sole
/// transaction data source; `review_id` is never stored because it must be
/// recomputed from the derived unsigned bytes on every use (§5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TxShell {
    pub(crate) profile: String,
    pub(crate) stage: Stage,
    pub(crate) chain_id: u32,
    pub(crate) genesis_hash: [u8; 32],
    /// `None` only for the explicit `null` (unbound) shell of §5.1.
    pub(crate) draft_id: Option<[u8; 16]>,
    pub(crate) tx_bytes: Vec<u8>,
}

impl TxShell {
    /// Unsigned bytes of the shell's transaction (§3.3): the canonical wire
    /// bytes with the signature list reset to an empty count. For an
    /// unsigned transaction this is the input unchanged.
    pub(crate) fn unsigned_bytes(&self) -> Result<Vec<u8>> {
        let (_, unsigned) = decode_and_derive(&self.tx_bytes)?;
        Ok(unsigned)
    }

    /// Review fingerprint recomputed over the derived unsigned bytes
    /// (§5.1); external `review_id` values are never adopted directly.
    pub(crate) fn review_id(&self) -> Result<[u8; 32]> {
        let unsigned = self.unsigned_bytes()?;
        Ok(compute_review_id(
            &self.profile,
            self.chain_id,
            &self.genesis_hash,
            &unsigned,
        ))
    }

    /// Serialize the exact v1 field set in stable key order (format,
    /// version, profile, stage, chain_id, genesis_hash, draft_id, tx_hex,
    /// review_id), compact, with `draft_id: null` when unbound.
    pub(crate) fn to_shell_bytes(&self) -> Result<Vec<u8>> {
        let review_id = self.review_id()?;
        let tx_hex = hex::encode(&self.tx_bytes);
        Ok(render_shell(
            &self.profile,
            self.stage,
            self.chain_id,
            &self.genesis_hash,
            self.draft_id.as_ref(),
            &tx_hex,
            &review_id,
        ))
    }
}

/// Recommended file suffix for a shell export (§5.1): the stage decides
/// between `.hacunsigned`, `.hacpartial` and `.hacsigned`.
pub(crate) fn suffix_for(stage: Stage) -> &'static str {
    match stage {
        Stage::Unsigned => ".hacunsigned",
        Stage::Partial => ".hacpartial",
        Stage::Signed => ".hacsigned",
    }
}

/// Profile/stage shape rule (§5.1): the single-signature hac-v1 profile
/// never produces a `partial` stage (its required set is exactly one
/// signer). The hac-sponsored-v1 profile (§6.3) has the two-signer required
/// set {F, S}, so `unsigned`/`partial`/`signed` are ALL legal for it. The
/// claimed stage is only ever consistency-checked against the actual
/// signature COUNT here (§5.1); the required-set comparison and the live
/// stage live in the profile layer and are recomputed from the bytes.
pub(crate) fn validate_stage(profile: &str, stage: Stage) -> Result<()> {
    if matches!(profile, SINGLE_SIGNATURE_PROFILE | super::profile::MAINNET)
        && stage == Stage::Partial
    {
        return Err(Error::TxFormat);
    }
    if !matches!(
        profile,
        SINGLE_SIGNATURE_PROFILE | SPONSORED_PROFILE | super::profile::MAINNET
    ) {
        // Defense in depth: parse_shell_bytes already gates on the caller's
        // known-name registry; unknown names never reach a valid shell.
        return Err(Error::TxFormat);
    }
    Ok(())
}

/// `review_id = SHA-256(ASCII("hacash-desktop/tx-review/v1") || 0x00 ||
/// ASCII(profile) || 0x00 || chain_id as 4 bytes big-endian || genesis
/// hash raw 32 bytes || unsigned_bytes length as 4 bytes big-endian ||
/// unsigned_bytes)` — implemented exactly once per §5.1.
pub(crate) fn compute_review_id(
    profile: &str,
    chain_id: u32,
    genesis_hash: &[u8; 32],
    unsigned_bytes: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(REVIEW_ID_DOMAIN);
    hasher.update([0x00]);
    hasher.update(profile.as_bytes());
    hasher.update([0x00]);
    hasher.update(chain_id.to_be_bytes());
    hasher.update(genesis_hash);
    hasher.update((unsigned_bytes.len() as u32).to_be_bytes());
    hasher.update(unsigned_bytes);
    hasher.finalize().into()
}

/// Raw TxBody hex entry (§5.3): trim leading/trailing ASCII whitespace,
/// then reject empty input, odd length, internal whitespace, prefixes,
/// JSON and non-hex characters. Hex text is case-compatible here (the
/// shell's `tx_hex` stays lowercase); the output is the raw transaction
/// byte body for the single decode pipeline. `max_tx_bytes` is the
/// caller's chain limit hook, clamped to [`MAX_TX_BYTES`].
pub(crate) fn from_raw_hex(input: &str, max_tx_bytes: usize) -> Result<Vec<u8>> {
    // Bound the text before touching it (§5.3: input first limited to
    // 64 KiB, the byte cap applies after decoding).
    if input.len() > MAX_SHELL_BYTES {
        return Err(Error::TxTooLarge);
    }
    let text = input.trim_matches(|c: char| c.is_ascii_whitespace());
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || !text.bytes().all(|b: u8| b.is_ascii_hexdigit())
    {
        // Catches empty input, odd length, internal whitespace, `0x`
        // prefixes, JSON documents and any non-hex character.
        return Err(Error::TxFormat);
    }
    let bytes = hex::decode(text).map_err(|_| Error::TxFormat)?;
    if bytes.len() > MAX_TX_BYTES || bytes.len() > max_tx_bytes.min(MAX_TX_BYTES) {
        return Err(Error::TxTooLarge);
    }
    Ok(bytes)
}

/// Parse a shell document strictly (§5.1): size gate before parsing, one
/// UTF-8 JSON object, no duplicate or unknown keys, all nine fields
/// present with their declared types, canonical spellings, and finally the
/// decode-dependent checks (transaction decodes, stage matches the actual
/// signature count, `review_id` matches the recomputed value). `is_known_profile`
/// is the caller's local registry of supported profiles.
pub(crate) fn parse_shell_bytes(
    input: &[u8],
    is_known_profile: &dyn Fn(&str) -> bool,
) -> Result<TxShell> {
    if input.len() > MAX_SHELL_BYTES {
        return Err(Error::TxTooLarge);
    }
    // serde_json enforces single-document input (trailing bytes are an
    // error) and UTF-8; the visitor below enforces the field table.
    let doc: ShellDoc = serde_json::from_slice(input).map_err(|_| Error::TxFormat)?;
    if !is_known_profile(&doc.profile) {
        return Err(Error::TxFormat);
    }
    // The visitor guarantees canonical lowercase, even-length hex, so the
    // only remaining failure mode here is impossible; keep it total anyway.
    let tx_bytes = hex::decode(&doc.tx_hex).map_err(|_| Error::TxFormat)?;
    if tx_bytes.len() > MAX_TX_BYTES {
        return Err(Error::TxTooLarge);
    }
    validate_stage(&doc.profile, doc.stage)?;
    let shell = TxShell {
        profile: doc.profile,
        stage: doc.stage,
        chain_id: doc.chain_id,
        genesis_hash: doc.genesis_hash.0,
        draft_id: doc.draft_id.0,
        tx_bytes,
    };
    // Decode-dependent checks run last: format errors surface before any
    // secret would be requested, and the review id is only trusted after
    // recomputation over the decoded transaction (§5.1).
    tx_semantics(&shell, doc.review_id.0)?;
    Ok(shell)
}

/// Byte layout facts the wire walker recovers from a standard transaction
/// (spec §5.1 wire order: ty ‖ timestamp ‖ addrlist ‖ fee ‖ actions ‖
/// signs ‖ gas_max ‖ ano_mark).
struct TxLayout {
    /// Signature count of the input's signature list.
    sign_count: usize,
    /// The canonical unsigned bytes: input with the signature list reset to
    /// an empty count (§3.3 rebuild rule; no byte is dropped elsewhere).
    unsigned_bytes: Vec<u8>,
}

/// Walk a standard transaction's wire sections with the real field codecs
/// to locate the signature list deterministically. The walk mirrors
/// `base`'s `StandardTx::decode` field order exactly; every section must
/// decode and the buffer must be consumed exactly, so any desync from the
/// SDK's own decoder fails closed here.
fn walk_wire<A: for<'p> field::Decode<chain_policy::DecodeContext<'p>>>(
    buf: &[u8],
) -> Result<TxLayout> {
    let short = |_| Error::TxFormat;
    let policy = sdk::mainnet_address_policy();
    let mut reader = field::Reader::new(buf, policy.context());
    let _ty: field::Uint1 = reader.read().map_err(short)?;
    let _timestamp: field::Timestamp = reader.read().map_err(short)?;
    let _addrlist: field::AddrOrList = reader.read().map_err(short)?;
    let _fee: field::Amount = reader.read().map_err(short)?;
    let action_count: field::Uint2 = reader.read().map_err(short)?;
    for _ in 0..action_count.uint() {
        let _action: A = reader.read().map_err(short)?;
    }
    let sign_count: field::Uint2 = reader.read().map_err(short)?;
    let sign_count = sign_count.uint() as usize;
    let signs_start = reader.used() - 2;
    for _ in 0..sign_count {
        let _sign: field::Sign = reader.read().map_err(short)?;
    }
    let _gas_max: field::Uint1 = reader.read().map_err(short)?;
    let _ano_mark: field::Uint1 = reader.read().map_err(short)?;
    if reader.used() != buf.len() {
        // The SDK decoder rejects trailing bytes as well; the walker must
        // agree with it byte for byte.
        return Err(Error::TxFormat);
    }
    let mut unsigned_bytes = Vec::with_capacity(buf.len() - sign_count * field::Sign::SIZE);
    unsigned_bytes.extend_from_slice(&buf[..signs_start]);
    unsigned_bytes.extend_from_slice(&0u16.to_be_bytes());
    unsigned_bytes.extend_from_slice(&buf[buf.len() - 2..]);
    Ok(TxLayout {
        sign_count,
        unsigned_bytes,
    })
}

/// Decode `tx_bytes` through the SDK transaction codec (the only
/// acceptance gate: undecodable input, unsupported types and trailing
/// bytes all fail closed here) and locate the signature list with the
/// wire walker, returning `(sign_count, unsigned_bytes)`.
fn decode_and_derive(tx_bytes: &[u8]) -> Result<(usize, Vec<u8>)> {
    sdk::decode_transaction(tx_bytes, sdk::mainnet_address_policy().context())
        .map_err(|_| Error::TxFormat)?;
    let layout = walk_wire::<sdk::SdkAction>(tx_bytes)?;
    // The derived unsigned bytes must themselves decode and re-encode
    // byte-identically: this pins the walker to the SDK's canonical form
    // and rejects non-canonical wire encodings (§3.1's canonical-encoding
    // rule applied to the shell's sole transaction source).
    let redecoded = sdk::decode_transaction(
        &layout.unsigned_bytes,
        sdk::mainnet_address_policy().context(),
    )
    .map_err(|_| Error::TxFormat)?;
    if sdk::txbuild::encode_transaction(&redecoded) != layout.unsigned_bytes {
        return Err(Error::TxFormat);
    }
    Ok((layout.sign_count, layout.unsigned_bytes))
}

/// Stage/signature-count consistency (§5.1): `unsigned` must carry zero
/// signatures, `partial` and `signed` at least one. The required-set
/// comparison itself lives in the profile layer.
fn check_stage_signatures(profile: &str, stage: Stage, sign_count: usize) -> Result<()> {
    let consistent = match (profile, stage) {
        (_, Stage::Unsigned) => sign_count == 0,
        (SPONSORED_PROFILE, Stage::Partial) => sign_count == 1,
        (SPONSORED_PROFILE, Stage::Signed) => sign_count == 2,
        (SINGLE_SIGNATURE_PROFILE | super::profile::MAINNET, Stage::Signed) => sign_count == 1,
        _ => false,
    };
    if consistent {
        Ok(())
    } else {
        Err(Error::TxFormat)
    }
}

/// Decode-dependent shell verification (§5.1): the transaction must decode,
/// the claimed stage must match the actual signature count, and the
/// claimed `review_id` must equal the value recomputed over the derived
/// unsigned bytes. Returns the verified review id.
fn tx_semantics(shell: &TxShell, claimed_review_id: [u8; 32]) -> Result<[u8; 32]> {
    let (sign_count, unsigned) = decode_and_derive(&shell.tx_bytes)?;
    check_stage_signatures(&shell.profile, shell.stage, sign_count)?;
    let review_id = compute_review_id(
        &shell.profile,
        shell.chain_id,
        &shell.genesis_hash,
        &unsigned,
    );
    if review_id != claimed_review_id {
        return Err(Error::HandoffConflict);
    }
    Ok(review_id)
}

/// Compact v1 serialization in the stable key order of §5.1.
fn render_shell(
    profile: &str,
    stage: Stage,
    chain_id: u32,
    genesis_hash: &[u8; 32],
    draft_id: Option<&[u8; 16]>,
    tx_hex: &str,
    review_id: &[u8; 32],
) -> Vec<u8> {
    // serde_json's string escaping keeps arbitrary (predicate-accepted)
    // profile names safe; for `&str` input this serialization is total.
    let profile_json = serde_json::to_string(profile).unwrap_or_default();
    let draft_json = match draft_id {
        Some(id) => format!("\"{}\"", hex::encode(id)),
        None => "null".to_owned(),
    };
    let mut out = String::with_capacity(128 + tx_hex.len());
    let _ = write!(
        out,
        "{{\"format\":\"{FORMAT_LITERAL}\",\"version\":1,\"profile\":{profile_json},\
         \"stage\":\"{}\",\"chain_id\":\"{chain_id}\",\"genesis_hash\":\"{}\",\
         \"draft_id\":{draft_json},\"tx_hex\":\"{tx_hex}\",\"review_id\":\"{}\"}}",
        stage.as_str(),
        hex::encode(genesis_hash),
        hex::encode(review_id),
    );
    out.into_bytes()
}

/// Strictly-typed view of the shell document produced by [`parse_shell_bytes`]'s
/// visitor: all nine fields, no duplicates, no unknowns, no defaults.
struct ShellDoc {
    profile: String,
    stage: Stage,
    chain_id: u32,
    genesis_hash: GenesisHash,
    draft_id: DraftId,
    tx_hex: String,
    review_id: ReviewId,
}

impl<'de> Deserialize<'de> for ShellDoc {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserializer.deserialize_map(ShellDocVisitor)
    }
}

struct ShellDocVisitor;

impl<'de> Visitor<'de> for ShellDocVisitor {
    type Value = ShellDoc;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "a strict {FORMAT_LITERAL} shell object")
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut access: A,
    ) -> std::result::Result<ShellDoc, A::Error> {
        // Duplicate keys are tracked explicitly: serde's maps overwrite
        // silently, which §5.1 forbids. Keys are resolved as owned strings,
        // so escape-spelled duplicates collide with their plain spelling.
        let mut seen: u16 = 0;
        let mut profile: Option<String> = None;
        let mut stage: Option<Stage> = None;
        let mut chain_id: Option<u32> = None;
        let mut genesis_hash: Option<GenesisHash> = None;
        let mut draft_id: Option<DraftId> = None;
        let mut tx_hex: Option<String> = None;
        let mut review_id: Option<ReviewId> = None;
        while let Some(key) = access.next_key::<String>()? {
            match key.as_str() {
                "format" => {
                    if seen & F_FORMAT != 0 {
                        return Err(de::Error::duplicate_field("format"));
                    }
                    seen |= F_FORMAT;
                    let _: FormatLiteral = access.next_value()?;
                }
                "version" => {
                    if seen & F_VERSION != 0 {
                        return Err(de::Error::duplicate_field("version"));
                    }
                    seen |= F_VERSION;
                    let _: VersionOne = access.next_value()?;
                }
                "profile" => {
                    if seen & F_PROFILE != 0 {
                        return Err(de::Error::duplicate_field("profile"));
                    }
                    seen |= F_PROFILE;
                    profile = Some(access.next_value::<String>()?);
                }
                "stage" => {
                    if seen & F_STAGE != 0 {
                        return Err(de::Error::duplicate_field("stage"));
                    }
                    seen |= F_STAGE;
                    stage = Some(access.next_value::<Stage>()?);
                }
                "chain_id" => {
                    if seen & F_CHAIN_ID != 0 {
                        return Err(de::Error::duplicate_field("chain_id"));
                    }
                    seen |= F_CHAIN_ID;
                    chain_id = Some(access.next_value::<ChainId>()?.0);
                }
                "genesis_hash" => {
                    if seen & F_GENESIS != 0 {
                        return Err(de::Error::duplicate_field("genesis_hash"));
                    }
                    seen |= F_GENESIS;
                    genesis_hash = Some(access.next_value::<GenesisHash>()?);
                }
                "draft_id" => {
                    if seen & F_DRAFT_ID != 0 {
                        return Err(de::Error::duplicate_field("draft_id"));
                    }
                    seen |= F_DRAFT_ID;
                    draft_id = Some(access.next_value::<DraftId>()?);
                }
                "tx_hex" => {
                    if seen & F_TX_HEX != 0 {
                        return Err(de::Error::duplicate_field("tx_hex"));
                    }
                    seen |= F_TX_HEX;
                    tx_hex = Some(access.next_value::<CanonicalHex>()?.0);
                }
                "review_id" => {
                    if seen & F_REVIEW_ID != 0 {
                        return Err(de::Error::duplicate_field("review_id"));
                    }
                    seen |= F_REVIEW_ID;
                    review_id = Some(access.next_value::<ReviewId>()?);
                }
                _ => return Err(de::Error::unknown_field(&key, &SHELL_FIELDS)),
            }
        }
        if seen != ALL_FIELDS {
            for (index, name) in SHELL_FIELDS.iter().enumerate() {
                if seen & (1 << index) == 0 {
                    return Err(de::Error::missing_field(name));
                }
            }
            return Err(de::Error::custom("shell fields are all required"));
        }
        Ok(ShellDoc {
            profile: profile.ok_or_else(|| de::Error::missing_field("profile"))?,
            stage: stage.ok_or_else(|| de::Error::missing_field("stage"))?,
            chain_id: chain_id.ok_or_else(|| de::Error::missing_field("chain_id"))?,
            genesis_hash: genesis_hash.ok_or_else(|| de::Error::missing_field("genesis_hash"))?,
            draft_id: draft_id.ok_or_else(|| de::Error::missing_field("draft_id"))?,
            tx_hex: tx_hex.ok_or_else(|| de::Error::missing_field("tx_hex"))?,
            review_id: review_id.ok_or_else(|| de::Error::missing_field("review_id"))?,
        })
    }
}

/// Placeholder type proving the `format` literal during deserialization.
struct FormatLiteral;

impl<'de> Deserialize<'de> for FormatLiteral {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct FormatVisitor;
        impl<'de> Visitor<'de> for FormatVisitor {
            type Value = FormatLiteral;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(formatter, "the literal {FORMAT_LITERAL:?}")
            }
            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
                if value == FORMAT_LITERAL {
                    Ok(FormatLiteral)
                } else {
                    Err(E::custom("unknown format literal"))
                }
            }
        }
        deserializer.deserialize_str(FormatVisitor)
    }
}

/// Placeholder type proving `version` is the JSON integer `1` (rejects
/// `2`, `1.0`, `"1"` and negatives alike).
struct VersionOne;

impl<'de> Deserialize<'de> for VersionOne {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct VersionVisitor;
        impl<'de> Visitor<'de> for VersionVisitor {
            type Value = VersionOne;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(formatter, "the JSON integer 1")
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Self::Value, E> {
                if value == 1 {
                    Ok(VersionOne)
                } else {
                    Err(E::custom("unknown shell version"))
                }
            }
        }
        deserializer.deserialize_u64(VersionVisitor)
    }
}

/// Canonical decimal u32 in a JSON string (§5.1): ASCII digits only, no
/// sign, no leading zeros ("0" itself is canonical zero).
struct ChainId(u32);

impl<'de> Deserialize<'de> for ChainId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct ChainIdVisitor;
        impl<'de> Visitor<'de> for ChainIdVisitor {
            type Value = ChainId;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(formatter, "a canonical decimal u32 string")
            }
            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
                canonical_chain_id(value)
                    .map(ChainId)
                    .ok_or_else(|| E::custom("chain_id must be a canonical decimal u32 string"))
            }
        }
        deserializer.deserialize_str(ChainIdVisitor)
    }
}

fn canonical_chain_id(value: &str) -> Option<u32> {
    if value.is_empty()
        || value.len() > 10
        || !value.bytes().all(|b: u8| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    value.parse::<u32>().ok()
}

/// Exactly `N` bytes of lowercase hex (`2 * N` characters).
struct FixedHex<const N: usize>;

impl<'de, const N: usize> Visitor<'de> for FixedHex<N> {
    type Value = [u8; N];
    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} lowercase hex characters", N * 2)
    }
    fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
        let mut out = [0u8; N];
        if value.len() != N * 2
            || !value
                .bytes()
                .all(|b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || hex::decode_to_slice(value, &mut out).is_err()
        {
            return Err(E::custom(format!(
                "expected {} lowercase hex characters",
                N * 2
            )));
        }
        Ok(out)
    }
}

/// 64 lowercase hex characters (§5.1 genesis hash).
struct GenesisHash([u8; 32]);

impl<'de> Deserialize<'de> for GenesisHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserializer
            .deserialize_str(FixedHex::<32>)
            .map(GenesisHash)
    }
}

/// 64 lowercase hex characters; correctness is re-checked by recomputation
/// once the transaction decodes.
struct ReviewId([u8; 32]);

impl<'de> Deserialize<'de> for ReviewId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserializer.deserialize_str(FixedHex::<32>).map(ReviewId)
    }
}

/// Draft association (§5.1): the key must be present; explicit `null` is
/// the unbound shell, anything else must be 32 lowercase hex characters.
struct DraftId(Option<[u8; 16]>);

impl<'de> Deserialize<'de> for DraftId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct DraftIdVisitor;
        impl<'de> Visitor<'de> for DraftIdVisitor {
            type Value = DraftId;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(formatter, "null or 32 lowercase hex characters")
            }
            fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(DraftId(None))
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(DraftId(None))
            }
            fn visit_some<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> std::result::Result<Self::Value, D::Error> {
                deserializer
                    .deserialize_str(FixedHex::<16>)
                    .map(|bytes| DraftId(Some(bytes)))
            }
        }
        deserializer.deserialize_option(DraftIdVisitor)
    }
}

/// Canonical lowercase hex transaction body (§5.1): non-empty, even
/// length, no whitespace, no prefix, no uppercase. The byte-size cap is
/// applied after decoding in [`parse_shell_bytes`].
struct CanonicalHex(String);

impl<'de> Deserialize<'de> for CanonicalHex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct CanonicalHexVisitor;
        impl<'de> Visitor<'de> for CanonicalHexVisitor {
            type Value = CanonicalHex;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(formatter, "canonical lowercase hex")
            }
            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
                if value.is_empty()
                    || !value.len().is_multiple_of(2)
                    || !value
                        .bytes()
                        .all(|b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    return Err(E::custom(
                        "tx_hex must be non-empty canonical lowercase hex",
                    ));
                }
                Ok(CanonicalHex(value.to_owned()))
            }
        }
        deserializer.deserialize_str(CanonicalHexVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use field::Encode as _;

    fn known_profiles(profile: &str) -> bool {
        profile == "hac-v1" || profile == "hac-sponsored-v1"
    }

    fn parse(input: &[u8]) -> Result<TxShell> {
        parse_shell_bytes(input, &known_profiles)
    }

    /// JSON-stage-only parse so tests can tell structural rejections
    /// (visitor) apart from the fail-closed decode seam.
    fn parse_doc(input: &[u8]) -> std::result::Result<ShellDoc, ()> {
        serde_json::from_slice(input).map_err(|_| ())
    }

    fn shell_json(tx_hex: &str) -> String {
        format!(
            r#"{{"format":"hacash-desktop-tx","version":1,"profile":"hac-v1","stage":"unsigned","chain_id":"56832","genesis_hash":"{}","draft_id":"{}","tx_hex":"{tx_hex}","review_id":"{}"}}"#,
            "aa".repeat(32),
            "bb".repeat(16),
            "cc".repeat(32),
        )
    }

    // --- review id vectors -------------------------------------------------

    /// §5.1 cross-end vectors, computed independently of this module.
    #[test]
    fn review_id_matches_fixed_vectors() {
        let genesis = [0xAA_u8; 32];
        let unsigned = [0xAB_u8, 0xCD_u8];
        let id = compute_review_id("hac-v1", 56832, &genesis, &unsigned);
        assert_eq!(
            hex::encode(id),
            "9b5c07cdb518cf387b60c6f35d69df6d2b8f0b3eb7ddc3d5b556968dcec029cf"
        );

        let genesis2 = [0x11_u8; 32];
        let id2 = compute_review_id("hac-sponsored-v1", 1, &genesis2, &[]);
        assert_eq!(
            hex::encode(id2),
            "b4c0fe2c856867a131b76afc9711d190e48422554d33a9284c1bfe5314caa409"
        );
    }

    /// Hand-chained expectation built step by step (a second in-test path),
    /// plus a differential check that every component matters.
    #[test]
    fn review_id_matches_hand_chained_sha() {
        let profile = "hac-v1";
        let chain_id = 56832_u32;
        let genesis = [0xAA_u8; 32];
        let unsigned = [0xAB_u8, 0xCD_u8];

        let mut hasher = Sha256::new();
        hasher.update(b"hacash-desktop/tx-review/v1");
        hasher.update([0x00]);
        hasher.update(profile.as_bytes());
        hasher.update([0x00]);
        hasher.update(chain_id.to_be_bytes());
        hasher.update(genesis);
        hasher.update((unsigned.len() as u32).to_be_bytes());
        hasher.update(unsigned);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(
            compute_review_id(profile, chain_id, &genesis, &unsigned),
            expected
        );

        let different_profile =
            compute_review_id("hac-sponsored-v1", chain_id, &genesis, &unsigned);
        let different_chain = compute_review_id(profile, 56833, &genesis, &unsigned);
        let different_genesis = compute_review_id(profile, chain_id, &[0xAB; 32], &unsigned);
        let different_bytes = compute_review_id(profile, chain_id, &genesis, &[0xAB, 0xCE]);
        let different_len = compute_review_id(profile, chain_id, &genesis, &[0xAB, 0xCD, 0x00]);
        let base = compute_review_id(profile, chain_id, &genesis, &unsigned);
        for other in [
            different_profile,
            different_chain,
            different_genesis,
            different_bytes,
            different_len,
        ] {
            assert_ne!(base, other);
        }
    }

    // --- serializer ---------------------------------------------------------

    /// Exact compact bytes in the stable §5.1 key order; draft_id serializes
    /// as `null` when unbound.
    #[test]
    fn render_shell_emits_exact_field_set() {
        let genesis = [0xAA_u8; 32];
        let draft = [0x42_u8; 16];
        let review = [0x5A_u8; 32];
        let bound = render_shell(
            "hac-v1",
            Stage::Unsigned,
            56832,
            &genesis,
            Some(&draft),
            "aabb",
            &review,
        );
        let expected = format!(
            r#"{{"format":"hacash-desktop-tx","version":1,"profile":"hac-v1","stage":"unsigned","chain_id":"56832","genesis_hash":"{}","draft_id":"{}","tx_hex":"aabb","review_id":"{}"}}"#,
            "aa".repeat(32),
            hex::encode(draft),
            hex::encode(review),
        );
        assert_eq!(String::from_utf8(bound).unwrap(), expected);

        let unbound = render_shell(
            "hac-sponsored-v1",
            Stage::Signed,
            1,
            &genesis,
            None,
            "ffee",
            &review,
        );
        assert!(String::from_utf8(unbound)
            .unwrap()
            .contains(r#""draft_id":null,"#));
    }

    #[test]
    fn suffixes_follow_stage() {
        assert_eq!(suffix_for(Stage::Unsigned), ".hacunsigned");
        assert_eq!(suffix_for(Stage::Partial), ".hacpartial");
        assert_eq!(suffix_for(Stage::Signed), ".hacsigned");
    }

    #[test]
    fn stage_validation_rejects_partial_for_single_signature_profile() {
        assert_eq!(
            validate_stage("hac-v1", Stage::Partial),
            Err(Error::TxFormat)
        );
        assert_eq!(validate_stage("hac-v1", Stage::Unsigned), Ok(()));
        assert_eq!(validate_stage("hac-v1", Stage::Signed), Ok(()));
        assert_eq!(validate_stage("hac-sponsored-v1", Stage::Partial), Ok(()));
    }

    #[test]
    fn parse_rejects_partial_stage_for_single_signature_profile() {
        let json = shell_json("aabb").replace(r#""stage":"unsigned""#, r#""stage":"partial""#);
        // Structurally fine; the profile/stage shape rule rejects it.
        assert!(parse_doc(json.as_bytes()).is_ok());
        assert_eq!(parse(json.as_bytes()), Err(Error::TxFormat));
    }

    #[test]
    fn stage_signature_counts_must_match() {
        for profile in [SINGLE_SIGNATURE_PROFILE, SPONSORED_PROFILE] {
            assert_eq!(check_stage_signatures(profile, Stage::Unsigned, 0), Ok(()));
            assert_eq!(
                check_stage_signatures(profile, Stage::Unsigned, 1),
                Err(Error::TxFormat)
            );
            assert_eq!(
                check_stage_signatures(profile, Stage::Partial, 0),
                Err(Error::TxFormat)
            );
            assert_eq!(
                check_stage_signatures(profile, Stage::Signed, 0),
                Err(Error::TxFormat)
            );
            assert_eq!(
                check_stage_signatures(profile, Stage::Signed, 3),
                Err(Error::TxFormat)
            );
        }
        assert_eq!(
            check_stage_signatures(SINGLE_SIGNATURE_PROFILE, Stage::Signed, 1),
            Ok(())
        );
        assert_eq!(
            check_stage_signatures(SINGLE_SIGNATURE_PROFILE, Stage::Signed, 2),
            Err(Error::TxFormat)
        );
        assert_eq!(
            check_stage_signatures(SPONSORED_PROFILE, Stage::Partial, 1),
            Ok(())
        );
        assert_eq!(
            check_stage_signatures(SPONSORED_PROFILE, Stage::Partial, 2),
            Err(Error::TxFormat)
        );
        assert_eq!(
            check_stage_signatures(SPONSORED_PROFILE, Stage::Signed, 1),
            Err(Error::TxFormat)
        );
        assert_eq!(
            check_stage_signatures(SPONSORED_PROFILE, Stage::Signed, 2),
            Ok(())
        );
    }

    // --- shell parse: rejections (V05 matrix) ------------------------------

    #[test]
    fn duplicate_key_is_rejected() {
        let json = shell_json("aabb").replace(
            r#""stage":"unsigned""#,
            r#""stage":"unsigned","stage":"signed""#,
        );
        // Proven at the structural (visitor) level: this is a duplicate-key
        // rejection, not the fail-closed seam.
        assert!(parse_doc(json.as_bytes()).is_err());
        assert_eq!(parse(json.as_bytes()), Err(Error::TxFormat));
    }

    #[test]
    fn duplicate_key_via_escape_spelling_is_rejected() {
        // Keys resolve before matching, so an escape-spelled second copy
        // collides with its plain spelling.
        let json = shell_json("aabb").replace(
            r#""tx_hex":"aabb""#,
            r#""tx_hex":"aabb","tx_h\u0065x":"ccdd""#,
        );
        assert!(parse_doc(json.as_bytes()).is_err());
    }

    #[test]
    fn missing_draft_id_key_is_rejected_but_explicit_null_is_structural_unbound() {
        let missing =
            shell_json("aabb").replace(&format!(r#""draft_id":"{}","#, "bb".repeat(16)), "");
        assert!(parse_doc(missing.as_bytes()).is_err());

        let null = shell_json("aabb").replace(
            &format!(r#""draft_id":"{}","#, "bb".repeat(16)),
            r#""draft_id":null,"#,
        );
        // Structurally the explicit null is the unbound shell (§5.1): the
        // visitor accepts it and surfaces None. End-to-end the tx bytes
        // here are not a real transaction, so the decode gate still fails
        // with a format error; the sdk-built roundtrip asserts
        // `draft_id == None` on a fully valid shell.
        let doc = parse_doc(null.as_bytes()).expect("explicit null is structurally accepted");
        assert_eq!(doc.draft_id.0, None);
        assert_eq!(parse(null.as_bytes()), Err(Error::TxFormat));
    }

    #[test]
    fn unknown_version_is_rejected() {
        let json = shell_json("aabb").replace(r#""version":1"#, r#""version":2"#);
        assert!(parse_doc(json.as_bytes()).is_err());
    }

    #[test]
    fn non_integer_version_is_rejected() {
        for spelling in [r#""version":1.0"#, r#""version":"1""#, r#""version":-1"#] {
            let json = shell_json("aabb").replace(r#""version":1"#, spelling);
            assert!(parse_doc(json.as_bytes()).is_err(), "{spelling}");
        }
    }

    #[test]
    fn wrong_format_literal_is_rejected() {
        let json = shell_json("aabb").replace(
            r#""format":"hacash-desktop-tx""#,
            r#""format":"hacash-desktop-watch""#,
        );
        assert!(parse_doc(json.as_bytes()).is_err());
    }

    #[test]
    fn unknown_profile_is_rejected() {
        let json = shell_json("aabb").replace(r#""profile":"hac-v1""#, r#""profile":"hac-v2""#);
        // Structurally fine; rejected by the caller's profile registry.
        assert!(parse_doc(json.as_bytes()).is_ok());
        assert_eq!(parse(json.as_bytes()), Err(Error::TxFormat));
    }

    #[test]
    fn unknown_key_is_rejected() {
        let json = shell_json("aabb").replace(r#"{"format""#, r#"{"note":"wrong","format""#);
        assert!(parse_doc(json.as_bytes()).is_err());
    }

    #[test]
    fn oversize_shell_is_rejected_before_parse() {
        let mut json = shell_json("aabb");
        json.insert_str(
            json.len() - 1,
            &format!("\"pad\":\"{}\",", "x".repeat(MAX_SHELL_BYTES)),
        );
        let oversized = json.as_bytes();
        assert!(oversized.len() > MAX_SHELL_BYTES);
        assert_eq!(parse(oversized), Err(Error::TxTooLarge));
    }

    #[test]
    fn oversize_transaction_is_rejected() {
        let big_hex = "ab".repeat(MAX_TX_BYTES + 1);
        let json = shell_json(&big_hex);
        // The document itself is structurally fine; the byte cap fires
        // after hex decoding.
        assert!(parse_doc(json.as_bytes()).is_ok());
        assert_eq!(parse(json.as_bytes()), Err(Error::TxTooLarge));
    }

    #[test]
    fn truncated_json_is_rejected() {
        let json = shell_json("aabb");
        let cut = &json[..json.len() / 2];
        assert_eq!(parse(cut.as_bytes()), Err(Error::TxFormat));
        assert_eq!(parse(&[]), Err(Error::TxFormat));
        assert_eq!(parse(b"   "), Err(Error::TxFormat));
    }

    #[test]
    fn trailing_bytes_after_document_are_rejected() {
        let json = shell_json("aabb");
        assert_eq!(
            parse(format!("{json}}}}}").as_bytes()),
            Err(Error::TxFormat)
        );
        assert_eq!(
            parse(format!("{json}\n{{}}").as_bytes()),
            Err(Error::TxFormat)
        );
        assert_eq!(
            parse(format!("{json} aabb").as_bytes()),
            Err(Error::TxFormat)
        );
    }

    #[test]
    fn json_array_document_is_rejected() {
        assert_eq!(parse(b"[1,2,3]"), Err(Error::TxFormat));
        assert_eq!(parse(b"\"hacash-desktop-tx\""), Err(Error::TxFormat));
        assert_eq!(parse(b"null"), Err(Error::TxFormat));
    }

    #[test]
    fn invalid_utf8_is_rejected() {
        let mut bytes = shell_json("aabb").into_bytes();
        bytes.insert(2, 0xFF);
        assert_eq!(parse(&bytes), Err(Error::TxFormat));
    }

    #[test]
    fn deeply_nested_json_is_rejected_without_panicking() {
        // Deeply nested values under a known key and a deeply nested
        // document shape must both fail cleanly (serde's recursion guard
        // or an immediate type error, never a panic).
        let deep = "[".repeat(4_096) + &"]".repeat(4_096);
        let under_key =
            shell_json("aabb").replace(r#""tx_hex":"aabb""#, &format!(r#""tx_hex":{deep}"#));
        assert_eq!(parse(under_key.as_bytes()), Err(Error::TxFormat));
        assert_eq!(parse(deep.as_bytes()), Err(Error::TxFormat));
    }

    // --- shell parse: field spellings ---------------------------------------

    #[test]
    fn tx_hex_spellings_are_canonical_only() {
        for spelling in ["AA", "aA", "0xaabb", "aa bb", "aabb ", "aa,bb", "aa\nbb"] {
            let json = shell_json(spelling);
            assert!(parse_doc(json.as_bytes()).is_err(), "spelling {spelling:?}");
        }
        // A valid spelling of a 3-byte body passes the structural layer and
        // fails only at the fail-closed decode seam (phase 1).
        let json = shell_json("aabbcc");
        assert!(parse_doc(json.as_bytes()).is_ok());
        assert_eq!(parse(json.as_bytes()), Err(Error::TxFormat));
    }

    #[test]
    fn chain_id_spellings_are_canonical_only() {
        for spelling in [
            "056832",
            "00",
            "+56832",
            " 56832",
            "56832 ",
            "abc",
            "4294967296",
            "56832.0",
            "",
        ] {
            let json = shell_json("aabb").replace(
                r#""chain_id":"56832""#,
                &format!(r#""chain_id":"{spelling}""#),
            );
            assert!(parse_doc(json.as_bytes()).is_err(), "spelling {spelling:?}");
        }
        // "0" itself is canonical zero and structurally accepted.
        let zero = shell_json("aabb").replace(r#""chain_id":"56832""#, r#""chain_id":"0""#);
        assert!(parse_doc(zero.as_bytes()).is_ok());
    }

    #[test]
    fn genesis_hash_must_be_lowercase_hex() {
        for spelling in [
            "AA".repeat(32).as_str(),
            "aa".repeat(31).as_str(),
            "aa".repeat(33).as_str(),
        ] {
            let json = shell_json("aabb").replace(&"aa".repeat(32), spelling);
            assert!(parse_doc(json.as_bytes()).is_err(), "spelling {spelling:?}");
        }
    }

    #[test]
    fn draft_id_spellings_are_strict() {
        for spelling in [
            "bb".repeat(15).as_str(),
            "bb".repeat(17).as_str(),
            "BB".repeat(16).as_str(),
            "zz".repeat(16).as_str(),
            "",
        ] {
            let json = shell_json("aabb").replace(&"bb".repeat(16), spelling);
            assert!(parse_doc(json.as_bytes()).is_err(), "spelling {spelling:?}");
        }
    }

    #[test]
    fn review_id_must_be_lowercase_hex() {
        let json = shell_json("aabb").replace(&"cc".repeat(32), "CC".repeat(32).as_str());
        assert!(parse_doc(json.as_bytes()).is_err());
    }

    // --- cross-fed foreign formats (V05) -------------------------------------

    #[test]
    fn p1_watch_file_is_rejected() {
        // P1 `.hacwatch` shape (vault.rs): `kind = "hacash-public-accounts"`.
        let watch = r#"{"kind":"hacash-public-accounts","version":1,"accounts":[{"address":"1Abc","label":"x"}]}"#;
        assert_eq!(parse(watch.as_bytes()), Err(Error::TxFormat));
    }

    #[test]
    fn p1_backup_file_is_rejected() {
        // P1 `.hacbackup` fixed header (vault.rs): `HACBKP1\0`.
        let mut backup = b"HACBKP1\0".to_vec();
        backup.extend_from_slice(&[0x37; 128]);
        assert_eq!(parse(&backup), Err(Error::TxFormat));
    }

    // --- raw hex entry (§5.3) -------------------------------------------------

    #[test]
    fn raw_hex_accepts_case_compatible_input_and_trims_edges() {
        assert_eq!(from_raw_hex("aabb", MAX_TX_BYTES), Ok(vec![0xAA, 0xBB]));
        assert_eq!(from_raw_hex("AABB", MAX_TX_BYTES), Ok(vec![0xAA, 0xBB]));
        assert_eq!(from_raw_hex("aB", MAX_TX_BYTES), Ok(vec![0xAB]));
        assert_eq!(
            from_raw_hex("  \t\n aabb \r ", MAX_TX_BYTES),
            Ok(vec![0xAA, 0xBB])
        );
        assert_eq!(from_raw_hex("aabb", 1), Err(Error::TxTooLarge));
    }

    #[test]
    fn raw_hex_rejects_bad_shapes() {
        for bad in [
            "",
            "   ",
            "a",
            "aab",
            "aa bb",
            "0xaabb",
            "0XAABB",
            "{ \"json\": 1 }",
            "[]",
            "aa\taabb",
            "aa\nbb",
            "zz",
            "aa;bb",
            "3.14",
        ] {
            assert_eq!(
                from_raw_hex(bad, MAX_TX_BYTES),
                Err(Error::TxFormat),
                "input {bad:?}"
            );
        }
    }

    #[test]
    fn raw_hex_rejects_oversize() {
        let text = "ab".repeat(MAX_TX_BYTES + 1);
        assert_eq!(from_raw_hex(&text, MAX_TX_BYTES), Err(Error::TxTooLarge));
        let huge = "ab".repeat(MAX_SHELL_BYTES + 1);
        assert_eq!(from_raw_hex(&huge, MAX_TX_BYTES), Err(Error::TxTooLarge));
    }

    // --- wire walker (generic; bound to SdkAction in the pipeline tests) ------

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct TestAction {
        payload: Vec<u8>,
    }

    const TEST_ACTION_KIND: u16 = 0x0001;

    impl field::Encode for TestAction {
        fn size(&self) -> usize {
            2 + 1 + self.payload.len()
        }

        fn encode_to(&self, out: &mut Vec<u8>) {
            out.extend_from_slice(&TEST_ACTION_KIND.to_be_bytes());
            out.push(self.payload.len() as u8);
            out.extend_from_slice(&self.payload);
        }
    }

    impl<C: Copy> field::Decode<C> for TestAction {
        fn validate(&self, _ctx: C) -> sys::Ret<()> {
            Ok(())
        }
        fn decode(buf: &[u8], _ctx: C) -> std::result::Result<(Self, usize), sys::Error> {
            let short = |_| sys::errc(sys::codes::INVALID_FORMAT, "test action truncated");
            if buf.len() < 3 {
                return Err(short(()));
            }
            let kind = u16::from_be_bytes([buf[0], buf[1]]);
            if kind != TEST_ACTION_KIND {
                return Err(sys::errc(
                    sys::codes::INVALID_FORMAT,
                    "unknown test action kind",
                ));
            }
            let len = buf[2] as usize;
            if buf.len() < 3 + len {
                return Err(short(()));
            }
            Ok((
                Self {
                    payload: buf[3..3 + len].to_vec(),
                },
                3 + len,
            ))
        }
    }

    /// Standard-tx shaped fixture: ty ‖ timestamp ‖ addrlist ‖ fee ‖ 2
    /// actions ‖ signs ‖ gas_max ‖ ano_mark.
    fn walk_fixture(sign_count: usize) -> Vec<u8> {
        let mut buf = Vec::new();
        field::Uint1::from(2_u8).encode_to(&mut buf);
        field::Timestamp::from(1_700_000_000_u64).encode_to(&mut buf);
        field::AddrOrList::from_addr(field::Address::from([0_u8; 21])).encode_to(&mut buf);
        field::Amount::mei(1).encode_to(&mut buf);
        field::Uint2::from_usize(2).unwrap().encode_to(&mut buf);
        TestAction {
            payload: vec![0xAA],
        }
        .encode_to(&mut buf);
        TestAction {
            payload: vec![0xBB, 0xCC],
        }
        .encode_to(&mut buf);
        field::Uint2::from_usize(sign_count)
            .unwrap()
            .encode_to(&mut buf);
        for i in 0..sign_count {
            let fill = (i % 255) as u8 + 1;
            let sign = field::Sign {
                publickey: field::Fixed::from([fill; 33]),
                signature: field::Fixed::from([fill; 64]),
            };
            sign.encode_to(&mut buf);
        }
        field::Uint1::from(0_u8).encode_to(&mut buf);
        field::Uint1::from(0_u8).encode_to(&mut buf);
        buf
    }

    #[test]
    fn walk_recovers_signature_count_and_unsigned_bytes() {
        let unsigned = walk_fixture(0);
        let layout = walk_wire::<TestAction>(&unsigned).unwrap();
        assert_eq!(layout.sign_count, 0);
        assert_eq!(layout.unsigned_bytes, unsigned);

        let signed = walk_fixture(2);
        let layout = walk_wire::<TestAction>(&signed).unwrap();
        assert_eq!(layout.sign_count, 2);
        // Derivation must reproduce exactly the empty-signature encoding.
        assert_eq!(layout.unsigned_bytes, unsigned);
        assert_ne!(layout.unsigned_bytes, signed);

        let many = walk_fixture(300);
        let layout = walk_wire::<TestAction>(&many).unwrap();
        assert_eq!(layout.sign_count, 300);
    }

    #[test]
    fn walk_rejects_truncated_and_trailing_input() {
        let signed = walk_fixture(2);
        for cut in [
            1,
            3,
            30,
            97,
            signed.len() - 1,
            signed.len() - 2,
            signed.len() - 3,
        ] {
            assert!(
                walk_wire::<TestAction>(&signed[..cut]).is_err(),
                "cut {cut}"
            );
        }
        let mut trailing = signed.clone();
        trailing.push(0);
        assert!(walk_wire::<TestAction>(&trailing).is_err());
        assert!(walk_wire::<TestAction>(&[]).is_err());
    }

    #[test]
    fn walk_rejects_corrupt_sections() {
        // Unknown action kind.
        let mut corrupt = walk_fixture(1);
        let action_start = 1 + 5 + 21 + field::Amount::mei(1).size() + 2;
        assert_eq!(corrupt[action_start], 0);
        corrupt[action_start + 1] = 0xFF;
        assert!(walk_wire::<TestAction>(&corrupt).is_err());

        // Corrupted signature count claiming more signatures than present.
        let mut corrupt = walk_fixture(1);
        let count_start = corrupt.len() - 2 - 97 - 2;
        corrupt[count_start..count_start + 2].copy_from_slice(&5_u16.to_be_bytes());
        assert!(walk_wire::<TestAction>(&corrupt).is_err());
    }

    // --- sdk-gated pipeline: roundtrips on real transactions ----------------

    /// Two-action type-2 hac-v1 draft (ChainAllow + TransferHacTo) built by
    /// the SDK; the exact production shape of a T04 export.
    fn hac_v1_unsigned_bytes(seed: u64) -> Vec<u8> {
        let sender = sdk::Keypair::generate(seed);
        let receiver = sdk::Keypair::generate(seed + 1).address(&sdk::mainnet_address_policy());
        let actions = vec![
            sdk::action_from_json(
                r#"{"kind":1041,"chains":[56832]}"#,
                sdk::mainnet_address_policy().context(),
            )
            .expect("chain allow json"),
            sdk::action_from_json(
                &format!(
                    r#"{{"kind":1,"to":"0x{}","hacash":"1.25"}}"#,
                    hex::encode(receiver.as_bytes())
                ),
                sdk::mainnet_address_policy().context(),
            )
            .expect("transfer json"),
        ];
        let spec = sdk::TxSpec::new(
            2,
            sender.address(&sdk::mainnet_address_policy()),
            field::Amount::mei(1),
            1_700_000_000,
            0,
            actions,
        );
        sdk::txbuild::encode_transaction(
            &sdk::build_transaction(&spec, sdk::mainnet_address_policy().context())
                .expect("builds"),
        )
    }

    /// Shell JSON for the given bytes, with the review id computed by the
    /// §5.1 rule over `review_source` (the unsigned bytes a real writer
    /// uses, per §3.3).
    fn shell_json_for(
        profile: &str,
        stage: Stage,
        tx_hex: &str,
        review_source: &[u8],
        draft_id: Option<[u8; 16]>,
    ) -> String {
        let genesis = [0xAA_u8; 32];
        let review = compute_review_id(profile, 56832, &genesis, review_source);
        String::from_utf8(render_shell(
            profile,
            stage,
            56832,
            &genesis,
            draft_id.as_ref(),
            tx_hex,
            &review,
        ))
        .expect("utf8")
    }

    #[test]
    fn unsigned_shell_roundtrip_is_byte_identical() {
        let tx_bytes = hac_v1_unsigned_bytes(21);
        let draft = [0x42_u8; 16];
        let json = shell_json_for(
            "hac-v1",
            Stage::Unsigned,
            &hex::encode(&tx_bytes),
            &tx_bytes,
            Some(draft),
        );
        let shell = parse(json.as_bytes()).expect("unsigned shell parses");
        assert_eq!(shell.tx_bytes, tx_bytes);
        assert_eq!(shell.stage, Stage::Unsigned);
        assert_eq!(shell.chain_id, 56832);
        assert_eq!(shell.draft_id, Some(draft));
        // Unsigned derivation is the identity here; the review id must
        // match a fresh recomputation over the shell's own bytes.
        assert_eq!(shell.unsigned_bytes().expect("derives"), tx_bytes);
        assert_eq!(
            shell.review_id().expect("recomputes"),
            compute_review_id("hac-v1", 56832, &[0xAA; 32], &tx_bytes)
        );
        // Serialization reproduces the exact same document bytes.
        assert_eq!(shell.to_shell_bytes().expect("serializes"), json.as_bytes());
    }

    #[test]
    fn signed_shell_roundtrip_preserves_signatures_and_derives_unsigned() {
        let sender = sdk::Keypair::generate(31);
        let receiver = sdk::Keypair::generate(32).address(&sdk::mainnet_address_policy());
        let actions = vec![
            sdk::action_from_json(
                r#"{"kind":1041,"chains":[56832]}"#,
                sdk::mainnet_address_policy().context(),
            )
            .expect("chain allow json"),
            sdk::action_from_json(
                &format!(
                    r#"{{"kind":1,"to":"0x{}","hacash":"1.25"}}"#,
                    hex::encode(receiver.as_bytes())
                ),
                sdk::mainnet_address_policy().context(),
            )
            .expect("transfer json"),
        ];
        let spec = sdk::TxSpec::new(
            2,
            sender.address(&sdk::mainnet_address_policy()),
            field::Amount::mei(1),
            1_700_000_000,
            0,
            actions,
        );
        let unsigned =
            sdk::build_transaction(&spec, sdk::mainnet_address_policy().context()).expect("builds");
        let unsigned_bytes = sdk::txbuild::encode_transaction(&unsigned);
        let signed = sdk::sign_transaction(
            &unsigned,
            &[sender.account()],
            sdk::mainnet_address_policy().context(),
        )
        .expect("signs");
        let signed_bytes = sdk::txbuild::encode_transaction(&signed);
        assert_ne!(signed_bytes, unsigned_bytes);
        // One real signature is embedded; the walker must see it.
        assert_eq!(
            walk_wire::<sdk::SdkAction>(&signed_bytes)
                .expect("walks")
                .sign_count,
            1
        );

        let json = shell_json_for(
            "hac-v1",
            Stage::Signed,
            &hex::encode(&signed_bytes),
            &unsigned_bytes,
            None,
        );
        let shell = parse(json.as_bytes()).expect("signed shell parses");
        // Signatures preserved byte for byte; unbound draft surfaced as None.
        assert_eq!(shell.tx_bytes, signed_bytes);
        assert_eq!(shell.draft_id, None);
        // Derivation reproduces exactly the SDK's own unsigned encoding.
        assert_eq!(shell.unsigned_bytes().expect("derives"), unsigned_bytes);
        // Serialize → parse keeps the signed bytes identical and the
        // embedded signature protocol-verifiable.
        let again = parse(&shell.to_shell_bytes().expect("serializes")).expect("re-parses");
        assert_eq!(again.tx_bytes, signed_bytes);
        assert_eq!(again.stage, Stage::Signed);
        use base::types::TxSign as _;
        sdk::decode_transaction(&again.tx_bytes, sdk::mainnet_address_policy().context())
            .expect("decodes")
            .verify_signature(&sdk::mainnet_address_policy())
            .expect("signature verifies");
    }

    #[test]
    fn sponsored_partial_shell_roundtrip() {
        let s = sdk::Keypair::generate(41);
        let f = sdk::Keypair::generate(42);
        let r = sdk::Keypair::generate(43).address(&sdk::mainnet_address_policy());
        let actions = vec![
            sdk::action_from_json(
                r#"{"kind":1041,"chains":[56832]}"#,
                sdk::mainnet_address_policy().context(),
            )
            .expect("chain allow json"),
            sdk::action_from_json(
                &format!(
                    r#"{{"kind":14,"from":"0x{}","to":"0x{}","hacash":"1.25"}}"#,
                    hex::encode(s.address(&sdk::mainnet_address_policy()).as_bytes()),
                    hex::encode(r.as_bytes())
                ),
                sdk::mainnet_address_policy().context(),
            )
            .expect("fromto json"),
        ];
        // main = F (fee payer); only S signs so far (§6.3 first order).
        let spec = sdk::TxSpec::new(
            2,
            f.address(&sdk::mainnet_address_policy()),
            field::Amount::mei(1),
            1_700_000_000,
            0,
            actions,
        );
        let unsigned =
            sdk::build_transaction(&spec, sdk::mainnet_address_policy().context()).expect("builds");
        let unsigned_bytes = sdk::txbuild::encode_transaction(&unsigned);
        let partial = sdk::sign_transaction(
            &unsigned,
            &[s.account()],
            sdk::mainnet_address_policy().context(),
        )
        .expect("signs");
        let partial_bytes = sdk::txbuild::encode_transaction(&partial);
        assert_ne!(partial_bytes, unsigned_bytes);

        let json = shell_json_for(
            "hac-sponsored-v1",
            Stage::Partial,
            &hex::encode(&partial_bytes),
            &unsigned_bytes,
            None,
        );
        let shell = parse(json.as_bytes()).expect("partial shell parses");
        assert_eq!(shell.tx_bytes, partial_bytes);
        assert_eq!(shell.stage, Stage::Partial);
        assert_eq!(shell.unsigned_bytes().expect("derives"), unsigned_bytes);
        assert_eq!(
            parse(&shell.to_shell_bytes().expect("serializes"))
                .expect("re-parses")
                .tx_bytes,
            partial_bytes
        );
    }

    #[test]
    fn stage_must_match_the_actual_signature_count() {
        let unsigned_bytes = hac_v1_unsigned_bytes(51);
        let unsigned_hex = hex::encode(&unsigned_bytes);
        let sender = sdk::Keypair::generate(53);
        let actions = vec![
            sdk::action_from_json(
                r#"{"kind":1041,"chains":[56832]}"#,
                sdk::mainnet_address_policy().context(),
            )
            .expect("chain allow"),
            sdk::action_from_json(
                &format!(
                    r#"{{"kind":1,"to":"0x{}","hacash":"1"}}"#,
                    hex::encode(sender.address(&sdk::mainnet_address_policy()).as_bytes())
                ),
                sdk::mainnet_address_policy().context(),
            )
            .expect("transfer"),
        ];
        let spec = sdk::TxSpec::new(
            2,
            sender.address(&sdk::mainnet_address_policy()),
            field::Amount::mei(1),
            1_700_000_000,
            0,
            actions,
        );
        let unsigned =
            sdk::build_transaction(&spec, sdk::mainnet_address_policy().context()).expect("builds");
        let signed_bytes = sdk::txbuild::encode_transaction(
            &sdk::sign_transaction(
                &unsigned,
                &[sender.account()],
                sdk::mainnet_address_policy().context(),
            )
            .expect("signs"),
        );
        let derived = walk_wire::<sdk::SdkAction>(&signed_bytes)
            .expect("walks")
            .unsigned_bytes;

        // Claims "unsigned" but the body carries one signature.
        let json = shell_json_for(
            "hac-v1",
            Stage::Unsigned,
            &hex::encode(&signed_bytes),
            &derived,
            None,
        );
        assert_eq!(parse(json.as_bytes()), Err(Error::TxFormat));
        // Claims "signed" but the body has zero signatures.
        let json = shell_json_for(
            "hac-v1",
            Stage::Signed,
            &unsigned_hex,
            &unsigned_bytes,
            None,
        );
        assert_eq!(parse(json.as_bytes()), Err(Error::TxFormat));
        // Claims "partial" with zero signatures (multi-signature profile).
        let json = shell_json_for(
            "hac-sponsored-v1",
            Stage::Partial,
            &unsigned_hex,
            &unsigned_bytes,
            None,
        );
        assert_eq!(parse(json.as_bytes()), Err(Error::TxFormat));
    }

    #[test]
    fn review_id_mismatch_is_a_handoff_conflict() {
        let tx_bytes = hac_v1_unsigned_bytes(61);
        // Claim a review id computed over different bytes than the shell's
        // transaction: the recomputation must catch it (§5.1).
        let wrong_review = compute_review_id("hac-v1", 56832, &[0xAA; 32], &[0x00, 0x01]);
        let json = render_shell(
            "hac-v1",
            Stage::Unsigned,
            56832,
            &[0xAA; 32],
            None,
            &hex::encode(&tx_bytes),
            &wrong_review,
        );
        assert_eq!(
            parse_shell_bytes(&json, &known_profiles),
            Err(Error::HandoffConflict)
        );
    }

    #[test]
    fn undecodable_and_trailing_tx_bytes_are_rejected() {
        // Valid hex that is not a transaction.
        let json = shell_json_for("hac-v1", Stage::Unsigned, "aabbcc", b"aabbcc", None);
        assert_eq!(parse(json.as_bytes()), Err(Error::TxFormat));
        // A valid transaction plus trailing bytes (§5.1 rejects trailing transaction bytes).
        let tx_bytes = hac_v1_unsigned_bytes(71);
        let mut trailing = tx_bytes.clone();
        trailing.push(0);
        let json = shell_json_for(
            "hac-v1",
            Stage::Unsigned,
            &hex::encode(&trailing),
            &trailing,
            None,
        );
        assert_eq!(parse(json.as_bytes()), Err(Error::TxFormat));
    }

    #[test]
    fn raw_hex_entry_feeds_the_decode_pipeline() {
        let tx_bytes = hac_v1_unsigned_bytes(81);
        let text = format!("  {}  ", hex::encode(&tx_bytes));
        let bytes = from_raw_hex(&text, MAX_TX_BYTES).expect("raw hex accepted");
        assert_eq!(bytes, tx_bytes);
        // The same bytes decode through the SDK codec.
        assert!(sdk::decode_transaction(&bytes, sdk::mainnet_address_policy().context()).is_ok());
    }
}
