//! T10 hac-sponsored-v1 matrix (WALLET-P2-PLAN.md §6.3, §9 V07/V08).
//! Declared from `profile.rs` so `mod.rs` stays untouched.
//!
//! Layers covered, bottom-up:
//! - build/policy: the §6.3 whitelist strictness and the per-account
//!   balance policy (S pays the amount, F pays the fee, F receives nothing);
//! - review: the 8-stage pipeline for the sponsored profile, strict in BOTH
//!   directions against the hac-v1 shape, per-role digests (F signs
//!   `hash()`, S signs `id`), required set `[F, S]`, byte-exact
//!   re-verification including partial states;
//! - signer sessions: §9 V07 sequential/reverse/same-vault/independent-
//!   vault/raw-hex/JSON append flows with progress 0/2 → 1/2 → 2/2, old
//!   signatures byte-preserved and new items appended at the END;
//! - merge: §9 V08 intersection/idempotency/conflict/fee-change rules plus
//!   the §6.3 unbound-draft binding rules;

use base::types::{TxBuilder, TxProtocol as _, TxSign as _};
use field::{AddrOrPtr, Address, Amount, Hash};
use protocol::guard::ChainAllow;
use protocol::transfer::{TransferHacFrom, TransferHacFromTo};
use sdk::{decode_transaction, sign_transaction, PreludeStub, SdkAction};

use super::{
    build_hac_sponsored_unsigned, build_hac_v1_unsigned, ChainProfile, PolicyError,
    SponsoredParams, DEVKIT_TEST_CHAIN_ID,
};
use crate::wallet::tx::handoff::{self, Stage, TxShell};
use crate::wallet::tx::review::{review_hac_sponsored_v1, review_hac_v1, TxReview};
use crate::wallet::tx::signer::{
    append_signature, authorize_append, merge_sessions, merge_sign_lists, open_session,
    AuthContext, ConfirmStep, ExportPayload, PendingAuth, ReceiptStore, SigningSession, TxSource,
    WINDOW_OFFLINE,
};
use crate::wallet::vault::{Record, Unlocked, Vault};
use crate::wallet::{account::parse_import, Error};

const NOW: u64 = 1_766_300_000;
const PASSWORD: &[u8] = b"sponsored-matrix-passphrase";

/// Canonical §3.2/§8.4 example: amount 1.25 HAC, fee 0.001 HAC.
const AMOUNT: &str = "1.25";
const FEE: &str = "0.001";

// Deterministic roles: S = seed 11, R = seed 12, F = seed 13, Z = seed 14.
const S: u8 = 11;
const R: u8 = 12;
const F: u8 = 13;
const Z: u8 = 14;

fn account(seed: u8) -> sys::Account {
    sys::Account::create_by_secret_key_value([seed; 32]).expect("seed account")
}

fn addr(seed: u8) -> Address {
    Address::from(*account(seed).address())
}

fn readable(seed: u8) -> String {
    addr(seed).to_readable()
}

fn hac_v1_profile() -> ChainProfile {
    ChainProfile::devkit_test()
}

fn sponsored_profile() -> ChainProfile {
    ChainProfile::devkit_test_sponsored()
}

fn sponsored_params() -> SponsoredParams {
    SponsoredParams {
        fee_payer: addr(F),
        sender: addr(S),
        recipient: addr(R),
        amount: Amount::from(AMOUNT).expect("amount"),
        fee: Amount::from(FEE).expect("fee"),
        timestamp: NOW,
    }
}

fn sponsored_unsigned() -> Vec<u8> {
    build_hac_sponsored_unsigned(&sponsored_profile(), &sponsored_params(), NOW)
        .expect("sponsored unsigned builds")
}

/// Sign the canonical sponsored transaction with the given accounts in wire
/// order (each signs its own per-role digest via the SDK).
fn sign_sponsored(order: &[u8]) -> Vec<u8> {
    let unsigned = sponsored_unsigned();
    let tx = decode_transaction(&unsigned, sdk::mainnet_address_policy().context())
        .expect("unsigned decodes");
    let accounts: Vec<sys::Account> = order.iter().map(|seed| account(*seed)).collect();
    let refs: Vec<&sys::Account> = accounts.iter().collect();
    let signed =
        sign_transaction(&tx, &refs, sdk::mainnet_address_policy().context()).expect("signs");
    sdk::txbuild::encode_transaction(&signed)
}

/// (public key, signature) pairs of a signed transaction, in wire order.
fn wire_signs(bytes: &[u8]) -> Vec<([u8; 33], [u8; 64])> {
    let tx = decode_transaction(bytes, sdk::mainnet_address_policy().context()).expect("decodes");
    tx.signs()
        .iter()
        .map(|sign| (*sign.publickey.as_array(), *sign.signature.as_array()))
        .collect()
}

/// Review under the sponsored profile with a fixed clock.
fn reviewed(bytes: &[u8]) -> TxReview {
    review_hac_sponsored_v1(&sponsored_profile(), bytes, NOW).expect("sponsored review passes")
}

/// Craft a raw sponsored-shape transaction with arbitrary fee/timestamp via
/// the raw builder (the whitelist bypasses the wallet build path).
fn craft_sponsored(fee: Option<Amount>, timestamp: Option<u64>) -> Vec<u8> {
    let mut builder = TxBuilder::<SdkAction, PreludeStub>::standard_by(
        2,
        addr(F),
        fee.unwrap_or_else(|| Amount::from(FEE).expect("fee")),
        timestamp.unwrap_or(NOW),
    )
    .expect("craft builder");
    builder.set_gas_max(0).expect("gas");
    builder.set_ano_mark(0).expect("ano");
    builder
        .push_action(SdkAction::ChainAllow(ChainAllow::new(
            field::ChainIDList::from(vec![field::Uint4::from(DEVKIT_TEST_CHAIN_ID)])
                .expect("chains"),
        )))
        .expect("guard");
    builder
        .push_action(SdkAction::TransferHacFromTo(TransferHacFromTo {
            from: AddrOrPtr::Addr(addr(S)),
            to: AddrOrPtr::Addr(addr(R)),
            hacash: Amount::from(AMOUNT).expect("amount"),
        }))
        .expect("transfer");
    sdk::txbuild::encode_transaction(&builder.build())
}

/// Insert a raw signature item (unchecked) into a signed transaction: used
/// to produce well-formed but WRONG-ROLE signatures for the per-role digest
/// boundary tests.
fn with_unchecked_sign(bytes: &[u8], signer: u8, digest: &Hash) -> Vec<u8> {
    let tx = decode_transaction(bytes, sdk::mainnet_address_policy().context()).expect("decodes");
    let mut builder = TxBuilder::<SdkAction, PreludeStub>::from_transaction(tx);
    let sign = field::Sign::create_by(&account(signer), digest);
    builder
        .push_sign(sign, &sdk::mainnet_address_policy())
        .expect("unchecked insert");
    sdk::txbuild::encode_transaction(&builder.build())
}

// ---------------------------------------------------------------------------
// build + balance policy (§6.3, §3.2)
// ---------------------------------------------------------------------------

#[test]
fn sponsored_build_whitelist_and_required_set() {
    let unsigned = sponsored_unsigned();
    assert!(unsigned.len() <= sponsored_profile().max_tx_bytes);

    // The unsigned review carries the exact §6.3 fields: main = F, sender =
    // S, recipient = R, required = [F, S] (legacy req_sign order: main
    // first, then the action's req_sign = from, deduplicated).
    let review = reviewed(&unsigned);
    assert!(!review.complete(), "unsigned has zero of two signatures");
    assert_eq!(review.main(), addr(F));
    assert_eq!(review.sender(), addr(S));
    assert_ne!(review.sender(), review.main(), "F pays, S transfers");
    assert_eq!(review.recipient(), addr(R));
    assert_eq!(review.required(), &[addr(F), addr(S)]);
    assert_eq!(review.chain_id(), DEVKIT_TEST_CHAIN_ID);
    assert_eq!(review.timestamp(), NOW);
    assert_eq!(review.unsigned_bytes(), unsigned.as_slice());
    assert_eq!(review.signatures().len(), 0);

    // Per-role digest boundary (§6.3 F's signature covers the fee, S's does not):
    // hash() differs from id, and only the main F signs the former.
    assert_ne!(review.id(), review.hash());

    // The hac-v1 review REJECTS the same unsigned bytes (strict both ways).
    let err = review_hac_v1(&hac_v1_profile(), &unsigned, NOW).expect_err("hac-v1 must reject");
    assert_eq!(
        err,
        PolicyError::UnsupportedAction(
            "sponsored shape (TransferHacFromTo) belongs to hac-sponsored-v1, not hac-v1"
                .to_string()
        )
    );
}

#[test]
fn sponsored_build_rejects_colliding_and_foreign_addresses() {
    let p = sponsored_profile();
    // Any collision among S, F, R collapses the three-party shape.
    for params in [
        SponsoredParams {
            fee_payer: addr(S),
            ..sponsored_params()
        }, // F == S
        SponsoredParams {
            recipient: addr(F),
            ..sponsored_params()
        }, // R == F
        SponsoredParams {
            recipient: addr(S),
            ..sponsored_params()
        }, // R == S
    ] {
        assert_eq!(
            build_hac_sponsored_unsigned(&p, &params, NOW),
            Err(PolicyError::SelfTransfer),
            "distinct parties are mandatory (§6.3 三者不同)"
        );
    }

    // System address as sender (is_privkey_unknown).
    let system = Address::from([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1,
    ]);
    assert!(sdk::mainnet_address_policy().is_unknown(&system));
    let params = SponsoredParams {
        sender: system,
        ..sponsored_params()
    };
    assert!(matches!(
        build_hac_sponsored_unsigned(&p, &params, NOW),
        Err(PolicyError::AddressPolicy(_))
    ));

    // Contract-version fee payer.
    let contract = Address::from([
        1, b'c', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    let params = SponsoredParams {
        fee_payer: contract,
        ..sponsored_params()
    };
    assert!(matches!(
        build_hac_sponsored_unsigned(&p, &params, NOW),
        Err(PolicyError::AddressPolicy(_))
    ));
}

#[test]
fn sponsored_build_rejects_bad_fee_amount_and_time() {
    let p = sponsored_profile();
    // Fee over the local cap (§3.2: files cannot raise the cap).
    let params = SponsoredParams {
        fee: Amount::from("1.00000001").expect("fee"),
        ..sponsored_params()
    };
    assert_eq!(
        build_hac_sponsored_unsigned(&p, &params, NOW),
        Err(PolicyError::FeeOverCap)
    );
    // Zero fee and zero amount.
    let params = SponsoredParams {
        fee: Amount::from("0").expect("zero"),
        ..sponsored_params()
    };
    assert_eq!(
        build_hac_sponsored_unsigned(&p, &params, NOW),
        Err(PolicyError::AmountNotPositive)
    );
    let params = SponsoredParams {
        amount: Amount::from("0").expect("zero"),
        ..sponsored_params()
    };
    assert_eq!(
        build_hac_sponsored_unsigned(&p, &params, NOW),
        Err(PolicyError::AmountNotPositive)
    );
    // More than 24h ahead and behind: no new signing (§3.1.5).
    let window = 24 * 60 * 60;
    let params = SponsoredParams {
        timestamp: NOW + window + 1,
        ..sponsored_params()
    };
    assert_eq!(
        build_hac_sponsored_unsigned(&p, &params, NOW),
        Err(PolicyError::TimeFuture)
    );
    let params = SponsoredParams {
        timestamp: NOW - window - 1,
        ..sponsored_params()
    };
    assert_eq!(
        build_hac_sponsored_unsigned(&p, &params, NOW),
        Err(PolicyError::TimeStale)
    );
    // Beyond the wire u40 range: rejected before the builder truncates.
    let params = SponsoredParams {
        timestamp: (1u64 << 40) + 1,
        ..sponsored_params()
    };
    assert_eq!(
        build_hac_sponsored_unsigned(&p, &params, NOW),
        Err(PolicyError::TimestampRange)
    );
    // Slightly ahead but inside the window: builds (submission gate is A's).
    let params = SponsoredParams {
        timestamp: NOW + 60,
        ..sponsored_params()
    };
    assert!(build_hac_sponsored_unsigned(&p, &params, NOW).is_ok());
}

#[test]
fn sponsored_balance_policy_checks_s_and_f_separately() {
    // §8.4 opening balances: S 10 HAC, F 1 HAC — both obligations covered.
    let check = super::check_sponsored_balances(
        125_000_000,
        100_000,
        Some(1_000_000_000),
        Some(100_000_000),
    );
    assert!(check.fully_covered());
    assert!(!check.any_shortfall());

    // S short, F covered: the shortfall names the sender only.
    let check =
        super::check_sponsored_balances(125_000_000, 100_000, Some(124_000_000), Some(100_000));
    assert_eq!(
        check.sender,
        super::SponsorBalanceSide::ShortBy(1_000_000),
        "S short by exactly 0.01 HAC"
    );
    assert_eq!(check.fee_payer, super::SponsorBalanceSide::Covered);
    assert!(check.any_shortfall());

    // F short, S covered: F pays ONLY the fee (it receives nothing), so a
    // 1 HAC balance misses a 0.001 fee by exactly 100_000 zhu... and the
    // shortfall is computed against the fee alone.
    let check =
        super::check_sponsored_balances(125_000_000, 100_000, Some(1_000_000_000), Some(99_999));
    assert_eq!(check.sender, super::SponsorBalanceSide::Covered);
    assert_eq!(
        check.fee_payer,
        super::SponsorBalanceSide::ShortBy(1),
        "F short by one zhu of fee"
    );

    // Unknown balances are explicit per side, never a silent pass.
    let check = super::check_sponsored_balances(125_000_000, 100_000, None, Some(100_000_000));
    assert_eq!(check.sender, super::SponsorBalanceSide::Unverified);
    assert_eq!(check.fee_payer, super::SponsorBalanceSide::Covered);
    assert!(!check.fully_covered(), "unknown is not covered");

    // Exact fit on both sides.
    let check =
        super::check_sponsored_balances(125_000_000, 100_000, Some(125_000_000), Some(100_000));
    assert!(check.fully_covered());
}

// ---------------------------------------------------------------------------
// review layer: per-role digests, strictness both ways (§6.3)
// ---------------------------------------------------------------------------

#[test]
fn sponsored_review_both_sign_orders_complete_with_wire_order_kept() {
    // F first, then S.
    let bytes = sign_sponsored(&[F, S]);
    let review = reviewed(&bytes);
    assert!(review.complete(), "2/2 with F first");
    assert_eq!(review.required(), &[addr(F), addr(S)]);
    assert_eq!(
        review
            .signatures()
            .iter()
            .map(|item| item.address)
            .collect::<Vec<_>>(),
        vec![addr(F), addr(S)],
        "wire order preserved"
    );
    assert_eq!(review.signatures().len(), 2);

    // S first, then F: same required set, wire order [S, F].
    let bytes = sign_sponsored(&[S, F]);
    let review = reviewed(&bytes);
    assert!(review.complete(), "2/2 with S first");
    assert_eq!(
        review
            .signatures()
            .iter()
            .map(|item| item.address)
            .collect::<Vec<_>>(),
        vec![addr(S), addr(F)]
    );

    // Whole-transaction verification passes only at 2/2.
    let tx = decode_transaction(&bytes, sdk::mainnet_address_policy().context()).expect("decodes");
    tx.verify_signature(&sdk::mainnet_address_policy())
        .expect("complete tx verifies");

    // hac-v1 review still rejects the signed sponsored body.
    assert_eq!(
        review_hac_v1(&hac_v1_profile(), &bytes, NOW),
        Err(PolicyError::UnsupportedAction(
            "sponsored shape (TransferHacFromTo) belongs to hac-sponsored-v1, not hac-v1"
                .to_string()
        ))
    );
}

#[test]
fn sponsored_review_rejects_hac_v1_shape_with_named_code() {
    // hac-v1 shape (main S, TransferHacTo) under sponsored review.
    let params = super::UnsignedParams {
        payer: addr(S),
        recipient: addr(R),
        amount: Amount::from(AMOUNT).expect("amount"),
        fee: Amount::from(FEE).expect("fee"),
        timestamp: NOW,
    };
    let hac_v1_bytes =
        build_hac_v1_unsigned(&hac_v1_profile(), &params, NOW).expect("hac-v1 builds");
    assert_eq!(
        review_hac_sponsored_v1(&sponsored_profile(), &hac_v1_bytes, NOW),
        Err(PolicyError::UnsupportedAction(
            "hac-v1 shape (TransferHacTo) belongs to hac-v1, not hac-sponsored-v1".to_string()
        ))
    );
    // Also under the single review dispatch: an hac-v1-labelled profile
    // never reviews hac-v1 bytes into a sponsored review — the dispatch is
    // by label, the whitelist stays strict either way.
    assert!(review_hac_v1(&hac_v1_profile(), &hac_v1_bytes, NOW).is_ok());
    assert!(crate::wallet::tx::review::review_for_profile(
        &sponsored_profile(),
        &hac_v1_bytes,
        NOW
    )
    .is_err());
}

#[test]
fn sponsored_review_partial_states_are_never_errors() {
    // Only S signed (S first): 1/2, complete = false, valid PARTIAL state.
    let s_first = sign_sponsored(&[S]);
    let review = reviewed(&s_first);
    assert!(!review.complete());
    assert_eq!(review.signatures().len(), 1);
    assert_eq!(review.signatures()[0].address, addr(S));
    assert_eq!(review.unsigned_bytes(), sponsored_unsigned().as_slice());

    // Only F signed: 1/2, missing S.
    let f_first = sign_sponsored(&[F]);
    let review = reviewed(&f_first);
    assert!(!review.complete());
    assert_eq!(review.signatures()[0].address, addr(F));

    // The wire signs are preserved byte for byte when S appends onto F.
    let appended = with_appended(&f_first, S);
    assert_eq!(wire_signs(&appended)[..1], wire_signs(&f_first)[..]);
    assert_eq!(wire_signs(&appended).len(), 2);
    assert!(reviewed(&appended).complete(), "S appended at the END");
}

/// Append one correct signature for `seed` onto an existing signed body
/// exactly like the signer does (temporary builder + push_sign_checked).
fn with_appended(bytes: &[u8], seed: u8) -> Vec<u8> {
    let tx = decode_transaction(bytes, sdk::mainnet_address_policy().context()).expect("decodes");
    let mut builder = TxBuilder::<SdkAction, PreludeStub>::from_transaction(tx);
    let digest = {
        let tx =
            decode_transaction(bytes, sdk::mainnet_address_policy().context()).expect("decodes");
        base::types::sign_hash_for(&tx, &addr(seed))
    };
    builder
        .push_sign_checked(
            field::Sign::create_by(&account(seed), &digest),
            &sdk::mainnet_address_policy(),
        )
        .expect("checked append");
    sdk::txbuild::encode_transaction(&builder.build())
}

#[test]
fn sponsored_review_rejects_wrong_role_and_foreign_signers() {
    // R (the recipient) must NEVER sign (§6.3 R does not sign): a well-formed R
    // signature is a hard UnknownSigner, on its own or appended.
    let unsigned = sponsored_unsigned();
    let tx =
        decode_transaction(&unsigned, sdk::mainnet_address_policy().context()).expect("decodes");
    let r_only = {
        let signed = sign_transaction(&tx, &[&account(R)], sdk::mainnet_address_policy().context())
            .expect("r signs its digest");
        sdk::txbuild::encode_transaction(&signed)
    };
    assert!(matches!(
        review_hac_sponsored_v1(&sponsored_profile(), &r_only, NOW),
        Err(PolicyError::UnknownSigner(_))
    ));
    let s_then_r = with_unchecked_sign(&sign_sponsored(&[S]), R, &tx.id());
    assert!(matches!(
        review_hac_sponsored_v1(&sponsored_profile(), &s_then_r, NOW),
        Err(PolicyError::UnknownSigner(_))
    ));

    // A wholly unrelated account Z: same hard rejection.
    let z_only = {
        let signed = sign_transaction(&tx, &[&account(Z)], sdk::mainnet_address_policy().context())
            .expect("z signs");
        sdk::txbuild::encode_transaction(&signed)
    };
    assert!(matches!(
        review_hac_sponsored_v1(&sponsored_profile(), &z_only, NOW),
        Err(PolicyError::UnknownSigner(_))
    ));

    // S signing the FEE-carrying digest (wrong role): invalid (§6.3 S's signature
    // does not cover the fee — a signature over hash() is not S's digest).
    let s_wrong = with_unchecked_sign(&sponsored_unsigned(), S, &tx.hash());
    assert!(matches!(
        review_hac_sponsored_v1(&sponsored_profile(), &s_wrong, NOW),
        Err(PolicyError::SignatureInvalid(_))
    ));

    // F signing the fee-free digest (wrong role): also invalid — the main
    // authorization MUST cover the fee.
    let f_wrong = with_unchecked_sign(&sponsored_unsigned(), F, &tx.id());
    assert!(matches!(
        review_hac_sponsored_v1(&sponsored_profile(), &f_wrong, NOW),
        Err(PolicyError::SignatureInvalid(_))
    ));
}

#[test]
fn sponsored_review_rejects_duplicate_and_corrupted_items() {
    // Wire-splice a duplicate of the LAST sign item (S in [F, S] order) and
    // bump the u16 BE sign count; layout tail: signs(u16 count + 97-byte
    // items) gas_max(1) ano_mark(1), so the count sits before TWO items.
    let mut bytes = sign_sponsored(&[F, S]);
    let item_start = bytes.len() - 2 - 97;
    let item = bytes[item_start..item_start + 97].to_vec();
    let count_pos = bytes.len() - 2 - 2 * 97 - 2;
    assert_eq!(&bytes[count_pos..count_pos + 2], &[0x00, 0x02], "two items");
    bytes[count_pos + 1] = 0x03;
    bytes.splice(item_start..item_start, item);
    assert_eq!(
        review_hac_sponsored_v1(&sponsored_profile(), &bytes, NOW),
        Err(PolicyError::DuplicateSignature)
    );

    // Corrupted signature bytes: hard SignatureInvalid.
    let mut bytes = sign_sponsored(&[F, S]);
    let last_sig_byte = bytes.len() - 4; // one 97-byte item above gas+ano
    bytes[last_sig_byte] ^= 0x01;
    assert!(matches!(
        review_hac_sponsored_v1(&sponsored_profile(), &bytes, NOW),
        Err(PolicyError::SignatureInvalid(_))
    ));
}

#[test]
fn sponsored_review_fee_tamper_breaks_only_f_authorization() {
    // §6.3 boundary in its sharpest form: S's signature does NOT bind the
    // fee, so raising the fee INVALIDATES F's signature while S's stays
    // cryptographically valid — and the review still rejects the file
    // because F's authorization no longer matches the body.
    let f_first = sign_sponsored(&[F]);
    let s_first = sign_sponsored(&[S]);
    let s_bytes = {
        // Take F+S and re-sign only S's item over the RAISED-fee body is
        // impossible without F; craft by tampering the fee on an S-only
        // partial: S's digest excludes the fee, so the signature still
        // verifies — the byte-exact rebuild and F's absence keep this a
        // valid PARTIAL file.
        let raised = TxBuilder::<SdkAction, PreludeStub>::from_transaction(
            decode_transaction(&s_first, sdk::mainnet_address_policy().context()).expect("decodes"),
        );
        let mut builder = raised;
        builder
            .set_fee(Amount::from("0.002").expect("new fee"))
            .expect("set fee");
        sdk::txbuild::encode_transaction(&builder.build())
    };
    let review = review_hac_sponsored_v1(&sponsored_profile(), &s_bytes, NOW)
        .expect("S's fee-free authorization survives a fee change");
    assert!(!review.complete(), "still missing F");
    assert_eq!(review.signatures()[0].address, addr(S));
    assert_eq!(review.fee().to_zhu_u128_exact().expect("exact"), 200_000);

    // The same fee change on an F-bearing body kills F's signature.
    let mut builder = TxBuilder::<SdkAction, PreludeStub>::from_transaction(
        decode_transaction(&f_first, sdk::mainnet_address_policy().context()).expect("decodes"),
    );
    builder
        .set_fee(Amount::from("0.002").expect("new fee"))
        .expect("set fee");
    let f_broken = sdk::txbuild::encode_transaction(&builder.build());
    assert!(matches!(
        review_hac_sponsored_v1(&sponsored_profile(), &f_broken, NOW),
        Err(PolicyError::SignatureInvalid(_))
    ));
}

#[test]
fn sponsored_review_action_topology_rejections() {
    let p = sponsored_profile();

    // Kind 13 misuse (§6.3 action 13 transfers to main and must not be used here).
    let kind13 = {
        let mut builder = TxBuilder::<SdkAction, PreludeStub>::standard_by(
            2,
            addr(F),
            Amount::from(FEE).expect("fee"),
            NOW,
        )
        .expect("builder");
        builder.set_gas_max(0).expect("gas");
        builder.set_ano_mark(0).expect("ano");
        builder
            .push_action(SdkAction::ChainAllow(ChainAllow::new(
                field::ChainIDList::from(vec![field::Uint4::from(DEVKIT_TEST_CHAIN_ID)])
                    .expect("chains"),
            )))
            .expect("guard");
        builder
            .push_action(SdkAction::TransferHacFrom(TransferHacFrom {
                from: AddrOrPtr::Addr(addr(S)),
                hacash: Amount::from(AMOUNT).expect("amount"),
            }))
            .expect("transfer");
        sdk::txbuild::encode_transaction(&builder.build())
    };
    assert_eq!(
        review_hac_sponsored_v1(&p, &kind13, NOW),
        Err(PolicyError::UnsupportedAction(
            "action kind 0x000D is outside the hac-sponsored-v1 whitelist".to_string()
        ))
    );

    // Pointer source (addrlist head = F) instead of a direct address.
    let ptr_from = {
        let mut builder = TxBuilder::<SdkAction, PreludeStub>::standard_by(
            2,
            addr(F),
            Amount::from(FEE).expect("fee"),
            NOW,
        )
        .expect("builder");
        builder.set_gas_max(0).expect("gas");
        builder.set_ano_mark(0).expect("ano");
        builder
            .push_action(SdkAction::ChainAllow(ChainAllow::new(
                field::ChainIDList::from(vec![field::Uint4::from(DEVKIT_TEST_CHAIN_ID)])
                    .expect("chains"),
            )))
            .expect("guard");
        builder
            .push_action(SdkAction::TransferHacFromTo(TransferHacFromTo {
                from: AddrOrPtr::Ptr(0),
                to: AddrOrPtr::Addr(addr(R)),
                hacash: Amount::from(AMOUNT).expect("amount"),
            }))
            .expect("transfer");
        sdk::txbuild::encode_transaction(&builder.build())
    };
    assert_eq!(
        review_hac_sponsored_v1(&p, &ptr_from, NOW),
        Err(PolicyError::ActionShape(
            "TransferHacFromTo source must be a direct address, not a pointer".to_string()
        ))
    );

    // Swapped order: transfer first, guard second.
    let swapped = {
        let mut builder = TxBuilder::<SdkAction, PreludeStub>::standard_by(
            2,
            addr(F),
            Amount::from(FEE).expect("fee"),
            NOW,
        )
        .expect("builder");
        builder.set_gas_max(0).expect("gas");
        builder.set_ano_mark(0).expect("ano");
        builder
            .push_action(SdkAction::TransferHacFromTo(TransferHacFromTo {
                from: AddrOrPtr::Addr(addr(S)),
                to: AddrOrPtr::Addr(addr(R)),
                hacash: Amount::from(AMOUNT).expect("amount"),
            }))
            .expect("transfer");
        builder
            .push_action(SdkAction::ChainAllow(ChainAllow::new(
                field::ChainIDList::from(vec![field::Uint4::from(DEVKIT_TEST_CHAIN_ID)])
                    .expect("chains"),
            )))
            .expect("guard");
        sdk::txbuild::encode_transaction(&builder.build())
    };
    assert_eq!(
        review_hac_sponsored_v1(&p, &swapped, NOW),
        Err(PolicyError::UnsupportedAction(
            "first action is not ChainAllow".to_string()
        ))
    );

    // Multi-chain guard.
    let multi = {
        let mut builder = TxBuilder::<SdkAction, PreludeStub>::standard_by(
            2,
            addr(F),
            Amount::from(FEE).expect("fee"),
            NOW,
        )
        .expect("builder");
        builder.set_gas_max(0).expect("gas");
        builder.set_ano_mark(0).expect("ano");
        builder
            .push_action(SdkAction::ChainAllow(ChainAllow::new(
                field::ChainIDList::from(vec![
                    field::Uint4::from(DEVKIT_TEST_CHAIN_ID),
                    field::Uint4::from(1),
                ])
                .expect("chains"),
            )))
            .expect("guard");
        builder
            .push_action(SdkAction::TransferHacFromTo(TransferHacFromTo {
                from: AddrOrPtr::Addr(addr(S)),
                to: AddrOrPtr::Addr(addr(R)),
                hacash: Amount::from(AMOUNT).expect("amount"),
            }))
            .expect("transfer");
        sdk::txbuild::encode_transaction(&builder.build())
    };
    assert_eq!(
        review_hac_sponsored_v1(&p, &multi, NOW),
        Err(PolicyError::ActionShape(
            "ChainAllow must carry exactly one chain id, got 2".to_string()
        ))
    );

    // Wrong chain id (right shape) and three actions.
    let wrong_chain = craft_with_chain(1);
    assert_eq!(
        review_hac_sponsored_v1(&p, &wrong_chain, NOW),
        Err(PolicyError::ChainMismatch)
    );
    // A one-action body (guard only) for the count rejection.
    let one = {
        let mut builder = TxBuilder::<SdkAction, PreludeStub>::standard_by(
            2,
            addr(F),
            Amount::from(FEE).expect("fee"),
            NOW,
        )
        .expect("builder");
        builder.set_gas_max(0).expect("gas");
        builder.set_ano_mark(0).expect("ano");
        builder
            .push_action(SdkAction::ChainAllow(ChainAllow::new(
                field::ChainIDList::from(vec![field::Uint4::from(DEVKIT_TEST_CHAIN_ID)])
                    .expect("chains"),
            )))
            .expect("guard only");
        sdk::txbuild::encode_transaction(&builder.build())
    };
    assert_eq!(
        review_hac_sponsored_v1(&p, &one, NOW),
        Err(PolicyError::UnsupportedAction(
            "hac-sponsored-v1 carries exactly two actions, got 1".to_string()
        ))
    );
}

fn craft_with_chain(chain_id: u32) -> Vec<u8> {
    let mut builder = TxBuilder::<SdkAction, PreludeStub>::standard_by(
        2,
        addr(F),
        Amount::from(FEE).expect("fee"),
        NOW,
    )
    .expect("builder");
    builder.set_gas_max(0).expect("gas");
    builder.set_ano_mark(0).expect("ano");
    builder
        .push_action(SdkAction::ChainAllow(ChainAllow::new(
            field::ChainIDList::from(vec![field::Uint4::from(chain_id)]).expect("chains"),
        )))
        .expect("guard");
    builder
        .push_action(SdkAction::TransferHacFromTo(TransferHacFromTo {
            from: AddrOrPtr::Addr(addr(S)),
            to: AddrOrPtr::Addr(addr(R)),
            hacash: Amount::from(AMOUNT).expect("amount"),
        }))
        .expect("transfer");
    sdk::txbuild::encode_transaction(&builder.build())
}

// ---------------------------------------------------------------------------
// signer sessions: §9 V07 rows
// ---------------------------------------------------------------------------

fn sponsored_shell_document(tx_bytes: &[u8], draft: Option<[u8; 16]>, stage: Stage) -> Vec<u8> {
    TxShell {
        profile: sponsored_profile().name.to_owned(),
        stage,
        chain_id: sponsored_profile().chain_id,
        genesis_hash: sponsored_profile().genesis_hash,
        draft_id: draft,
        tx_bytes: tx_bytes.to_vec(),
    }
    .to_shell_bytes()
    .expect("shell serializes")
}

fn is_known(name: &str) -> bool {
    name == hac_v1_profile().name || name == sponsored_profile().name
}

fn receipts_fixture() -> (tempfile::TempDir, ReceiptStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = ReceiptStore::new(dir.path());
    (dir, store)
}

fn open_sponsored_file(
    bytes: &[u8],
    draft: Option<[u8; 16]>,
    stage: Stage,
    receipts: &ReceiptStore,
) -> SigningSession {
    open_session(
        TxSource::File(sponsored_shell_document(bytes, draft, stage)),
        hac_v1_profile(),
        NOW,
        0,
        [0xAA; 16],
        receipts,
    )
    .expect("sponsored session opens")
}

fn open_sponsored_raw(hex_text: String, receipts: &ReceiptStore) -> SigningSession {
    open_session(
        TxSource::RawHex(hex_text),
        hac_v1_profile(),
        NOW,
        0,
        [0xAA; 16],
        receipts,
    )
    .expect("sponsored raw session opens")
}

/// Synthetic vault with signing accounts for every `seeds` seed.
fn vault_with(seeds: &[u8]) -> (tempfile::TempDir, Vault, Unlocked) {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = Vault::new(dir.path().join("wallet"));
    let mut active = vault.create(PASSWORD).expect("vault creates");
    for seed in seeds {
        let imported =
            parse_import(&zeroize::Zeroizing::new(hex::encode([*seed; 32]))).expect("key parses");
        vault
            .add(
                &mut active,
                Record::from_import(&imported, format!("acct{seed}")).expect("valid record"),
            )
            .expect("signing account added");
    }
    (dir, vault, active)
}

fn authorize(session: &SigningSession, unlocked: &Unlocked, seed: u8, now: u64) -> PendingAuth {
    let mut pending = None;
    authorize_append(
        &mut pending,
        session,
        unlocked,
        &readable(seed),
        AuthContext {
            now_unix: now,
            generation: 1,
            window: WINDOW_OFFLINE,
        },
        [0x11; 32],
    )
    .expect("authorizes");
    pending.expect("token stored")
}

fn append(
    session: &mut SigningSession,
    unlocked: &Unlocked,
    seed: u8,
    receipts: &ReceiptStore,
) -> usize {
    let auth = authorize(session, unlocked, seed, NOW);
    let outcome = append_signature(
        session,
        auth,
        unlocked,
        NOW + 1,
        1,
        ConfirmStep::Confirmed,
        receipts,
    )
    .expect("append publishes");
    outcome.signatures_done
}

const DRAFT_A: [u8; 16] = [0x42; 16];

/// The §6.1/§6.3 display boundary on the public snapshot: the payer row is
/// the asset source S, the fee payer row is F, and `covers_fee` is false
/// (S's authorization does not bind the fee) for the sponsored profile —
/// while the hac-v1 snapshot of the same amount still reads true.
#[test]
fn v07_inspect_report_names_s_and_f_per_role() {
    let (_dir, receipts) = receipts_fixture();
    let session = open_sponsored_file(
        &sponsored_unsigned(),
        Some(DRAFT_A),
        Stage::Unsigned,
        &receipts,
    );
    let report = session.inspect_outcome().report;
    assert_eq!(report.payer, readable(S), "asset source row is S");
    assert_eq!(report.fee_payer, readable(F), "fee payer row is F");
    assert_eq!(report.recipient, readable(R));
    assert!(
        !report.covers_fee,
        "S's authorization does not bind the fee"
    );
    assert_eq!(report.signatures_missing, vec![readable(F), readable(S)]);
    assert_eq!(report.stage, "unsigned");

    // The confirm payload (FixTx native window boundary) carries the same
    // per-role split; its fields were already generic (T06), no change.
    let payload = session
        .confirm_payload(&readable(S))
        .expect("sender payload");
    assert_eq!(payload.payer, readable(S));
    assert_eq!(payload.fee_payer, readable(F));
    assert!(!payload.covers_fee);
    assert_eq!(payload.actions.len(), 2);
    let fee_payload = session
        .confirm_payload(&readable(F))
        .expect("fee payer payload");
    assert_eq!(fee_payload.authorized_signer, Some(readable(F)));
    assert!(fee_payload.covers_fee);
    assert_eq!(payload.authorized_signer, Some(readable(S)));
    assert!(session.confirm_payload(&readable(R)).is_err());

    // Contrast: the hac-v1 profile keeps payer == fee payer == main and
    // covers_fee = true (the main signature binds the fee).
    let params = super::UnsignedParams {
        payer: addr(S),
        recipient: addr(R),
        amount: Amount::from(AMOUNT).expect("amount"),
        fee: Amount::from(FEE).expect("fee"),
        timestamp: NOW,
    };
    let hac_v1_unsigned =
        build_hac_v1_unsigned(&hac_v1_profile(), &params, NOW).expect("hac-v1 builds");
    let hac_session = open_session(
        TxSource::File(
            TxShell {
                profile: hac_v1_profile().name.to_owned(),
                stage: Stage::Unsigned,
                chain_id: hac_v1_profile().chain_id,
                genesis_hash: hac_v1_profile().genesis_hash,
                draft_id: Some(DRAFT_A),
                tx_bytes: hac_v1_unsigned,
            }
            .to_shell_bytes()
            .expect("shell"),
        ),
        hac_v1_profile(),
        NOW,
        0,
        [0xAA; 16],
        &receipts,
    )
    .expect("hac-v1 session opens");
    let hac_report = hac_session.inspect_outcome().report;
    assert_eq!(hac_report.payer, readable(S));
    assert_eq!(hac_report.fee_payer, readable(S));
    assert!(hac_report.covers_fee);
}

/// V07 row 1 (S first, then F): A → B1 signs S → B2 verifies S and signs F → A.
/// Progress 0/2 → 1/2 → 2/2; old signature bytes are preserved byte for
/// byte and each new item is appended at the END.
#[test]
fn v07_sequential_s_then_f_with_byte_preservation() {
    let (_dir, receipts) = receipts_fixture();
    let unsigned = sponsored_unsigned();

    // A exports the unsigned draft as a bound shell.
    let mut b1 = open_sponsored_file(&unsigned, Some(DRAFT_A), Stage::Unsigned, &receipts);
    assert_eq!(b1.stage(), Stage::Unsigned);
    let (_, suffix) = b1.export_payload().expect("export unsigned");
    assert_eq!(suffix, ".hacunsigned");

    // B1 opens the file, signs S (same vault also holds F; each authorized
    // separately in the same-vault row below).
    let (vdir, _vault, active) = vault_with(&[S]);
    let _ = vdir;
    let signed_s = append(&mut b1, &active, S, &receipts);
    assert_eq!(signed_s, 1, "progress 1/2");
    assert_eq!(b1.stage(), Stage::Partial);
    assert_eq!(b1.export_suffix().expect("suffix"), ".hacpartial");
    let (payload, _) = b1.export_payload().expect("export partial");
    let partial_bytes = match payload {
        ExportPayload::Shell(shell) => {
            let shell = handoff::parse_shell_bytes(&shell, &is_known).expect("re-parses");
            assert_eq!(shell.stage, Stage::Partial);
            assert_eq!(shell.draft_id, Some(DRAFT_A), "binding round-trips");
            shell.tx_bytes
        }
        other => panic!("expected shell export, got {other:?}"),
    };
    assert_eq!(
        wire_signs(&partial_bytes),
        wire_signs(&sign_sponsored(&[S]))
    );

    // B2 re-decodes the partial, VERIFIES S, then signs F.
    let mut b2 = open_sponsored_file(&partial_bytes, Some(DRAFT_A), Stage::Partial, &receipts);
    let view = b2.inspect_outcome();
    assert_eq!(view.report.signatures_done, vec![readable(S)]);
    assert_eq!(view.report.signatures_missing, vec![readable(F)]);
    let (vdir2, _vault2, active2) = vault_with(&[F]);
    let _ = vdir2;
    let done = append(&mut b2, &active2, F, &receipts);
    assert_eq!(done, 2, "progress 2/2");
    assert_eq!(b2.stage(), Stage::Signed);
    let (payload, suffix) = b2.export_payload().expect("export signed");
    assert_eq!(suffix, ".hacsigned");
    let signed_bytes = match payload {
        ExportPayload::Shell(shell) => {
            let shell = handoff::parse_shell_bytes(&shell, &is_known).expect("re-parses");
            shell.tx_bytes
        }
        other => panic!("expected shell export, got {other:?}"),
    };

    // Old signature bytes preserved, new item appended at the END.
    assert_eq!(
        wire_signs(&signed_bytes)[..1],
        wire_signs(&partial_bytes)[..],
        "S's item untouched"
    );
    assert_eq!(wire_signs(&signed_bytes).len(), 2);

    // A re-imports the signed result: complete, draft binding intact.
    let a = open_sponsored_file(&signed_bytes, Some(DRAFT_A), Stage::Signed, &receipts);
    assert_eq!(a.stage(), Stage::Signed);
    assert!(a.inspect_outcome().report.signatures_missing.is_empty());
    let review = reviewed(&signed_bytes);
    assert!(review.complete(), "2/2 only when verify_signature passes");
    assert_eq!(review.unsigned_bytes(), unsigned.as_slice());
}

/// V07 row 2 (F first, then S): the reverse order completes identically; F's
/// signature binds the fee, S's does not, and the wire order follows the
/// actual signing order.
#[test]
fn v07_reverse_order_f_first() {
    let (_dir, receipts) = receipts_fixture();
    let mut b1 = open_sponsored_file(
        &sponsored_unsigned(),
        Some(DRAFT_A),
        Stage::Unsigned,
        &receipts,
    );
    let (vdir, _vault, active) = vault_with(&[F]);
    let _ = vdir;
    let done = append(&mut b1, &active, F, &receipts);
    assert_eq!(done, 1, "1/2 with F first");
    assert_eq!(b1.stage(), Stage::Partial);
    let view = b1.inspect_outcome();
    assert_eq!(view.report.signatures_done, vec![readable(F)]);
    assert_eq!(
        view.report.signatures_missing,
        vec![readable(S)],
        "missing list is order-stable (required set order)"
    );

    let (payload, _) = b1.export_payload().expect("export");
    let partial = match payload {
        ExportPayload::Shell(shell) => {
            handoff::parse_shell_bytes(&shell, &is_known)
                .expect("re-parses")
                .tx_bytes
        }
        other => panic!("expected shell export, got {other:?}"),
    };
    let mut b2 = open_sponsored_file(&partial, Some(DRAFT_A), Stage::Partial, &receipts);
    let (vdir2, _vault2, active2) = vault_with(&[S]);
    let _ = vdir2;
    let done = append(&mut b2, &active2, S, &receipts);
    assert_eq!(done, 2);
    let (payload, _) = b2.export_payload().expect("export");
    let signed = match payload {
        ExportPayload::Shell(shell) => {
            handoff::parse_shell_bytes(&shell, &is_known)
                .expect("re-parses")
                .tx_bytes
        }
        other => panic!("expected shell export, got {other:?}"),
    };
    assert_eq!(wire_signs(&signed), wire_signs(&sign_sponsored(&[F, S])));
    assert!(reviewed(&signed).complete());
}

/// V07 row 3 (same vault, different accounts): one vault holds BOTH required keys; each one
/// must be selected and authorized SEPARATELY (§6.3 even when one vault holds several required
/// keys, each is selected and authorized one by one), and the recipient key — even if present —
/// can never authorize.
#[test]
fn v07_same_vault_two_accounts_authorized_separately() {
    let (_dir, receipts) = receipts_fixture();
    let mut session = open_sponsored_file(
        &sponsored_unsigned(),
        Some(DRAFT_A),
        Stage::Unsigned,
        &receipts,
    );
    let (_vdir, _vault, active) = vault_with(&[S, F, R]);

    // R is a signing account of this vault but NOT of the required set.
    let mut pending = None;
    assert_eq!(
        authorize_append(
            &mut pending,
            &session,
            &active,
            &readable(R),
            AuthContext {
                now_unix: NOW,
                generation: 1,
                window: WINDOW_OFFLINE
            },
            [0; 32]
        ),
        Err(Error::NonSignerAccount),
        "the recipient can never sign (§6.3 R 不签)"
    );

    // Two sequential single-signature authorizations complete the tx.
    let one = append(&mut session, &active, S, &receipts);
    assert_eq!(one, 1);
    assert_eq!(session.stage(), Stage::Partial);
    let two = append(&mut session, &active, F, &receipts);
    assert_eq!(two, 2);
    assert_eq!(session.stage(), Stage::Signed);
    // No duplicate receipt suppression: two distinct signatures, two lines.
    assert_eq!(receipts.line_count().expect("lines"), 2);
}

/// V07 row 4 (separate vaults): B1 and B2 hold disjoint keystores; the partial file
/// is the only thing that crosses between them.
#[test]
fn v07_independent_vaults_sign_the_same_partial() {
    let (_dir, receipts) = receipts_fixture();
    let mut b1 = open_sponsored_file(
        &sponsored_unsigned(),
        Some(DRAFT_A),
        Stage::Unsigned,
        &receipts,
    );
    let (_dir1, _v1, active1) = vault_with(&[S]);
    append(&mut b1, &active1, S, &receipts);
    let (payload, _) = b1.export_payload().expect("export");
    let partial = match payload {
        ExportPayload::Shell(shell) => {
            handoff::parse_shell_bytes(&shell, &is_known)
                .expect("re-parses")
                .tx_bytes
        }
        other => panic!("expected shell export, got {other:?}"),
    };

    // B2's vault does not contain S and never needs it.
    let mut b2 = open_sponsored_file(&partial, Some(DRAFT_A), Stage::Partial, &receipts);
    let (_dir2, _v2, active2) = vault_with(&[F]);
    let mut pending = None;
    assert_eq!(
        authorize_append(
            &mut pending,
            &b2,
            &active2,
            &readable(S),
            AuthContext {
                now_unix: NOW,
                generation: 1,
                window: WINDOW_OFFLINE
            },
            [0; 32]
        ),
        Err(Error::NonSignerAccount),
        "B2 cannot authorize an account its vault lacks"
    );
    append(&mut b2, &active2, F, &receipts);
    assert_eq!(b2.stage(), Stage::Signed);
    assert_eq!(wire_signs(b2.bytes()), wire_signs(&sign_sponsored(&[S, F])));
}

/// V07 rows 5+6 (pure hex / pure JSON / format switch midway): the raw-hex paste entry
/// and the JSON file entry produce byte-identical signing results, and an
/// unbound JSON handoff in the middle keeps every signature byte intact.
#[test]
fn v07_cross_format_roundtrips_preserve_bytes() {
    let (_dir, receipts) = receipts_fixture();
    let unsigned = sponsored_unsigned();

    // Pure JSON path: bound shell in, bound shell out.
    let mut json_session =
        open_sponsored_file(&unsigned, Some(DRAFT_A), Stage::Unsigned, &receipts);
    let (_d1, _v1, a1) = vault_with(&[S]);
    append(&mut json_session, &a1, S, &receipts);
    let (json_payload, json_suffix) = json_session.export_payload().expect("export");
    assert_eq!(json_suffix, ".hacpartial");

    // Pure raw-hex path: paste in, raw hex out.
    let mut raw_session = open_sponsored_raw(hex::encode(&unsigned), &receipts);
    assert!(raw_session
        .inspect_outcome()
        .report
        .warnings
        .contains(&signer_warnings().to_string()));
    let (_d2, _v2, a2) = vault_with(&[S]);
    append(&mut raw_session, &a2, S, &receipts);
    let (raw_payload, raw_suffix) = raw_session.export_payload().expect("export");
    assert_eq!(raw_suffix, ".hachex");

    // Same signing order → byte-identical transaction, regardless of entry.
    let json_bytes = match (&json_payload, &raw_payload) {
        (ExportPayload::Shell(shell), ExportPayload::RawHex(text)) => {
            let reparsed = handoff::parse_shell_bytes(shell, &is_known).expect("re-parses");
            let raw_bytes = handoff::from_raw_hex(text, sponsored_profile().max_tx_bytes)
                .expect("raw re-parses");
            assert_eq!(
                reparsed.tx_bytes, raw_bytes,
                "JSON and raw carry the same tx"
            );
            reparsed.tx_bytes
        }
        _ => panic!("expected shell + raw payloads"),
    };
    assert_eq!(wire_signs(&json_bytes), wire_signs(&sign_sponsored(&[S])));

    // Mid-flow format switch: B2 receives the B1 partial as an UNBOUND JSON
    // (draft_id null, §5.3 unbound JSON), signs F, exports. The tx bytes
    // equal the all-file path's result for the same order.
    let unbound_json = sponsored_shell_document(&json_bytes, None, Stage::Partial);
    let mut b2 = open_session(
        TxSource::File(unbound_json),
        hac_v1_profile(),
        NOW,
        0,
        [0xAA; 16],
        &receipts,
    )
    .expect("unbound JSON opens");
    assert!(b2
        .inspect_outcome()
        .report
        .warnings
        .contains(&"unbound_draft".to_string()));
    let (_d3, _v3, a3) = vault_with(&[F]);
    append(&mut b2, &a3, F, &receipts);
    assert_eq!(b2.stage(), Stage::Signed);
    let (payload, suffix) = b2.export_payload().expect("export");
    assert_eq!(suffix, ".hacsigned");
    let signed = match payload {
        ExportPayload::Shell(shell) => {
            handoff::parse_shell_bytes(&shell, &is_known).expect("re-parses")
        }
        other => panic!("expected shell export, got {other:?}"),
    };
    assert_eq!(signed.draft_id, None, "unbound stays unbound");
    assert_eq!(
        wire_signs(&signed.tx_bytes),
        wire_signs(&sign_sponsored(&[S, F]))
    );

    // Unsigned bytes were never touched by any format hop.
    let review = reviewed(&signed.tx_bytes);
    assert_eq!(review.unsigned_bytes(), unsigned.as_slice());
}

fn signer_warnings() -> &'static str {
    crate::wallet::tx::signer::warnings::RAW_HEX_UNBOUND
}

/// V07 row 7, A-side half (data level only; command wiring is another
/// task): the unbound JSON can be matched back to A's original draft by
/// (profile, chain, genesis, unsigned bytes) via the recomputed review
/// fingerprint — and a wrong draft never matches.
#[test]
fn v07_a_side_unbound_import_matches_by_review_fingerprint() {
    let unsigned = sponsored_unsigned();

    // A's draft record fields (§5.2): draft id + original unsigned bytes.
    let draft_review_id = handoff::compute_review_id(
        sponsored_profile().name,
        sponsored_profile().chain_id,
        &sponsored_profile().genesis_hash,
        &unsigned,
    );

    // The unbound partial circulating between B1 and B2.
    let partial = sign_sponsored(&[S]);
    let unbound_json = sponsored_shell_document(&partial, None, Stage::Partial);
    let shell = handoff::parse_shell_bytes(&unbound_json, &is_known).expect("parses");
    assert_eq!(shell.draft_id, None);

    // Data-level match: the shell's tx derives the same unsigned bytes and
    // therefore the same review id as A's draft.
    let derived_unsigned = shell.unsigned_bytes().expect("derives");
    assert_eq!(derived_unsigned, unsigned);
    assert_eq!(
        shell.review_id().expect("review id"),
        draft_review_id,
        "A can locate the original draft from an unbound partial"
    );

    // A different draft (different amount) produces a different fingerprint.
    let other_params = SponsoredParams {
        amount: Amount::from("2").expect("amount"),
        ..sponsored_params()
    };
    let other_unsigned =
        build_hac_sponsored_unsigned(&sponsored_profile(), &other_params, NOW).expect("builds");
    let other_review_id = handoff::compute_review_id(
        sponsored_profile().name,
        sponsored_profile().chain_id,
        &sponsored_profile().genesis_hash,
        &other_unsigned,
    );
    assert_ne!(other_review_id, draft_review_id);
}

// ---------------------------------------------------------------------------
// merge: §9 V08 rows + §6.3 binding rules
// ---------------------------------------------------------------------------

fn open_partial_session(
    bytes: &[u8],
    draft: Option<[u8; 16]>,
    receipts: &ReceiptStore,
) -> SigningSession {
    let stage = if wire_signs(bytes).is_empty() {
        Stage::Unsigned
    } else if reviewed(bytes).complete() {
        Stage::Signed
    } else {
        Stage::Partial
    };
    open_sponsored_file(bytes, draft, stage, receipts)
}

/// V08 rows 1–3 (intersection of two partial signature sets / idempotent repeats / progress): two disjoint partials
/// merge to 2/2; overlapping identical signatures collapse idempotently and
/// keep the base order.
#[test]
fn v08_merge_two_partials_intersection_and_idempotency() {
    let (_dir, receipts) = receipts_fixture();
    let s_partial = sign_sponsored(&[S]);
    let f_partial = sign_sponsored(&[F]);
    let both = sign_sponsored(&[S, F]);

    // Disjoint: base [S] + incoming [F] → [S, F], 2/2.
    let mut base = open_partial_session(&s_partial, Some(DRAFT_A), &receipts);
    let incoming = open_partial_session(&f_partial, Some(DRAFT_A), &receipts);
    let outcome = merge_sessions(&mut base, &incoming, NOW + 1, false).expect("merges");
    assert_eq!(outcome.stage, Stage::Signed);
    assert_eq!(outcome.bytes, both, "base order kept, missing appended");
    assert!(reviewed(&outcome.bytes).complete());

    // Overlap: base [S, F] + incoming [S] → unchanged, idempotent.
    let mut base = open_partial_session(&both, Some(DRAFT_A), &receipts);
    let incoming = open_partial_session(&s_partial, Some(DRAFT_A), &receipts);
    let outcome = merge_sessions(&mut base, &incoming, NOW + 1, false).expect("merges");
    assert_eq!(outcome.stage, Stage::Signed);
    assert_eq!(outcome.bytes, both);

    // Two 1/2 partials that are missing the SAME signer stay 1/2: a merge
    // can never complete what no side carries (forced submission with missing signatures is rejected, merge half).
    let mut base = open_partial_session(&s_partial, Some(DRAFT_A), &receipts);
    let incoming = open_partial_session(&s_partial, Some(DRAFT_A), &receipts);
    let outcome = merge_sessions(&mut base, &incoming, NOW + 1, false).expect("merges");
    assert_eq!(outcome.stage, Stage::Partial);
    assert!(!reviewed(&outcome.bytes).complete());
}

/// V08 rows 4–6 (invalid/unrelated signatures, same-account conflict): an invalid or foreign item
/// fails the file at open (before any merge), and the same signer with
/// different signature bytes is a hard conflict at the combination layer.
#[test]
fn v08_invalid_unrelated_and_conflicting_signatures() {
    let (_dir, receipts) = receipts_fixture();

    // Invalid: corrupted signature byte → SignatureInvalid at open.
    let mut corrupted = sign_sponsored(&[S]);
    let last = corrupted.len() - 4;
    corrupted[last] ^= 0x01;
    assert!(open_session(
        TxSource::RawHex(hex::encode(&corrupted)),
        hac_v1_profile(),
        NOW,
        0,
        [0xAA; 16],
        &receipts
    )
    .is_err());

    // Unrelated: Z's signature → UnknownSigner at open.
    let unsigned_tx = decode_transaction(
        &sponsored_unsigned(),
        sdk::mainnet_address_policy().context(),
    )
    .expect("decodes");
    let z_only = {
        let signed = sign_transaction(
            &unsigned_tx,
            &[&account(Z)],
            sdk::mainnet_address_policy().context(),
        )
        .expect("z signs");
        sdk::txbuild::encode_transaction(&signed)
    };
    assert!(open_session(
        TxSource::RawHex(hex::encode(&z_only)),
        hac_v1_profile(),
        NOW,
        0,
        [0xAA; 16],
        &receipts
    )
    .is_err());

    // Same signer, different signature bytes: S signed a DIFFERENT draft
    // (amount changed → different `hash()` digest → different signature).
    // The raw sign-list combination refuses as a conflict, and the session
    // merge refuses as a generic handoff conflict (fee unchanged).
    let other_params = SponsoredParams {
        amount: Amount::from("2").expect("amount"),
        ..sponsored_params()
    };
    let other_unsigned =
        build_hac_sponsored_unsigned(&sponsored_profile(), &other_params, NOW).expect("builds");
    let other_tx = decode_transaction(&other_unsigned, sdk::mainnet_address_policy().context())
        .expect("decodes");
    let other_s = {
        let signed = sign_transaction(
            &other_tx,
            &[&account(S)],
            sdk::mainnet_address_policy().context(),
        )
        .expect("signs");
        sdk::txbuild::encode_transaction(&signed)
    };
    let to_sig = |bytes: &[u8]| -> Vec<crate::wallet::tx::signer::SigBytes> {
        wire_signs(bytes)
            .into_iter()
            .map(
                |(public_key, signature)| crate::wallet::tx::signer::SigBytes {
                    public_key,
                    signature,
                },
            )
            .collect()
    };
    assert_eq!(
        merge_sign_lists(&to_sig(&sign_sponsored(&[S])), &to_sig(&other_s)),
        Err(Error::HandoffConflict),
        "same signer, different bytes"
    );
    let mut base = open_partial_session(&sign_sponsored(&[S]), Some(DRAFT_A), &receipts);
    let incoming = open_partial_session(&other_s, Some([0x77; 16]), &receipts);
    assert!(matches!(
        merge_sessions(&mut base, &incoming, NOW + 1, false),
        Err(Error::HandoffConflict)
    ));

    // Different FEE only: S's digest excludes the fee, so S's signature is
    // BYTE-IDENTICAL on both drafts — the sign lists are idempotent and the
    // conflict cannot fire. This is exactly why the fee-change gate lives
    // at the unsigned-bytes level of merge_sessions (next test), not in the
    // sign-list combination.
    let raised_params = SponsoredParams {
        fee: Amount::from("0.002").expect("fee"),
        ..sponsored_params()
    };
    let raised_unsigned =
        build_hac_sponsored_unsigned(&sponsored_profile(), &raised_params, NOW).expect("builds");
    let raised_tx = decode_transaction(&raised_unsigned, sdk::mainnet_address_policy().context())
        .expect("decodes");
    let raised_s = {
        let signed = sign_transaction(
            &raised_tx,
            &[&account(S)],
            sdk::mainnet_address_policy().context(),
        )
        .expect("signs");
        sdk::txbuild::encode_transaction(&signed)
    };
    assert_eq!(
        wire_signs(&raised_s),
        wire_signs(&sign_sponsored(&[S])),
        "S's fee-free signature is fee-change invariant"
    );
    assert_eq!(
        merge_sign_lists(&to_sig(&sign_sponsored(&[S])), &to_sig(&raised_s))
            .expect("identical items"),
        to_sig(&sign_sponsored(&[S]))
    );

    // The same-fee different-TIMESTAMP draft is a plain conflict, not a fee
    // change (V08 different times).
    let stale_params = SponsoredParams {
        timestamp: NOW - 60,
        ..sponsored_params()
    };
    let stale_unsigned =
        build_hac_sponsored_unsigned(&sponsored_profile(), &stale_params, NOW - 1).expect("builds");
    let stale_tx = decode_transaction(&stale_unsigned, sdk::mainnet_address_policy().context())
        .expect("decodes");
    let stale_s = {
        let signed = sign_transaction(
            &stale_tx,
            &[&account(S)],
            sdk::mainnet_address_policy().context(),
        )
        .expect("signs");
        sdk::txbuild::encode_transaction(&signed)
    };
    let mut base = open_partial_session(&sign_sponsored(&[S]), Some(DRAFT_A), &receipts);
    let incoming = open_partial_session(&stale_s, Some(DRAFT_A), &receipts);
    assert!(matches!(
        merge_sessions(&mut base, &incoming, NOW + 1, false),
        Err(Error::HandoffConflict)
    ));
}

/// §6.3 fee-change policy (V08 different fees): S signed the 0.001 draft; F then
/// legitimately re-signed a RAISED-fee version per protocol (S's signature
/// survives because S's digest excludes the fee). The Desktop must refuse
/// to merge that version into the original draft.
#[test]
fn v08_fee_changed_version_is_refused_at_merge_but_opens_alone() {
    let (_dir, receipts) = receipts_fixture();
    // The fee-changed body: fee 0.002, F re-signed, S's ORIGINAL item kept.
    let raised_fee = Amount::from("0.002").expect("fee");
    let mut builder =
        TxBuilder::<SdkAction, PreludeStub>::standard_by(2, addr(F), raised_fee.clone(), NOW)
            .expect("builder");
    builder.set_gas_max(0).expect("gas");
    builder.set_ano_mark(0).expect("ano");
    builder
        .push_action(SdkAction::ChainAllow(ChainAllow::new(
            field::ChainIDList::from(vec![field::Uint4::from(DEVKIT_TEST_CHAIN_ID)])
                .expect("chains"),
        )))
        .expect("guard");
    builder
        .push_action(SdkAction::TransferHacFromTo(TransferHacFromTo {
            from: AddrOrPtr::Addr(addr(S)),
            to: AddrOrPtr::Addr(addr(R)),
            hacash: Amount::from(AMOUNT).expect("amount"),
        }))
        .expect("transfer");
    // F signs the new body, then S's old item is appended byte-identically.
    builder
        .fill_sign_account(&account(F), &sdk::mainnet_address_policy())
        .expect("f re-signs");
    let old_s = wire_signs(&sign_sponsored(&[S])).remove(0);
    builder
        .push_sign_checked(
            field::Sign {
                publickey: field::Fixed::from(old_s.0),
                signature: field::Fixed::from(old_s.1),
            },
            &sdk::mainnet_address_policy(),
        )
        .expect("S's fee-free signature still verifies on the new body");
    let changed_bytes = sdk::txbuild::encode_transaction(&builder.build());

    // Per protocol the changed version is a COMPLETE file of its own: F
    // re-signed the raised fee and S's old signature still verifies (S's
    // digest excludes the fee — it is byte-identical on both drafts). It
    // opens as an independent signed transaction; §6.3 targets merging it
    // back or returning it to A.
    let incoming = open_partial_session(&changed_bytes, Some(DRAFT_A), &receipts);
    assert_eq!(incoming.stage(), Stage::Signed);
    assert!(reviewed(&changed_bytes).complete());
    assert_eq!(
        reviewed(&changed_bytes)
            .fee()
            .to_zhu_u128_exact()
            .expect("exact"),
        200_000
    );

    // Merging it into the original draft is REFUSED with the policy code.
    let mut base = open_partial_session(&sign_sponsored(&[S]), Some(DRAFT_A), &receipts);
    assert!(matches!(
        merge_sessions(&mut base, &incoming, NOW + 1, false),
        Err(Error::FeeChanged)
    ));
    // The base is untouched by the refused merge.
    assert_eq!(base.bytes(), sign_sponsored(&[S]).as_slice());
}

/// §6.3 draft-binding rules on merge: two non-null ids must match; an
/// unbound side requires the explicit confirmation flag; the output
/// inherits the BASE binding (both null → stays null).
#[test]
fn v08_merge_draft_binding_rules() {
    let (_dir, receipts) = receipts_fixture();
    let s_partial = sign_sponsored(&[S]);
    let f_partial = sign_sponsored(&[F]);
    let other_draft = [0x77; 16];

    // Two different non-null ids → DraftConflict.
    let mut base = open_partial_session(&s_partial, Some(DRAFT_A), &receipts);
    let incoming = open_partial_session(&f_partial, Some(other_draft), &receipts);
    assert!(matches!(
        merge_sessions(&mut base, &incoming, NOW + 1, false),
        Err(Error::DraftConflict)
    ));

    // One null + one set → refused without explicit confirmation...
    let mut base = open_partial_session(&s_partial, None, &receipts);
    let incoming = open_partial_session(&f_partial, Some(DRAFT_A), &receipts);
    assert!(matches!(
        merge_sessions(&mut base, &incoming, NOW + 1, false),
        Err(Error::DraftConflict)
    ));
    // ...and WITH confirmation the output follows the BASE (null stays null).
    merge_sessions(&mut base, &incoming, NOW + 1, true).expect("confirmed merge");
    assert_eq!(base.stage(), Stage::Signed);
    let (payload, _) = base.export_payload().expect("export");
    match payload {
        ExportPayload::Shell(shell) => {
            let parsed = handoff::parse_shell_bytes(&shell, &is_known).expect("re-parses");
            assert_eq!(parsed.draft_id, None, "base binding inherited");
        }
        other => panic!("expected shell export, got {other:?}"),
    }

    // Both null → explicit confirm required; output stays unbound.
    let mut base = open_partial_session(&s_partial, None, &receipts);
    let incoming = open_partial_session(&f_partial, None, &receipts);
    assert!(matches!(
        merge_sessions(&mut base, &incoming, NOW + 1, false),
        Err(Error::DraftConflict)
    ));
    merge_sessions(&mut base, &incoming, NOW + 1, true).expect("confirmed merge");
    assert_eq!(base.stage(), Stage::Signed);

    // Identical non-null ids merge without any flag.
    let mut base = open_partial_session(&s_partial, Some(DRAFT_A), &receipts);
    let incoming = open_partial_session(&f_partial, Some(DRAFT_A), &receipts);
    merge_sessions(&mut base, &incoming, NOW + 1, false).expect("bound merge");
    assert_eq!(base.stage(), Stage::Signed);
}

/// V08 row 7 (forced submission with missing signatures is rejected, review half): a 1/2 file is a valid PARTIAL
/// state — never "signed": the live stage stays partial, exports as
/// `.hacpartial`, and the whole-transaction verification fails so nothing
/// downstream may treat it as complete.
#[test]
fn v08_missing_signature_cannot_be_pushed_to_signed() {
    let (_dir, receipts) = receipts_fixture();
    let s_partial = sign_sponsored(&[S]);
    let review = reviewed(&s_partial);
    assert!(!review.complete());
    let tx =
        decode_transaction(&s_partial, sdk::mainnet_address_policy().context()).expect("decodes");
    assert!(
        tx.verify_signature(&sdk::mainnet_address_policy()).is_err(),
        "1/2 fails whole-verify"
    );

    let session = open_partial_session(&s_partial, Some(DRAFT_A), &receipts);
    assert_eq!(session.stage(), Stage::Partial);
    assert_eq!(session.export_suffix().expect("suffix"), ".hacpartial");
    let (payload, suffix) = session.export_payload().expect("export");
    assert_eq!(suffix, ".hacpartial");
    match payload {
        ExportPayload::Shell(shell) => {
            let parsed = handoff::parse_shell_bytes(&shell, &is_known).expect("re-parses");
            assert_eq!(parsed.stage, Stage::Partial);
        }
        other => panic!("expected shell export, got {other:?}"),
    }

    // A signed shell claiming more signatures than its body carries is
    // malformed and must be rejected before a native authorization dialog.
    let lying = sponsored_shell_document(&s_partial, Some(DRAFT_A), Stage::Signed);
    assert!(matches!(
        open_session(
            TxSource::File(lying),
            hac_v1_profile(),
            NOW,
            0,
            [0xAA; 16],
            &receipts,
        ),
        Err(Error::TxFormat)
    ));
}
