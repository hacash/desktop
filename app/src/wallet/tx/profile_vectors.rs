//! Public golden vectors and the wallet's FF-prefix boundary tests.

use base::types::TxSign as _;
use field::{AddrOrPtr, Address, Amount};
use sdk::{decode_transaction, sign_transaction, SdkAction, TxSpec};

use super::{
    build_hac_v1_unsigned, format_hac, unit_form, ChainProfile, UnsignedParams,
    DEVKIT_TEST_CHAIN_ID,
};
use crate::wallet::tx::review::review_hac_v1;

// --- frozen vector inputs -----------------------------------------------------

/// Fixed construction Unix second for every golden vector (§3: fixed time).
pub(crate) const GOLDEN_NOW: u64 = 1_766_300_000;

/// Golden transfer amount: 1.25 HAC (`125:246`).
const GOLDEN_AMOUNT: &str = "1.25";
/// Golden fee: 0.001 HAC (`1:245`).
const GOLDEN_FEE: &str = "0.001";
const R_EXPECTED_ZHU: u128 = 125_000_000;

/// Deterministic golden accounts: seeds 11 (payer S), 12 (recipient R),
/// 13 (fee payer F) — raw 32-byte secrets, never random.
fn golden_account(seed: u8) -> sys::Account {
    sys::Account::create_by_secret_key_value([seed; 32]).expect("golden seed account")
}

/// Frozen unsigned canonical bytes: hex of the exact hac-v1 unsigned
/// transaction (see `golden_vector_is_stable`). Built for
/// S=1LzGTZ3jg2pcBrd56zBK6Q7u4ajFQRu1kx -> R=1B7jYQvMUSgaa8a1V5cjpaoR619k3oqYC8,
/// 1.25 HAC, fee 0.001 HAC, timestamp 1766300000, chain id 56832.
const GOLDEN_UNSIGNED_HEX: &str = "02006947996000db3f00d429f2715383cc594258ec11d6de526697f5010100020411010000de000001006ef743fa936d7cf29b97f2754b15b5d7fb9e941ff6017d00000000";
/// Frozen signed canonical bytes: hex of the same transaction with the
/// single main (S) signature appended via `sdk::sign_transaction`.
const GOLDEN_SIGNED_HEX: &str = "02006947996000db3f00d429f2715383cc594258ec11d6de526697f5010100020411010000de000001006ef743fa936d7cf29b97f2754b15b5d7fb9e941ff6017d000102552c630b64b54bf50210c9e253d38bd4949c72e22873500f6285c2bede312a84e7d4cde67bb81e272a47613f1dfdf77b8f65768a440f08bedf73243cda6336fe3b00ef4b16ff97ab9b70e830db9297d75becf4d2bbdfe8f4483643d8c0106f970000";
/// Frozen transaction ID `id()` of the golden transaction.
const GOLDEN_ID_HEX: &str = "c96c181f73f3673336af9a131c410f05dc814f5f1e2787a1277e7a5b73a628be";
/// Frozen fee-carrying hash mirror `hash()` of the golden tx.
const GOLDEN_HASH_HEX: &str = "8c62dbe3debaa46a9c0d9e5373964a6b42ad175c71a3d7ab45a806010828c674";

fn golden_params(s: &sys::Account, r: &sys::Account) -> UnsignedParams {
    UnsignedParams {
        payer: Address::from(*s.address()),
        recipient: Address::from(*r.address()),
        amount: Amount::from(GOLDEN_AMOUNT).expect("golden amount"),
        fee: Amount::from(GOLDEN_FEE).expect("golden fee"),
        timestamp: GOLDEN_NOW,
    }
}

fn golden_unsigned_bytes() -> Vec<u8> {
    build_hac_v1_unsigned(
        &ChainProfile::devkit_test(),
        &golden_params(&golden_account(11), &golden_account(12)),
        GOLDEN_NOW,
    )
    .expect("golden unsigned builds under the frozen profile")
}

fn golden_signed_bytes() -> Vec<u8> {
    let unsigned = golden_unsigned_bytes();
    let tx = decode_transaction(&unsigned, sdk::mainnet_address_policy().context())
        .expect("golden unsigned decodes");
    let s = golden_account(11);
    let signed = sign_transaction(&tx, &[&s], sdk::mainnet_address_policy().context())
        .expect("golden signs with S");
    sdk::txbuild::encode_transaction(&signed)
}

// --- golden vectors --------------------------------------------------------------

/// The committed public vector: build -> sign -> review must reproduce the
/// frozen hex constants byte for byte, on any machine.
#[test]
fn golden_vector_is_stable() {
    let profile = ChainProfile::devkit_test();
    let s = golden_account(11);
    let r = golden_account(12);

    let unsigned = golden_unsigned_bytes();
    assert_eq!(hex::encode(&unsigned), GOLDEN_UNSIGNED_HEX, "unsigned hex");

    let signed = golden_signed_bytes();
    assert_eq!(hex::encode(&signed), GOLDEN_SIGNED_HEX, "signed hex");

    // The two hashes: S (main, type 2) signs hash(). id() is the
    // fee-free identity used for pool/chain lookups.
    let tx = decode_transaction(&unsigned, sdk::mainnet_address_policy().context())
        .expect("golden unsigned decodes");
    assert_eq!(hex::encode(tx.id().as_array()), GOLDEN_ID_HEX, "id hex");
    assert_eq!(
        hex::encode(tx.hash().as_array()),
        GOLDEN_HASH_HEX,
        "hash hex"
    );
    // The signed wire decodes back to the same mirrors.
    let signed_tx = decode_transaction(&signed, sdk::mainnet_address_policy().context())
        .expect("golden signed decodes");
    assert_eq!(signed_tx.id().as_array(), tx.id().as_array());
    assert_eq!(signed_tx.hash().as_array(), tx.hash().as_array());

    // Review agrees on every field.
    let review = review_hac_v1(&profile, &signed, GOLDEN_NOW).expect("golden reviews");
    assert!(review.complete(), "S's single signature completes hac-v1");
    assert_eq!(review.unsigned_bytes(), unsigned.as_slice());
    assert_eq!(hex::encode(review.id()), GOLDEN_ID_HEX);
    assert_eq!(hex::encode(review.hash()), GOLDEN_HASH_HEX);
    assert_eq!(review.signatures().len(), 1);
    assert_eq!(review.signatures()[0].address, Address::from(*s.address()));
    assert_eq!(review.required(), &[Address::from(*s.address())]);
    assert_eq!(review.main(), Address::from(*s.address()));
    assert_eq!(review.recipient(), Address::from(*r.address()));
    assert_eq!(review.chain_id(), DEVKIT_TEST_CHAIN_ID);
    assert_eq!(review.timestamp(), GOLDEN_NOW);
    assert_eq!(
        review.amount().to_zhu_u128_exact().expect("exact"),
        R_EXPECTED_ZHU
    );
    assert_eq!(review.fee().to_zhu_u128_exact().expect("exact"), 100_000);

    // §3.2 display: decimal HAC and canonical unit forms.
    assert_eq!(format_hac(review.amount()), "1.25");
    assert_eq!(unit_form(review.amount()), "125:246");
    assert_eq!(format_hac(review.fee()), "0.001");
    assert_eq!(unit_form(review.fee()), "1:245");

    // Unsigned review of the same body: complete = false, not an error.
    let unsigned_review = review_hac_v1(&profile, &unsigned, GOLDEN_NOW).expect("unsigned reviews");
    assert!(!unsigned_review.complete());
    assert!(unsigned_review.signatures().is_empty());
    assert_eq!(unsigned_review.unsigned_bytes(), unsigned.as_slice());
}

// --- sponsored shape (policy layer only this wave) ---------------------------------

/// The hac-sponsored-v1 shape builds and signs at the SDK level and its
/// signatures verify, but the hac-v1 review must REJECT it with the named
/// code (§6.3 is a later wave; hac-v1 never signs it).
#[test]
fn sponsored_shape_is_rejected_by_hac_v1_review() {
    let profile = ChainProfile::devkit_test();
    let s = golden_account(11);
    let r = golden_account(12);
    let f = golden_account(13);
    build_sponsored_and_review(&s, &r, &f, &profile);
}

/// Build `main=F, actions=[ChainAllow, TransferHacFromTo{from=S,to=R}]`,
/// sign with both roles through the SDK, and assert the hac-v1 review
/// rejects with `UnsupportedAction`.
fn build_sponsored_and_review(
    s: &sys::Account,
    r: &sys::Account,
    f: &sys::Account,
    profile: &ChainProfile,
) {
    use protocol::transfer::TransferHacFromTo;
    let spec = TxSpec::new(
        2,
        Address::from(*f.address()),
        Amount::from(GOLDEN_FEE).expect("fee"),
        GOLDEN_NOW,
        0,
        vec![
            SdkAction::ChainAllow(protocol::guard::ChainAllow::new(
                field::ChainIDList::from(vec![field::Uint4::from(profile.chain_id)])
                    .expect("chains"),
            )),
            SdkAction::TransferHacFromTo(TransferHacFromTo {
                from: AddrOrPtr::Addr(Address::from(*s.address())),
                to: AddrOrPtr::Addr(Address::from(*r.address())),
                hacash: Amount::from(GOLDEN_AMOUNT).expect("amount"),
            }),
        ],
    );
    let tx = sdk::build_transaction(&spec, sdk::mainnet_address_policy().context())
        .expect("sponsored builds at SDK level");
    let unsigned_hex = hex::encode(sdk::txbuild::encode_transaction(&tx));
    let signed = sign_transaction(&tx, &[f, s], sdk::mainnet_address_policy().context())
        .expect("sponsored signs with F then S");
    let bytes = sdk::txbuild::encode_transaction(&signed);
    let signed_hex = hex::encode(&bytes);

    // Both roles verified at the protocol level (F signs hash() as
    // main; S signs id()) — the shape is legitimate, just not hac-v1.
    signed
        .verify_signature(&sdk::mainnet_address_policy())
        .expect("sponsored signatures verify");

    for (name, raw) in [("unsigned", unsigned_hex), ("signed", signed_hex)] {
        let raw = hex::decode(raw).expect("round trip");
        let err = review_hac_v1(profile, &raw, GOLDEN_NOW).expect_err("sponsored must reject");
        assert_eq!(
            err,
            super::PolicyError::UnsupportedAction(
                "sponsored shape (TransferHacFromTo) belongs to hac-sponsored-v1, not hac-v1"
                    .to_string()
            ),
            "{name} sponsored input"
        );
    }
}

// --- §3.3 synthetic FF-prefix boundary ----------------------------------------------

/// A printable password whose SHA-256 starts with FF FF FF FF (found by a
/// bounded offline search; see docs/status/a1-probe.md for the search
/// command and cost). sha256("ff0000000002df6c1bf") =
/// ffffffffc08604eb0bebafff58e6fa008e3bf50018c84416258118a050dd708f, so
/// `Account::create_by` must refuse to derive this secret key.
const FF_PREFIX_PASSWORD: &str = "ff0000000002df6c1bf";

/// The legacy constructor retains its historical guard. Valid MoneyNex
/// accounts with this prefix must still import and sign through the wallet.
#[test]
fn ff_prefix_boundary_preserves_money_nex_identity_and_native_signing() {
    use crate::wallet::account::{parse_import, sign_transaction_digest};
    use zeroize::Zeroizing;

    let password = Zeroizing::new(FF_PREFIX_PASSWORD.to_owned());
    let imported_password = parse_import(&password).expect("valid synthetic password account");
    assert!(sys::Account::create_by(FF_PREFIX_PASSWORD).is_err());
    assert_eq!(&imported_password.secret()[..4], &[0xff; 4]);

    let mut key = Zeroizing::new([0u8; 32]);
    key[..4].fill(0xff);
    let imported_key = parse_import(&Zeroizing::new(hex::encode(key.as_slice())))
        .expect("valid prefixed scalar imports");
    let address = Address::from_readable(
        &imported_key.address,
        sdk::mainnet_address_policy().context(),
    )
    .unwrap();
    let digest = field::Hash::from([42; 32]);
    let signature = sign_transaction_digest(imported_key.secret(), &digest, &address)
        .expect("native signature");
    assert!(sys::Account::verify_signature(
        digest.as_array(),
        signature.publickey.as_array(),
        signature.signature.as_array()
    ));
    assert!(
        sign_transaction_digest(imported_key.secret(), &digest, &Address::from([0; 21])).is_err()
    );
    assert!(
        parse_import(&Zeroizing::new(hex::encode([0xff; 32]))).is_err(),
        "outside curve order"
    );
}

#[test]
fn next_mainnet_policy_is_distinct_and_reviewable_offline() {
    let s = golden_account(11);
    let p = ChainProfile::mainnet();
    assert_eq!(hex::encode(p.genesis_hash), crate::next_read::genesis_hex());
    let bytes =
        build_hac_v1_unsigned(&p, &golden_params(&s, &golden_account(12)), GOLDEN_NOW).unwrap();
    assert!(review_hac_v1(&ChainProfile::devkit_test(), &bytes, GOLDEN_NOW).is_err());
    assert!(review_hac_v1(&p, &golden_unsigned_bytes(), GOLDEN_NOW).is_err());
    assert_eq!(
        crate::wallet::tx::review::infer_profile_name(&bytes),
        Some(p.name)
    );
    let tx = decode_transaction(&bytes, sdk::mainnet_address_policy().context()).unwrap();
    let signed = sign_transaction(&tx, &[&s], sdk::mainnet_address_policy().context()).unwrap();
    let wire = sdk::txbuild::encode_transaction(&signed);
    let reviewed = review_hac_v1(&p, &wire, GOLDEN_NOW).unwrap();
    assert!(reviewed.complete());
    assert_eq!(reviewed.chain_id(), 0);
    assert_eq!(reviewed.unsigned_bytes(), bytes);
    assert!(crate::wallet::tx::commands_support::chain_profile(p.name).is_err());
}
