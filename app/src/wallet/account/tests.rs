use super::*;

// Public results from an independent secp256k1 and Base58Check reference.
const FIRST_ADDRESS: &str = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
const FIRST_PUBLIC_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const LAST_ADDRESS: &str = "1GrLCmVQXoyJXaPJQdqssNqwxvha1eUo2E";
const LAST_PUBLIC_KEY: &str = "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn import(value: impl Into<String>) -> Result<ImportedAccount, AccountError> {
    parse_import(&Zeroizing::new(value.into()))
}

fn first_scalar() -> Zeroizing<String> {
    Zeroizing::new(format!("{:064x}", 1))
}

fn last_scalar() -> Zeroizing<String> {
    Zeroizing::new("0XFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140".into())
}

fn zero_entropy_mnemonic(count: usize, last: &str) -> Zeroizing<String> {
    Zeroizing::new(format!("{}{last}", "abandon ".repeat(count - 1)))
}

#[test]
fn private_key_precedence_and_ecmascript_whitespace() {
    let scalar = first_scalar();
    let first = parse_import(&scalar).unwrap();
    assert_eq!(first.kind, AccountKind::PrivateKey);
    assert_eq!(first.address, FIRST_ADDRESS);
    assert_eq!(first.public_key, FIRST_PUBLIC_KEY);
    assert!(!first.password_looks_like_mnemonic);

    let mixed = Zeroizing::new(format!(
        "\u{feff}0\tX\u{00a0}{}\u{2028}{}\u{3000}",
        &scalar[..32],
        &scalar[32..]
    ));
    let imported = parse_import(&mixed).unwrap();
    assert_eq!(imported.kind, AccountKind::PrivateKey);
    assert_eq!(imported.address, FIRST_ADDRESS);

    let nel = Zeroizing::new(format!("{}\u{0085}{}", &scalar[..32], &scalar[32..]));
    assert!(matches!(
        parse_import(&nel),
        Err(AccountError::UnsupportedPasswordCharacters)
    ));
}

#[test]
fn private_key_scalar_range_matches_moneynex() {
    let imported = parse_import(&last_scalar()).unwrap();
    assert_eq!(imported.address, LAST_ADDRESS);
    assert_eq!(imported.public_key, LAST_PUBLIC_KEY);

    let order =
        Zeroizing::new("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141".into());
    assert!(matches!(
        parse_import(&order),
        Err(AccountError::InvalidPrivateKey)
    ));
    assert!(matches!(
        import("0".repeat(64)),
        Err(AccountError::InvalidPrivateKey)
    ));
}

#[test]
fn all_moneynex_mnemonic_lengths_match_public_identities() {
    let cases = [
        (
            12,
            "about",
            "1HtadDVwWvHrvvDY1uXSvwT4GJ6sTCAgLH",
            "029058af2e7b6f0dc54d96925b80868515bf87f3158e95afce81927b3b772d5b24",
        ),
        (
            15,
            "address",
            "17Unu1RKi7a6PEo5sDX9zjiUit3br3YDrk",
            "027d3f2349f933525046723fae6945552b158a305c3f00eecec91b48dc20f4fdfe",
        ),
        (
            18,
            "agent",
            "1AudWZZ2iwAFTXY1FpmZ8rGKzbS9cttp9V",
            "029317b7616e86bfc41fbb05b7d0aee24c7fcdda3ff89da8a463a7a15ea71b7030",
        ),
        (
            21,
            "admit",
            "1LBDSYk7o6Tp4wvxPwnL6sSg1mEzBdW1An",
            "031a8c8d6a1fc58100645df5d217d2ee78f37220c8d98ea70e301f06944140297a",
        ),
        (
            24,
            "art",
            "14UBsH9s3qhdMW4XoTEwbfCnnkiGAnYoHX",
            "028c6c217c9f502de261f376c964cec4032ae8b7274b48b4fa932b42208bf940fa",
        ),
    ];
    for (count, last, address, public_key) in cases {
        let phrase = zero_entropy_mnemonic(count, last);
        let mixed = Zeroizing::new(format!(
            "\u{feff}{}\u{2029}",
            phrase.to_uppercase().replace(' ', "\t\u{00a0}\n")
        ));
        let imported = parse_import(&mixed).unwrap();
        assert_eq!(imported.kind, AccountKind::Mnemonic);
        assert_eq!(imported.address, address, "{count}-word public address");
        assert_eq!(imported.public_key, public_key, "{count}-word public key");
    }
}

#[test]
fn mnemonic_checksum_failure_and_password_fallback_are_distinct() {
    assert!(matches!(
        parse_import(&zero_entropy_mnemonic(12, "abandon")),
        Err(AccountError::InvalidMnemonicChecksum)
    ));

    let imported = parse_import(&zero_entropy_mnemonic(12, "notaword")).unwrap();
    assert_eq!(imported.kind, AccountKind::Password);
    assert!(imported.password_looks_like_mnemonic);
    assert_eq!(imported.address, "19mzWwE22YmCqYue9pwWjmjyMNvN1HjrJB");

    let short_phrase = import("hello world this is a short phrase").unwrap();
    assert_eq!(short_phrase.kind, AccountKind::Password);
    assert!(!short_phrase.password_looks_like_mnemonic);
}

#[test]
fn password_trims_only_the_edges_and_checks_popup_rules() {
    let password = "Dev  Pass-\tCode\u{00a0}.v1";
    let imported = import(format!("\u{feff}\t{password}\u{2028}")).unwrap();
    assert_eq!(imported.kind, AccountKind::Password);
    assert_eq!(imported.address, "16JfhqrEZnLwnS3DnhABCx5ezQ8Ha2DTZZ");
    assert_eq!(
        imported.public_key,
        "028375cdf48a00a5ad5c550591eeca192af46dab4a1816a1910902922b66a245f6"
    );
    assert_ne!(
        import(password.to_lowercase()).unwrap().address,
        imported.address
    );
    assert_ne!(
        import(password.replace("  ", " ")).unwrap().address,
        imported.address
    );

    assert!(matches!(
        import("\u{feff} abcde \u{00a0}"),
        Err(AccountError::PasswordTooShort)
    ));
    assert!(matches!(
        import("abcde?"),
        Err(AccountError::UnsupportedPasswordCharacters)
    ));
    assert!(matches!(
        import("密钥password"),
        Err(AccountError::UnsupportedPasswordCharacters)
    ));
    assert_eq!(import("abcdef").unwrap().kind, AccountKind::Password);
    assert_eq!(import("0xnotraw").unwrap().kind, AccountKind::Password);
}

#[test]
fn random_failure_is_returned_without_retrying() {
    let mut attempts = 0;
    let result = generate_account_with(|bytes| {
        attempts += 1;
        bytes[31] = 1;
        Err(AccountError::RandomUnavailable)
    });
    assert!(matches!(result, Err(AccountError::RandomUnavailable)));
    assert_eq!(attempts, 1);
}

#[test]
fn random_creation_retries_invalid_scalar_and_accepts_the_next_draw() {
    let mut attempts = 0;
    let account = generate_account_with(|bytes| {
        attempts += 1;
        if attempts > 1 {
            bytes[31] = 1;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(account.kind, AccountKind::Random);
    assert_eq!(account.address, FIRST_ADDRESS);
}

#[test]
fn random_creation_fails_after_the_last_invalid_draw() {
    let mut attempts = 0;
    let result = generate_account_with(|_| {
        attempts += 1;
        Ok(())
    });
    assert!(matches!(result, Err(AccountError::RandomUnavailable)));
    assert_eq!(attempts, RANDOM_ATTEMPTS);
}

#[test]
fn random_failure_after_an_invalid_draw_does_not_return_partially_filled_bytes() {
    let mut attempts = 0;
    let result = generate_account_with(|bytes| {
        attempts += 1;
        if attempts == 1 {
            return Ok(());
        }
        bytes[31] = 1;
        Err(AccountError::RandomUnavailable)
    });
    assert!(matches!(result, Err(AccountError::RandomUnavailable)));
    assert_eq!(attempts, 2);
}

#[test]
fn os_created_accounts_are_independent_and_have_valid_public_identities() {
    let first = generate_account().unwrap();
    let second = generate_account().unwrap();
    assert_ne!(first.address, second.address);
    assert_eq!(
        public_identity(first.secret()).unwrap().address,
        first.address
    );
    assert_eq!(
        public_identity(second.secret()).unwrap().address,
        second.address
    );
}

#[test]
fn synthetic_moneynex_accounts_survive_backup_and_authenticated_restore() {
    use super::super::vault::{export_public, Record, Vault};
    use super::super::Error;
    use std::fs;

    let workspace = tempfile::tempdir().unwrap();
    let source = Vault::new(workspace.path().join("source"));
    let restored = Vault::new(workspace.path().join("restored"));
    let password = Zeroizing::new("P1 test fixture only: vault unlock phrase".to_owned());
    let mut unlocked = source.create(password.as_bytes()).unwrap();

    let random = generate_account().unwrap();
    let mnemonic = parse_import(&zero_entropy_mnemonic(12, "about")).unwrap();
    let raw = parse_import(&last_scalar()).unwrap();
    let derived = import("Dev  Pass-\tCode\u{00a0}.v1").unwrap();
    for (label, imported) in [
        ("Synthetic random", &random),
        ("Synthetic phrase", &mnemonic),
        ("Synthetic private key", &raw),
        ("Synthetic legacy password", &derived),
    ] {
        let record = Record::from_import(imported, label.to_owned()).unwrap();
        source.add(&mut unlocked, record).unwrap();
    }
    let accounts = unlocked.snapshot().accounts;
    assert!(unlocked.snapshot().backup_revision.is_none());

    let backup_path = workspace.path().join("wallet.hacbackup");
    source.export_backup(&mut unlocked, &backup_path).unwrap();
    let snapshot = unlocked.snapshot();
    assert_eq!(snapshot.backup_revision, snapshot.revision);
    drop(unlocked);

    let wrong = Zeroizing::new("P1 test fixture: different unlock phrase".to_owned());
    assert!(matches!(
        restored.preview_restore(&backup_path, wrong.as_bytes()),
        Err(Error::AuthenticationFailed)
    ));
    assert!(!restored.exists().unwrap());

    let mut tampered = fs::read(&backup_path).unwrap();
    *tampered.last_mut().unwrap() ^= 1;
    let tampered_path = workspace.path().join("tampered.hacbackup");
    fs::write(&tampered_path, tampered).unwrap();
    assert!(matches!(
        restored.preview_restore(&tampered_path, password.as_bytes()),
        Err(Error::AuthenticationFailed)
    ));
    assert!(!restored.exists().unwrap());

    let preview = restored
        .preview_restore(&backup_path, password.as_bytes())
        .unwrap();
    assert_eq!(preview.accounts().len(), accounts.len());
    assert!(!restored.exists().unwrap());
    let imported = restored.restore(preview).unwrap();
    assert_eq!(
        imported.snapshot().backup_revision,
        snapshot.backup_revision
    );
    assert!(matches!(
        restored.preview_restore(&backup_path, password.as_bytes()),
        Err(Error::DestinationExists)
    ));
    drop(imported);

    // Reopen the restored encrypted file independently of the restore preview.
    let reloaded = restored.unlock(password.as_bytes()).unwrap();
    let recovered = reloaded.snapshot().accounts;
    for (expected, actual) in accounts.iter().zip(&recovered) {
        assert_eq!(actual.address, expected.address);
        assert_eq!(actual.label, expected.label);
        assert_eq!(actual.kind, "signing");
        assert!(reloaded.contains(&actual.address));
    }
    assert_eq!(recovered.len(), accounts.len());

    let watch_path = workspace.path().join("selected.hacwatch");
    export_public(
        &watch_path,
        &recovered,
        std::slice::from_ref(&mnemonic.address),
    )
    .unwrap();
    let export: serde_json::Value = serde_json::from_slice(&fs::read(watch_path).unwrap()).unwrap();
    let watch_accounts = export["accounts"].as_array().unwrap();
    assert_eq!(watch_accounts.len(), 1);
    assert_eq!(watch_accounts[0]["address"], mnemonic.address);
    assert_eq!(watch_accounts[0].as_object().unwrap().len(), 2);
}
