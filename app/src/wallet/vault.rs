use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305,
};
use field::Address;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::{
    account::{public_identity, ImportedAccount},
    Error, PublicAccount, Result, WalletSnapshot,
};

const VAULT_MAGIC: &[u8; 8] = b"HACVLT1\0";
const BACKUP_MAGIC: &[u8; 8] = b"HACBKP1\0";
const HEADER: usize = 8 + 16 + 24;
const MAX_FILE: usize = 256 * 1024;
const MAX_ACCOUNTS: usize = 256;
const VAULT_NAME: &str = "vault.hacvault";

#[derive(Clone, Serialize, Deserialize)]
struct Secret([u8; 32]);

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    address: String,
    label: String,
    secret: Option<Secret>,
}

impl Record {
    pub(super) fn from_import(import: &ImportedAccount, label: String) -> Result<Self> {
        let identity = public_identity(import.secret()).map_err(|_| Error::InvalidAccount)?;
        if identity.address != import.address || identity.public_key != import.public_key {
            return Err(Error::InvalidAccount);
        }
        Ok(Self {
            address: identity.address,
            label: checked_label(label)?,
            secret: Some(Secret(*import.secret())),
        })
    }

    pub(super) fn watch(address: &str, label: String) -> Result<Self> {
        Ok(Self {
            address: checked_address(address)?,
            label: checked_label(label)?,
            secret: None,
        })
    }

    pub(super) fn public(&self) -> PublicAccount {
        PublicAccount {
            id: self.address.clone(),
            address: self.address.clone(),
            label: self.label.clone(),
            kind: if self.secret.is_some() {
                "signing"
            } else {
                "watch"
            },
        }
    }

    fn check(&self) -> Result<()> {
        if checked_address(&self.address)? != self.address
            || checked_label(self.label.clone())? != self.label
        {
            return Err(Error::InvalidFile);
        }
        if let Some(secret) = &self.secret {
            let identity = public_identity(&secret.0).map_err(|_| Error::InvalidFile)?;
            if identity.address != self.address {
                return Err(Error::InvalidFile);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contents {
    revision: u64,
    backup_revision: Option<u64>,
    accounts: Vec<Record>,
}

impl Contents {
    fn check(&self) -> Result<()> {
        if self.accounts.len() > MAX_ACCOUNTS {
            return Err(Error::InvalidFile);
        }
        if self
            .backup_revision
            .is_some_and(|revision| revision > self.revision)
        {
            return Err(Error::InvalidFile);
        }
        let mut addresses = std::collections::HashSet::new();
        for record in &self.accounts {
            record.check().map_err(|_| Error::InvalidFile)?;
            if !addresses.insert(&record.address) {
                return Err(Error::InvalidFile);
            }
        }
        Ok(())
    }
}

pub(super) struct Vault {
    directory: PathBuf,
    #[cfg(test)]
    randomness_failed: bool,
}

pub(super) struct Unlocked {
    _lock: File,
    opened: Opened,
}

pub(super) struct Opened {
    contents: Contents,
    key: Zeroizing<[u8; 32]>,
    salt: [u8; 16],
    sealed: Vec<u8>,
}

impl Opened {
    pub(super) fn accounts(&self) -> Vec<PublicAccount> {
        self.contents.accounts.iter().map(Record::public).collect()
    }
}

impl Vault {
    pub(super) fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            #[cfg(test)]
            randomness_failed: false,
        }
    }

    fn random<const N: usize>(&self) -> Result<[u8; N]> {
        #[cfg(test)]
        if self.randomness_failed {
            return Err(Error::RandomUnavailable);
        }
        random_array()
    }

    pub(super) fn exists(&self) -> Result<bool> {
        match fs::symlink_metadata(self.path()) {
            Ok(meta) if meta.is_file() => Ok(true),
            Ok(_) => Err(Error::InvalidFile),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(Error::IoFailed),
        }
    }

    pub(super) fn create(&self, password: &[u8]) -> Result<Unlocked> {
        if self.exists()? {
            return Err(Error::DestinationExists);
        }
        check_new_password(password)?;
        let salt = self.random()?;
        let key = key_for(password, &salt)?;
        let contents = Contents::default();
        let sealed = seal(&contents, &key, salt, self.random()?)?;
        self.install(Opened {
            contents,
            key,
            salt,
            sealed,
        })
    }

    pub(super) fn unlock(&self, password: &[u8]) -> Result<Unlocked> {
        let opened = open(read_bounded(&self.path())?, password)?;
        let lock = self.exclusive_lock()?;
        if read_bounded(&self.path())? != opened.sealed {
            return Err(Error::Stale);
        }
        Ok(Unlocked {
            _lock: lock,
            opened,
        })
    }

    pub(super) fn preview_restore(&self, file: &Path, password: &[u8]) -> Result<Opened> {
        if self.exists()? {
            return Err(Error::DestinationExists);
        }
        self.verify_backup(file, password)
    }

    /// Open in memory only. No installation, revision or lock changes.
    pub(super) fn verify_backup(&self, file: &Path, password: &[u8]) -> Result<Opened> {
        require_extension(file, "hacbackup")?;
        let backup = read_bounded(file)?;
        if backup.get(..8) != Some(BACKUP_MAGIC) {
            return Err(Error::UnsupportedFormat);
        }
        let declared = backup.get(8..12).ok_or(Error::InvalidFile)?;
        let length =
            u32::from_be_bytes(declared.try_into().map_err(|_| Error::InvalidFile)?) as usize;
        let sealed = backup.get(12..).ok_or(Error::InvalidFile)?;
        if sealed.len() != length {
            return Err(Error::InvalidFile);
        }
        open(sealed.to_vec(), password)
    }

    pub(super) fn restore(&self, mut opened: Opened) -> Result<Unlocked> {
        if self.exists()? {
            return Err(Error::DestinationExists);
        }
        opened.contents.check()?;
        opened.contents.backup_revision = Some(opened.contents.revision);
        opened.sealed = seal(&opened.contents, &opened.key, opened.salt, self.random()?)?;
        self.install(opened)
    }

    pub(super) fn export_backup(&self, active: &mut Unlocked, file: &Path) -> Result<()> {
        require_extension(file, "hacbackup")?;
        self.ensure_current(active)?;
        let candidate =
            if active.opened.contents.backup_revision == Some(active.opened.contents.revision) {
                None
            } else {
                let mut marked = active.opened.contents.clone();
                marked.backup_revision = Some(marked.revision);
                let sealed = seal(
                    &marked,
                    &active.opened.key,
                    active.opened.salt,
                    self.random()?,
                )?;
                Some((marked, sealed))
            };
        let sealed = &active.opened.sealed;
        let mut backup = Vec::with_capacity(12 + sealed.len());
        backup.extend_from_slice(BACKUP_MAGIC);
        backup.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
        backup.extend_from_slice(sealed);
        write_atomic(file, &backup, false)?;
        if let Some((marked, sealed)) = candidate {
            let durability = write_atomic(&self.path(), &sealed, true);
            if durability.is_ok() || matches!(durability, Err(Error::DurabilityUnknown)) {
                active.opened.contents = marked;
                active.opened.sealed = sealed;
            }
            durability.map_err(|_| Error::DurabilityUnknown)?;
        }
        Ok(())
    }

    pub(super) fn add(&self, active: &mut Unlocked, record: Record) -> Result<()> {
        record.check()?;
        self.update(active, |accounts| {
            if let Some(entry) = accounts
                .iter_mut()
                .find(|entry| entry.address == record.address)
            {
                if entry.secret.is_none() && record.secret.is_some() {
                    let mut record = record;
                    if record.label.is_empty() {
                        record.label = entry.label.clone();
                    }
                    *entry = record;
                    return Ok(());
                }
                return Err(Error::DuplicateAccount);
            }
            if accounts.len() >= MAX_ACCOUNTS {
                return Err(Error::TooManyAccounts);
            }
            accounts.push(record);
            Ok(())
        })
    }

    pub(super) fn rename(&self, active: &mut Unlocked, id: &str, label: String) -> Result<()> {
        let label = checked_label(label)?;
        self.update(active, |accounts| {
            let account = accounts
                .iter_mut()
                .find(|entry| entry.address == id)
                .ok_or(Error::NotFound)?;
            account.label = label;
            Ok(())
        })
    }

    pub(super) fn remove_watch(&self, active: &mut Unlocked, id: &str) -> Result<()> {
        self.update(active, |accounts| {
            let index = accounts
                .iter()
                .position(|entry| entry.address == id)
                .ok_or(Error::NotFound)?;
            if accounts[index].secret.is_some() {
                return Err(Error::Forbidden);
            }
            accounts.remove(index);
            Ok(())
        })
    }

    fn update(
        &self,
        active: &mut Unlocked,
        change: impl FnOnce(&mut Vec<Record>) -> Result<()>,
    ) -> Result<()> {
        self.ensure_current(active)?;
        let mut candidate = active.opened.contents.clone();
        change(&mut candidate.accounts)?;
        candidate.revision = candidate.revision.checked_add(1).ok_or(Error::IoFailed)?;
        let sealed = seal(
            &candidate,
            &active.opened.key,
            active.opened.salt,
            self.random()?,
        )?;
        let durability = write_atomic(&self.path(), &sealed, true);
        if durability.is_ok() || matches!(durability, Err(Error::DurabilityUnknown)) {
            active.opened.contents = candidate;
            active.opened.sealed = sealed;
        }
        durability
    }

    fn path(&self) -> PathBuf {
        self.directory.join(VAULT_NAME)
    }

    fn ensure_current(&self, active: &Unlocked) -> Result<()> {
        if read_bounded(&self.path())? != active.opened.sealed {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn install(&self, opened: Opened) -> Result<Unlocked> {
        let lock = self.exclusive_lock()?;
        write_atomic(&self.path(), &opened.sealed, false)?;
        Ok(Unlocked {
            _lock: lock,
            opened,
        })
    }

    fn exclusive_lock(&self) -> Result<File> {
        lock_directory(&self.directory, "vault.lock")
    }
}

impl Unlocked {
    pub(super) fn revision(&self) -> u64 {
        self.opened.contents.revision
    }

    pub(super) fn snapshot(&self) -> WalletSnapshot {
        WalletSnapshot {
            status: "unlocked",
            accounts: self.opened.accounts(),
            revision: Some(self.opened.contents.revision.to_string()),
            backup_revision: self
                .opened
                .contents
                .backup_revision
                .map(|value| value.to_string()),
        }
    }

    pub(super) fn contains(&self, address: &str) -> bool {
        self.opened
            .contents
            .accounts
            .iter()
            .any(|record| record.address == address && record.secret.is_some())
    }

    /// Signing secret of one signing account, provided ONLY to in-process
    /// authorized signing operations (WALLET-P2-PLAN.md §6.2.4: the vault
    /// lends the signing capability briefly and the public address is
    /// re-derived from the secret before any signature exists). The
    /// handle is zeroized on drop; the value never crosses IPC, logging,
    /// files or the clipboard. T06 (`tx::signer`) is the only caller.
    pub(super) fn signing_secret(&self, id: &str) -> Result<Zeroizing<[u8; 32]>> {
        match self
            .opened
            .contents
            .accounts
            .iter()
            .find(|record| record.address == id)
        {
            Some(record) => match &record.secret {
                Some(secret) => Ok(Zeroizing::new(secret.0)),
                // A watch record cannot sign (§6.2.2).
                None => Err(Error::NonSignerAccount),
            },
            None => Err(Error::NotFound),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchAccount {
    address: String,
    label: String,
}

pub(super) struct PublicImport(Vec<WatchAccount>);

impl PublicImport {
    pub(super) fn addresses(&self) -> Vec<String> {
        self.0
            .iter()
            .map(|account| account.address.clone())
            .collect()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicFile {
    kind: String,
    version: u8,
    accounts: Vec<WatchAccount>,
}

pub(super) struct WatchStore {
    directory: PathBuf,
}

impl WatchStore {
    pub(super) fn new(directory: PathBuf) -> Self {
        Self { directory }
    }

    pub(super) fn accounts(&self) -> Result<Vec<PublicAccount>> {
        Ok(self
            .read()?
            .iter()
            .map(|record| PublicAccount {
                id: record.address.clone(),
                address: record.address.clone(),
                label: record.label.clone(),
                kind: "watch",
            })
            .collect())
    }

    pub(super) fn add(&self, address: &str, label: String) -> Result<Vec<PublicAccount>> {
        let address = checked_address(address)?;
        let label = checked_label(label)?;
        self.change(|entries| {
            if entries.iter().any(|item| item.address == address) {
                return Err(Error::DuplicateAccount);
            }
            entries.push(WatchAccount { address, label });
            Ok(())
        })
    }

    pub(super) fn remove(&self, address: &str) -> Result<Vec<PublicAccount>> {
        let address = checked_address(address)?;
        self.change(|entries| {
            let index = entries
                .iter()
                .position(|item| item.address == address)
                .ok_or(Error::NotFound)?;
            entries.remove(index);
            Ok(())
        })
    }

    pub(super) fn rename(&self, address: &str, label: String) -> Result<Vec<PublicAccount>> {
        let address = checked_address(address)?;
        let label = checked_label(label)?;
        self.change(|entries| {
            let item = entries
                .iter_mut()
                .find(|item| item.address == address)
                .ok_or(Error::NotFound)?;
            item.label = label;
            Ok(())
        })
    }

    pub(super) fn preview_import(file: &Path) -> Result<PublicImport> {
        require_extension(file, "hacwatch")?;
        parse_public(&read_bounded(file)?).map(PublicImport)
    }

    pub(super) fn import(&self, incoming: PublicImport) -> Result<Vec<PublicAccount>> {
        self.change(|entries| {
            for account in incoming.0 {
                if !entries.iter().any(|item| item.address == account.address) {
                    entries.push(account);
                }
            }
            Ok(())
        })
    }

    fn path(&self) -> PathBuf {
        self.directory.join("accounts.hacwatch")
    }

    fn read(&self) -> Result<Vec<WatchAccount>> {
        match fs::symlink_metadata(self.path()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(_) => Err(Error::IoFailed),
            Ok(_) => parse_public(&read_bounded(&self.path())?),
        }
    }

    fn change(
        &self,
        change: impl FnOnce(&mut Vec<WatchAccount>) -> Result<()>,
    ) -> Result<Vec<PublicAccount>> {
        let _lock = lock_directory(&self.directory, "watch.lock")?;
        let mut accounts = self.read()?;
        change(&mut accounts)?;
        write_atomic(&self.path(), &public_bytes(accounts)?, true)?;
        self.accounts()
    }
}

pub(super) fn export_public(
    file: &Path,
    accounts: &[PublicAccount],
    selected: &[String],
) -> Result<()> {
    require_extension(file, "hacwatch")?;
    if selected.is_empty() || selected.len() > MAX_ACCOUNTS {
        return Err(Error::InvalidAccount);
    }
    let accounts = selected
        .iter()
        .map(|id| {
            let account = accounts
                .iter()
                .find(|account| &account.id == id)
                .ok_or(Error::NotFound)?;
            Ok(WatchAccount {
                address: account.address.clone(),
                label: account.label.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    write_atomic(file, &public_bytes(accounts)?, false)
}

fn public_bytes(accounts: Vec<WatchAccount>) -> Result<Vec<u8>> {
    validate_public(&accounts)?;
    serde_json::to_vec(&PublicFile {
        kind: "hacash-public-accounts".into(),
        version: 1,
        accounts,
    })
    .map_err(|_| Error::IoFailed)
}

fn parse_public(bytes: &[u8]) -> Result<Vec<WatchAccount>> {
    let file: PublicFile = serde_json::from_slice(bytes).map_err(|_| Error::InvalidFile)?;
    if file.kind != "hacash-public-accounts" || file.version != 1 {
        return Err(Error::UnsupportedFormat);
    }
    validate_public(&file.accounts)?;
    Ok(file.accounts)
}

fn validate_public(accounts: &[WatchAccount]) -> Result<()> {
    if accounts.len() > MAX_ACCOUNTS {
        return Err(Error::TooManyAccounts);
    }
    let mut addresses = std::collections::HashSet::new();
    for item in accounts {
        if checked_address(&item.address).ok().as_ref() != Some(&item.address)
            || checked_label(item.label.clone()).ok().as_ref() != Some(&item.label)
            || !addresses.insert(&item.address)
        {
            return Err(Error::InvalidFile);
        }
    }
    Ok(())
}

pub(super) fn checked_address(address: &str) -> Result<String> {
    let address = address.trim();
    if address.len() > 64 {
        return Err(Error::InvalidAccount);
    }
    Address::from_readable(address, sdk::mainnet_address_policy().context())
        .map(|value| value.to_readable())
        .map_err(|_| Error::InvalidAccount)
}

pub(super) fn checked_label(label: String) -> Result<String> {
    if label.len() > 256 || label.chars().any(char::is_control) {
        return Err(Error::InvalidLabel);
    }
    Ok(label.trim().to_owned())
}

pub(super) fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::RandomUnavailable)?;
    Ok(bytes)
}

fn check_new_password(password: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(password).map_err(|_| Error::InvalidPassword)?;
    if text.trim().is_empty() || text.chars().count() < 12 || password.len() > 1024 {
        return Err(Error::InvalidPassword);
    }
    Ok(())
}

fn key_for(password: &[u8], salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
    if password.is_empty() || password.len() > 1024 {
        return Err(Error::AuthenticationFailed);
    }
    // V1 has a single fixed Argon2id profile. Files cannot request more work.
    let parameters = Params::new(65_536, 3, 4, Some(32)).map_err(|_| Error::IoFailed)?;
    let kdf = Argon2::new(Algorithm::Argon2id, Version::V0x13, parameters);
    let mut key = Zeroizing::new([0u8; 32]);
    kdf.hash_password_into(password, salt, key.as_mut())
        .map_err(|_| Error::IoFailed)?;
    Ok(key)
}

fn seal(contents: &Contents, key: &[u8; 32], salt: [u8; 16], nonce: [u8; 24]) -> Result<Vec<u8>> {
    let mut header = Vec::with_capacity(HEADER);
    header.extend_from_slice(VAULT_MAGIC);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let plaintext = Zeroizing::new(serde_json::to_vec(contents).map_err(|_| Error::IoFailed)?);
    if plaintext.len() > MAX_FILE - HEADER - 28 {
        return Err(Error::TooManyAccounts);
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &plaintext,
                aad: &header,
            },
        )
        .map_err(|_| Error::IoFailed)?;
    header.extend_from_slice(&ciphertext);
    Ok(header)
}

fn open(sealed: Vec<u8>, password: &[u8]) -> Result<Opened> {
    if sealed.get(..8) != Some(VAULT_MAGIC) {
        return Err(Error::UnsupportedFormat);
    }
    if sealed.len() < HEADER + 16 || sealed.len() > MAX_FILE - 12 {
        return Err(Error::InvalidFile);
    }
    let salt: [u8; 16] = sealed[8..24].try_into().map_err(|_| Error::InvalidFile)?;
    let nonce: [u8; 24] = sealed[24..HEADER]
        .try_into()
        .map_err(|_| Error::InvalidFile)?;
    let key = key_for(password, &salt)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &sealed[HEADER..],
                    aad: &sealed[..HEADER],
                },
            )
            .map_err(|_| Error::AuthenticationFailed)?,
    );
    let contents: Contents = serde_json::from_slice(&plaintext).map_err(|_| Error::InvalidFile)?;
    contents.check()?;
    Ok(Opened {
        contents,
        key,
        salt,
        sealed,
    })
}

fn require_extension(path: &Path, extension: &str) -> Result<()> {
    if !path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case(extension))
    {
        return Err(Error::UnsupportedFormat);
    }
    Ok(())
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
        std::fs::TryLockError::WouldBlock => Error::VaultInUse,
        _ => Error::IoFailed,
    })?;
    Ok(lock)
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => Error::NotFound,
        _ => Error::IoFailed,
    })?;
    if !meta.is_file() || meta.len() > MAX_FILE as u64 {
        return Err(Error::InvalidFile);
    }
    let file = File::open(path).map_err(|_| Error::IoFailed)?;
    let mut result = Vec::new();
    file.take(MAX_FILE as u64 + 1)
        .read_to_end(&mut result)
        .map_err(|_| Error::IoFailed)?;
    if result.len() > MAX_FILE {
        return Err(Error::InvalidFile);
    }
    Ok(result)
}

fn write_atomic(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let parent = path.parent().ok_or(Error::IoFailed)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(|_| Error::IoFailed)?;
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

    const PASSWORD: &[u8] = b"synthetic-vault-test-phrase";
    const ADDRESS: &str = "1271438866CSDpJUqrnchoJAiGGBFSQhjd";

    #[test]
    fn concurrent_open_and_backup_collisions_preserve_accounts() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::new(root.path().join("wallet"));
        let backup = root.path().join("account.hacbackup");
        let mut active = vault.create(PASSWORD).unwrap();
        assert!(matches!(vault.unlock(PASSWORD), Err(Error::VaultInUse)));
        assert!(matches!(
            vault.create(PASSWORD),
            Err(Error::DestinationExists)
        ));
        vault
            .add(
                &mut active,
                Record::watch(ADDRESS, "Test wallet".into()).unwrap(),
            )
            .unwrap();
        vault.export_backup(&mut active, &backup).unwrap();
        let before = fs::read(vault.path()).unwrap();
        assert_eq!(
            vault.verify_backup(&backup, PASSWORD).unwrap().accounts()[0].address,
            ADDRESS
        );
        assert!(vault.verify_backup(&backup, b"invalid password").is_err());
        let bad = root.path().join("bad.hacbackup");
        fs::write(&bad, b"truncated").unwrap();
        assert!(vault.verify_backup(&bad, PASSWORD).is_err());
        assert_eq!(fs::read(vault.path()).unwrap(), before);
        let sealed = fs::read(&backup).unwrap();
        assert_eq!(active.snapshot().backup_revision.as_deref(), Some("1"));
        vault
            .rename(&mut active, ADDRESS, "Renamed".into())
            .unwrap();
        assert!(matches!(
            vault.export_backup(&mut active, &backup),
            Err(Error::DestinationExists)
        ));
        assert!(matches!(
            vault.preview_restore(&backup, PASSWORD),
            Err(Error::DestinationExists)
        ));
        assert_eq!(fs::read(&backup).unwrap(), sealed);
        drop(active);
        let active = vault.unlock(PASSWORD).unwrap();
        let snapshot = active.snapshot();
        assert_eq!(snapshot.accounts[0].label, "Renamed");
        assert_eq!(snapshot.revision.as_deref(), Some("2"));
        assert_eq!(snapshot.backup_revision.as_deref(), Some("1"));
    }

    #[test]
    fn random_failure_leaves_vault_and_export_destination_untouched() {
        let root = tempfile::tempdir().unwrap();
        let mut vault = Vault::new(root.path().join("wallet"));
        vault.randomness_failed = true;
        assert!(matches!(
            vault.create(PASSWORD),
            Err(Error::RandomUnavailable)
        ));
        assert!(!vault.directory.exists());
        vault.randomness_failed = false;
        let mut active = vault.create(PASSWORD).unwrap();
        let original = fs::read(vault.path()).unwrap();
        vault.randomness_failed = true;
        assert!(matches!(
            vault.add(&mut active, Record::watch(ADDRESS, "Test".into()).unwrap()),
            Err(Error::RandomUnavailable)
        ));
        let backup = root.path().join("wallet.hacbackup");
        assert!(matches!(
            vault.export_backup(&mut active, &backup),
            Err(Error::RandomUnavailable)
        ));
        assert!(!backup.exists());
        assert_eq!(fs::read(vault.path()).unwrap(), original);
        assert!(active.snapshot().accounts.is_empty());
        assert!(active.snapshot().backup_revision.is_none());
    }

    #[test]
    fn watching_import_and_export_only_public_accounts() {
        let root = tempfile::tempdir().unwrap();
        let original = WatchStore::new(root.path().join("original"));
        let public_file = root.path().join("watched.hacwatch");
        let accounts = original.add(ADDRESS, "Watch".into()).unwrap();
        export_public(&public_file, &accounts, &[ADDRESS.into()]).unwrap();
        let restored = WatchStore::new(root.path().join("restored"));
        assert_eq!(
            restored
                .import(WatchStore::preview_import(&public_file).unwrap())
                .unwrap()[0]
                .address,
            ADDRESS
        );
        assert_eq!(
            restored.rename(ADDRESS, "Renamed".into()).unwrap()[0].label,
            "Renamed"
        );
        assert_eq!(
            restored
                .import(WatchStore::preview_import(&public_file).unwrap())
                .unwrap()[0]
                .label,
            "Renamed"
        );
        let before = fs::read(&public_file).unwrap();
        assert!(matches!(
            export_public(&public_file, &accounts, &[ADDRESS.into()]),
            Err(Error::DestinationExists)
        ));
        assert_eq!(fs::read(&public_file).unwrap(), before);
        let malformed = root.path().join("malformed.hacwatch");
        fs::write(&malformed, format!(r#"{{"kind":"hacash-public-accounts","version":1,"accounts":[{{"address":"{ADDRESS}","label":"Watch","secret":"synthetic-test-value"}}]}}"#)).unwrap();
        assert!(matches!(
            WatchStore::preview_import(&malformed),
            Err(Error::InvalidFile)
        ));
        assert_eq!(restored.accounts().unwrap()[0].label, "Renamed");
        assert!(restored.remove(ADDRESS).unwrap().is_empty());
    }
}
