use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

use serde::Serialize;
use tauri::{State, WebviewWindow};
use zeroize::Zeroizing;

use super::{
    account::{self, AccountKind},
    prompt::{self, Kind as PromptKind},
    tx::signer::{self, SessionBook, TxSource},
    vault::{self, Opened, Record, Unlocked, Vault, WatchStore},
    Error, PublicAccount, Result, WalletSnapshot,
};
use crate::locale::Locale;

const IDLE: Duration = Duration::from_secs(300);
const PREVIEW_TTL: Duration = Duration::from_secs(90);

#[derive(Clone)]
pub(crate) struct WalletState {
    vault: Arc<Vault>,
    /// B-machine signing receipts (§5.2.4), owned by the signer.
    receipts: Arc<signer::ReceiptStore>,
    inner: Arc<Mutex<Inner>>,
}

pub(crate) struct WatchState(WatchStore);

struct Inner {
    locale: Locale,
    active: Option<Unlocked>,
    idle: Option<Instant>,
    current: Option<Arc<AtomicBool>>,
    pending: Option<Pending>,
    confirming: Option<(String, Instant)>,
    /// Live B-machine signing sessions (§6.2.1).
    book: SessionBook,
    /// The single outstanding authorization token (§6.2.2).
    auth: Option<signer::PendingAuth>,
}

struct Job {
    owner: WalletState,
    revoked: Arc<AtomicBool>,
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum PreviewKind {
    Generate,
    Import,
    Restore,
}

struct Pending {
    id: String,
    deadline: Instant,
    kind: PreviewKind,
    revision: Option<u64>,
    data: PreviewData,
}

enum PreviewData {
    Account {
        record: Record,
        source: AccountKind,
        phrase_fallback: bool,
    },
    Restore(Opened),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WalletPreview {
    preview_id: String,
    kind: PreviewKind,
    accounts: Vec<PublicAccount>,
    expires_in_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<AccountKind>,
    password_looks_like_mnemonic: bool,
}

#[derive(Serialize)]
pub(crate) struct WatchSnapshot {
    accounts: Vec<PublicAccount>,
}

impl WalletState {
    pub(crate) fn new(directory: PathBuf, locale: Locale) -> Self {
        Self {
            vault: Arc::new(Vault::new(directory.clone())),
            receipts: Arc::new(signer::ReceiptStore::new(&directory)),
            inner: Arc::new(Mutex::new(Inner {
                locale,
                active: None,
                idle: None,
                current: None,
                pending: None,
                confirming: None,
                book: SessionBook::new(),
                auth: None,
            })),
        }
    }

    pub(crate) fn set_locale(&self, locale: Locale) {
        if let Ok(mut state) = self.inner.lock() {
            state.locale = locale;
        }
    }

    pub(crate) fn expire(&self) {
        if let Ok(mut state) = self.inner.lock() {
            state.expire();
        }
    }

    pub(crate) fn revoke(&self) {
        if let Ok(mut state) = self.inner.lock() {
            state.revoke();
        }
    }

    fn access(&self) -> Result<MutexGuard<'_, Inner>> {
        let mut state = self.inner.lock().map_err(|_| Error::IoFailed)?;
        state.expire();
        Ok(state)
    }

    fn begin(&self) -> Result<Job> {
        let mut state = self.access()?;
        if state.current.is_some() {
            return Err(Error::Busy);
        }
        let revoked = Arc::new(AtomicBool::new(false));
        state.current = Some(Arc::clone(&revoked));
        Ok(Job {
            owner: self.clone(),
            revoked,
        })
    }

    fn snapshot(&self) -> Result<WalletSnapshot> {
        self.access()?.snapshot(&self.vault)
    }
}

impl Inner {
    fn revoke(&mut self) {
        self.cancel_current();
        self.active = None;
        self.idle = None;
        self.pending = None;
        // Locking the wallet revokes every signing session and token
        // (§6.2.1/§6.2.4).
        self.book.revoke_all();
        self.auth = None;
    }

    fn cancel_current(&mut self) {
        if let Some(current) = &self.current {
            current.store(true, Ordering::Release);
        }
        self.confirming = None;
    }

    fn expire(&mut self) {
        let now = Instant::now();
        if self.idle.is_some_and(|idle| idle <= now) {
            self.revoke();
        } else if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.deadline <= now)
        {
            self.pending = None;
        }
        if self
            .confirming
            .as_ref()
            .is_some_and(|(_, deadline)| *deadline <= now)
        {
            self.cancel_current();
        }
        if self
            .auth
            .as_ref()
            .is_some_and(|auth| auth.expires_at_unix <= now_unix())
        {
            self.auth = None;
        }
    }

    fn touch(&mut self) {
        self.idle = Some(Instant::now() + IDLE);
    }

    fn unlocked(&mut self) -> Result<&mut Unlocked> {
        self.active.as_mut().ok_or(Error::Locked)
    }

    fn snapshot(&self, vault: &Vault) -> Result<WalletSnapshot> {
        if let Some(active) = &self.active {
            return Ok(active.snapshot());
        }
        Ok(WalletSnapshot {
            status: if vault.exists()? { "locked" } else { "missing" },
            accounts: Vec::new(),
            revision: None,
            backup_revision: None,
        })
    }
}

impl Job {
    fn access(&self) -> Result<MutexGuard<'_, Inner>> {
        let state = self.owner.access()?;
        if self.revoked.load(Ordering::Acquire) {
            return Err(Error::ExpiredPreview);
        }
        Ok(state)
    }

    fn prompt(
        &self,
        kind: PromptKind,
        lines: Vec<String>,
        source: Option<prompt::Source>,
        phrase_fallback: bool,
    ) -> Result<Zeroizing<String>> {
        let locale = self.access()?.locale;
        prompt::request(locale, kind, lines, source, phrase_fallback, &self.revoked)
    }

    fn save_preview(&self, kind: PreviewKind, data: PreviewData) -> Result<WalletPreview> {
        let (accounts, source, phrase_fallback) = match &data {
            PreviewData::Account {
                record,
                source,
                phrase_fallback,
            } => (vec![record.public()], Some(*source), *phrase_fallback),
            PreviewData::Restore(opened) => (opened.accounts(), None, false),
        };
        let preview_id = hex::encode(vault::random_array::<16>()?);
        let mut state = self.access()?;
        let revision = state.active.as_ref().map(Unlocked::revision);
        state.pending = Some(Pending {
            id: preview_id.clone(),
            deadline: Instant::now() + PREVIEW_TTL,
            kind,
            revision,
            data,
        });
        Ok(WalletPreview {
            preview_id,
            kind,
            accounts,
            expires_in_seconds: PREVIEW_TTL.as_secs(),
            source,
            password_looks_like_mnemonic: phrase_fallback,
        })
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if let Ok(mut state) = self.owner.inner.lock() {
            if state
                .current
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &self.revoked))
            {
                state.current = None;
                state.confirming = None;
                state.auth = None;
            }
        }
    }
}

impl WatchState {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self(WatchStore::new(directory))
    }
}

fn authorize(window: &WebviewWindow, label: &str) -> Result<()> {
    if window.label() == label {
        Ok(())
    } else {
        Err(Error::Forbidden)
    }
}

async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tauri::async_runtime::spawn_blocking(operation)
        .await
        .map_err(|_| Error::IoFailed)?
}

fn picker(title: &str, extension: &str, save: bool) -> Result<PathBuf> {
    let mut dialog = rfd::FileDialog::new()
        .set_title(title)
        .add_filter(extension, &[extension]);
    if save {
        dialog = dialog.set_file_name(format!("hacash-accounts.{extension}"));
        let mut path = dialog.save_file().ok_or(Error::Cancelled)?;
        if path.extension().is_none() {
            path.set_extension(extension);
        }
        Ok(path)
    } else {
        dialog.pick_file().ok_or(Error::Cancelled)
    }
}

/// Unix seconds for the injected-clock signing APIs (§6: the pure modules
/// take time as a parameter; this is the command layer's only clock read).
fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0)
}

/// Offline identity is fixed at process start. Never infer it from an imported file.
fn offline_profile() -> Result<ChainProfile> {
    use super::tx::profile;
    if profile::mainnet_enabled() {
        return Ok(ChainProfile::mainnet());
    }
    support::chain_profile(profile::PROFILE_HAC_V1)
}

/// Transaction file picker: all three §5.1 stage suffixes in one filter.
fn tx_picker(locale: Locale) -> Result<PathBuf> {
    rfd::FileDialog::new()
        .set_title(locale.choose("打开交易文件", "Open transaction file"))
        .add_filter(
            locale.choose("交易文件", "Transaction files"),
            &["hacunsigned", "hacpartial", "hacsigned", "hachex"],
        )
        .pick_file()
        .ok_or(Error::Cancelled)
}

/// Save picker for exports; `file_name` already carries the stage suffix.
fn save_picker(locale: Locale, extension: &str, file_name: String) -> Result<PathBuf> {
    let mut path = rfd::FileDialog::new()
        .set_title(locale.choose("保存交易文件", "Save transaction file"))
        .add_filter(extension, &[extension])
        .set_file_name(file_name)
        .save_file()
        .ok_or(Error::Cancelled)?;
    if path.extension().is_none() {
        path.set_extension(extension);
    }
    if path.extension().and_then(|value| value.to_str()) != Some(extension) {
        return Err(Error::InvalidFile);
    }
    Ok(path)
}

#[tauri::command]
pub(crate) async fn wallet_status(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
) -> Result<WalletSnapshot> {
    authorize(&window, "offline")?;
    let wallet = wallet.inner().clone();
    blocking(move || wallet.snapshot()).await
}

#[tauri::command]
pub(crate) fn wallet_set_locale(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    locale: Locale,
) -> Result<()> {
    authorize(&window, "offline")?;
    wallet.set_locale(locale);
    Ok(())
}

#[tauri::command]
pub(crate) async fn wallet_lock(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
) -> Result<WalletSnapshot> {
    authorize(&window, "offline")?;
    let wallet = wallet.inner().clone();
    blocking(move || {
        wallet.revoke();
        wallet.snapshot()
    })
    .await
}

#[tauri::command]
pub(crate) async fn wallet_create(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
) -> Result<WalletSnapshot> {
    authorize(&window, "offline")?;
    let job = wallet.begin()?;
    blocking(move || {
        if job.owner.vault.exists()? {
            return Err(Error::DestinationExists);
        }
        let password = job.prompt(PromptKind::Create, Vec::new(), None, false)?;
        let mut state = job.access()?;
        state.active = Some(job.owner.vault.create(password.as_bytes())?);
        state.pending = None;
        state.touch();
        state.snapshot(&job.owner.vault)
    })
    .await
}

#[tauri::command]
pub(crate) async fn wallet_unlock(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
) -> Result<WalletSnapshot> {
    authorize(&window, "offline")?;
    let job = wallet.begin()?;
    blocking(move || {
        if job.access()?.active.is_some() {
            return job.owner.snapshot();
        }
        if !job.owner.vault.exists()? {
            return Err(Error::NotFound);
        }
        let password = job.prompt(PromptKind::Unlock, Vec::new(), None, false)?;
        let mut state = job.access()?;
        state.active = Some(job.owner.vault.unlock(password.as_bytes())?);
        state.pending = None;
        state.touch();
        state.snapshot(&job.owner.vault)
    })
    .await
}

async fn preview_account(
    job: Job,
    label: Option<String>,
    kind: PreviewKind,
) -> Result<WalletPreview> {
    blocking(move || {
        job.access()?.unlocked()?;
        let label = vault::checked_label(label.unwrap_or_default())?;
        let imported = match kind {
            PreviewKind::Generate => account::generate_account()?,
            PreviewKind::Import => {
                account::parse_import(&job.prompt(PromptKind::Import, Vec::new(), None, false)?)?
            }
            PreviewKind::Restore => return Err(Error::Forbidden),
        };
        let record = Record::from_import(&imported, label)?;
        if job.access()?.unlocked()?.contains(&imported.address) {
            return Err(Error::DuplicateAccount);
        }
        job.save_preview(
            kind,
            PreviewData::Account {
                record,
                source: imported.kind,
                phrase_fallback: imported.password_looks_like_mnemonic,
            },
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn wallet_preview_generate(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    label: Option<String>,
) -> Result<WalletPreview> {
    authorize(&window, "offline")?;
    preview_account(wallet.begin()?, label, PreviewKind::Generate).await
}

#[tauri::command]
pub(crate) async fn wallet_preview_import(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    label: Option<String>,
) -> Result<WalletPreview> {
    authorize(&window, "offline")?;
    preview_account(wallet.begin()?, label, PreviewKind::Import).await
}

#[tauri::command]
pub(crate) async fn wallet_preview_restore(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
) -> Result<WalletPreview> {
    authorize(&window, "offline")?;
    let job = wallet.begin()?;
    blocking(move || {
        if job.owner.vault.exists()? {
            return Err(Error::DestinationExists);
        }
        let locale = job.access()?.locale;
        let file = picker(
            locale.choose("打开钱包备份", "Open wallet backup"),
            "hacbackup",
            false,
        )?;
        let password = job.prompt(PromptKind::Restore, Vec::new(), None, false)?;
        let opened = job
            .owner
            .vault
            .preview_restore(&file, password.as_bytes())?;
        job.save_preview(PreviewKind::Restore, PreviewData::Restore(opened))
    })
    .await
}

#[tauri::command]
pub(crate) fn wallet_cancel_preview(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    preview_id: String,
) -> Result<()> {
    authorize(&window, "offline")?;
    let mut state = wallet.access()?;
    if state
        .pending
        .as_ref()
        .is_some_and(|pending| pending.id == preview_id)
    {
        state.pending = None;
    }
    if state
        .confirming
        .as_ref()
        .is_some_and(|(id, _)| id == &preview_id)
    {
        state.cancel_current();
    }
    Ok(())
}

#[tauri::command]
pub(crate) async fn wallet_confirm_preview(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    preview_id: String,
) -> Result<WalletSnapshot> {
    authorize(&window, "offline")?;
    let job = wallet.begin()?;
    blocking(move || {
        let pending = {
            let mut state = job.access()?;
            if state
                .pending
                .as_ref()
                .is_none_or(|pending| pending.id != preview_id)
            {
                return Err(Error::ExpiredPreview);
            }
            let pending = state.pending.take().ok_or(Error::ExpiredPreview)?;
            state.confirming = Some((pending.id.clone(), pending.deadline));
            pending
        };
        let (accounts, source, phrase_fallback) = match &pending.data {
            PreviewData::Account {
                record,
                source,
                phrase_fallback,
            } => {
                let source = match source {
                    AccountKind::Random => prompt::Source::Random,
                    AccountKind::PrivateKey => prompt::Source::PrivateKey,
                    AccountKind::Mnemonic => prompt::Source::Mnemonic,
                    AccountKind::Password => prompt::Source::Password,
                };
                (vec![record.public()], Some(source), *phrase_fallback)
            }
            PreviewData::Restore(opened) => (opened.accounts(), None, false),
        };
        let addresses = accounts
            .into_iter()
            .map(|account| account.address)
            .collect();
        let kind = match pending.kind {
            PreviewKind::Generate | PreviewKind::Import => PromptKind::ConfirmAccount,
            PreviewKind::Restore => PromptKind::ConfirmRestore,
        };
        job.prompt(kind, addresses, source, phrase_fallback)?;
        let mut state = job.access()?;
        if Instant::now() >= pending.deadline
            || state.active.as_ref().map(Unlocked::revision) != pending.revision
        {
            return Err(Error::ExpiredPreview);
        }
        match pending.data {
            PreviewData::Account { record, .. } => {
                job.owner.vault.add(state.unlocked()?, record)?
            }
            PreviewData::Restore(opened) => state.active = Some(job.owner.vault.restore(opened)?),
        }
        state.touch();
        state.snapshot(&job.owner.vault)
    })
    .await
}

async fn edit(
    wallet: &WalletState,
    change: impl FnOnce(&Vault, &mut Unlocked) -> Result<()> + Send + 'static,
) -> Result<WalletSnapshot> {
    let job = wallet.begin()?;
    blocking(move || {
        let mut state = job.access()?;
        change(&job.owner.vault, state.unlocked()?)?;
        state.pending = None;
        state.touch();
        state.snapshot(&job.owner.vault)
    })
    .await
}

#[tauri::command]
pub(crate) async fn wallet_rename_account(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    id: String,
    label: String,
) -> Result<WalletSnapshot> {
    authorize(&window, "offline")?;
    edit(&wallet, move |vault, active| {
        vault.rename(active, &id, label)
    })
    .await
}

#[tauri::command]
pub(crate) async fn wallet_add_watch(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    address: String,
    label: String,
) -> Result<WalletSnapshot> {
    authorize(&window, "offline")?;
    let watch = Record::watch(&address, label)?;
    edit(&wallet, move |vault, active| vault.add(active, watch)).await
}

#[tauri::command]
pub(crate) async fn wallet_remove_watch(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    id: String,
) -> Result<WalletSnapshot> {
    authorize(&window, "offline")?;
    edit(&wallet, move |vault, active| {
        vault.remove_watch(active, &id)
    })
    .await
}

#[derive(serde::Serialize)]
pub(crate) struct BackupCheck {
    accounts: Vec<String>,
    missing: Vec<String>,
    changed: Vec<String>,
}
#[tauri::command]
pub(crate) async fn wallet_verify_backup(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
) -> Result<BackupCheck> {
    authorize(&window, "offline")?;
    let job = wallet.begin()?;
    blocking(move || {
        let locale = {
            let mut state = job.access()?;
            state.unlocked()?;
            state.locale
        };
        let file = picker(
            locale.choose("检查备份，不恢复", "Verify backup without restoring"),
            "hacbackup",
            false,
        )?;
        let password = job.prompt(PromptKind::Restore, Vec::new(), None, false)?;
        let backup = job
            .owner
            .vault
            .verify_backup(&file, password.as_bytes())?
            .accounts();
        let mut state = job.access()?;
        let active = state.unlocked()?.snapshot().accounts;
        let mut missing = Vec::new();
        let mut changed = Vec::new();
        for a in active {
            match backup.iter().find(|b| b.address == a.address) {
                None => missing.push(a.address),
                Some(b) if b.kind != a.kind || b.label != a.label => changed.push(a.address),
                _ => {}
            }
        }
        state.touch();
        Ok(BackupCheck {
            accounts: backup.into_iter().map(|b| b.address).collect(),
            missing,
            changed,
        })
    })
    .await
}

#[tauri::command]
pub(crate) async fn wallet_export_backup(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
) -> Result<()> {
    authorize(&window, "offline")?;
    let job = wallet.begin()?;
    blocking(move || {
        let locale = {
            let mut state = job.access()?;
            state.unlocked()?;
            state.locale
        };
        let file = picker(
            locale.choose("保存加密钱包备份", "Save encrypted wallet backup"),
            "hacbackup",
            true,
        )?;
        let mut state = job.access()?;
        job.owner.vault.export_backup(state.unlocked()?, &file)?;
        state.touch();
        Ok(())
    })
    .await
}

#[tauri::command]
pub(crate) async fn wallet_export_public(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    account_ids: Vec<String>,
) -> Result<()> {
    authorize(&window, "offline")?;
    let job = wallet.begin()?;
    blocking(move || {
        let locale = {
            let mut state = job.access()?;
            state.unlocked()?;
            state.locale
        };
        let file = picker(
            locale.choose("保存公开观察账户", "Save public watch accounts"),
            "hacwatch",
            true,
        )?;
        let mut state = job.access()?;
        vault::export_public(&file, &state.unlocked()?.snapshot().accounts, &account_ids)?;
        state.touch();
        Ok(())
    })
    .await
}

// ---------------------------------------------------------------------------
// §7.2 offline row: B-machine signing commands (task T06). Inspect works
// with the vault LOCKED (public content only); append requires unlock.
// ---------------------------------------------------------------------------

#[tauri::command]
pub(crate) async fn wallet_tx_create(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    params: signer::OfflineDraftParams,
    utc_offset_seconds: Option<i32>,
) -> Result<signer::InspectOutcome> {
    authorize(&window, "offline")?;
    let job = wallet.begin()?;
    blocking(move || {
        let session = signer::create_offline_draft(
            params,
            offline_profile()?,
            now_unix(),
            utc_offset_seconds.unwrap_or(0),
            vault::random_array::<16>()?,
            &job.owner.receipts,
        )?;
        let outcome = session.inspect_outcome();
        let mut state = job.access()?;
        state.book.revoke_all();
        state.auth = None;
        state.book.insert(session);
        Ok(outcome)
    })
    .await
}

#[tauri::command]
pub(crate) async fn wallet_tx_inspect(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    locale: Option<Locale>,
    raw_hex: Option<String>,
    utc_offset_seconds: Option<i32>,
    keep_existing: Option<bool>,
) -> Result<signer::InspectOutcome> {
    authorize(&window, "offline")?;
    let job = wallet.begin()?;
    blocking(move || {
        let locale = locale.unwrap_or_default();
        let offset = utc_offset_seconds.unwrap_or(0);
        let source = match raw_hex {
            // §5.3 dedicated size-capped channel: the invoke parameter
            // itself is bounded before any parsing runs.
            Some(text) => {
                if text.len() > signer::MAX_SOURCE_TEXT {
                    return Err(Error::TxTooLarge);
                }
                TxSource::RawHex(text)
            }
            None => signer::read_tx_source(&tx_picker(locale)?)?,
        };
        let session = signer::open_session(
            source,
            offline_profile()?,
            now_unix(),
            offset,
            vault::random_array::<16>()?,
            &job.owner.receipts,
        )?;
        let outcome = session.inspect_outcome();
        let mut state = job.access()?;
        // A fresh import revokes every live session and outstanding token
        // (§6.2.1/§6.2.4); the new session is the only one. The ONE opt-out
        // is the §6.3 merge pick, which must see the base session alive;
        // the merge consumes the incoming session (or it must be
        // cancelled), so no orphan path can sign.
        if keep_existing != Some(true) {
            state.book.revoke_all();
        } else if state.book.len() != 1 {
            return Err(Error::Busy);
        }
        state.auth = None;
        state.book.insert(session);
        Ok(outcome)
    })
    .await
}

#[tauri::command]
pub(crate) async fn wallet_tx_append(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    session_id: String,
    account_id: String,
) -> Result<signer::InspectOutcome> {
    authorize(&window, "offline")?;
    let job = wallet.begin()?;
    blocking(move || {
        // Phase 1 (§6.2.2, lock held): authorize the one-time token bound
        // to {operation, window, generation, revision, account, chain,
        // full current bytes hash, expiry}.
        let payload = {
            let mut state = job.access()?;
            // Split the disjoint Inner fields for the simultaneous borrows.
            let Inner {
                book, active, auth, ..
            } = &mut *state;
            let generation = book.generation();
            let session = book.get_mut(&session_id)?;
            let unlocked = active.as_mut().ok_or(Error::Locked)?;
            signer::authorize_append(
                auth,
                session,
                unlocked,
                &account_id,
                signer::AuthContext {
                    now_unix: now_unix(),
                    generation,
                    window: signer::WINDOW_OFFLINE,
                },
                vault::random_array::<32>()?,
            )?;
            let payload =
                session.confirm_payload(&auth.as_ref().ok_or(Error::ExpiredPreview)?.account_id)?;
            state.confirming = Some((session_id.clone(), Instant::now() + PREVIEW_TTL));
            payload
        };
        // Phase 2 (§6.2.3, no lock held): the native window re-shows the
        // complete payment semantics; Esc, cancel, close or timeout yield
        // no confirmation.
        let locale = job.access().map(|state| state.locale).unwrap_or_default();
        let step = match prompt::request_confirm_tx(locale, &payload, &job.revoked) {
            Ok(()) => signer::ConfirmStep::Confirmed,
            Err(Error::Cancelled | Error::ExpiredPreview) => signer::ConfirmStep::Cancelled,
            Err(error) => return Err(error),
        };
        // Phase 3 (§6.2.4, ONE critical section): re-check token, lock,
        // revocation and snapshot; only then fetch the secret, sign,
        // verify and publish. No output can exist on any failure path.
        let mut state = job.access()?;
        let auth = state.auth.take().ok_or(Error::ExpiredPreview)?;
        state.confirming = None;
        {
            // Split the disjoint Inner fields for the simultaneous borrows.
            let Inner { book, active, .. } = &mut *state;
            let generation = book.generation();
            let session = book.get_mut(&session_id)?;
            let unlocked = active.as_mut().ok_or(Error::Locked)?;
            signer::append_signature(
                session,
                auth,
                unlocked,
                now_unix(),
                generation,
                step,
                &job.owner.receipts,
            )?;
        }
        state.touch();
        let session = state.book.get(&session_id)?;
        Ok(session.inspect_outcome())
    })
    .await
}

#[tauri::command]
pub(crate) async fn wallet_tx_export(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    session_id: String,
    format: Option<String>,
) -> Result<String> {
    authorize(&window, "offline")?;
    let job = wallet.begin()?;
    blocking(move || {
        if format.as_deref() == Some("hex") {
            let mut state = job.access()?;
            let session = state.book.get_mut(&session_id)?;
            let text = hex::encode(session.bytes());
            session.mark_exported();
            return Ok(text);
        }
        if format.as_deref().is_some_and(|value| value != "file") {
            return Err(Error::TxFormat);
        }
        let locale = job.access()?.locale;
        // The dialog reflects the live stage (§6.2.5); the payload is
        // rebuilt after the dialog and written no-clobber.
        let (file_name, extension) = {
            let state = job.access()?;
            let session = state.book.get(&session_id)?;
            let suffix = session.export_suffix()?;
            (
                format!("hacash-tx-{}{}", session.review_short_code(), suffix),
                suffix.trim_start_matches('.').to_owned(),
            )
        };
        let file = save_picker(locale, &extension, file_name)?;
        let mut state = job.access()?;
        let session = state.book.get_mut(&session_id)?;
        let (payload, _) = session.export_payload()?;
        let bytes = match payload {
            signer::ExportPayload::Shell(bytes) => bytes,
            signer::ExportPayload::RawHex(text) => text.into_bytes(),
        };
        let publication = signer::publish_export(&file, &bytes);
        if publication == Err(Error::DurabilityUnknown) {
            session.mark_exported();
        }
        publication?;
        session.mark_exported();
        Ok(file.display().to_string())
    })
    .await
}

#[tauri::command]
pub(crate) fn wallet_tx_cancel(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    session_id: String,
) -> Result<()> {
    authorize(&window, "offline")?;
    let mut state = wallet.access()?;
    // Idempotent: cancelling an unknown or already-revoked session is a
    // no-op, and the outstanding token dies with its session.
    state.book.revoke(&session_id);
    if state
        .auth
        .as_ref()
        .is_some_and(|auth| hex::encode(auth.session_id) == session_id)
    {
        state.auth = None;
        state.cancel_current();
    }
    Ok(())
}

#[tauri::command]
pub(crate) async fn wallet_tx_merge(
    window: WebviewWindow,
    wallet: State<'_, WalletState>,
    base_session_id: String,
    incoming_session_id: String,
    confirm_unbound: Option<bool>,
) -> Result<signer::InspectOutcome> {
    authorize(&window, "offline")?;
    let job = wallet.begin()?;
    blocking(move || {
        if base_session_id == incoming_session_id {
            return Err(Error::TxFormat);
        }
        let mut state = job.access()?;
        state.auth = None;
        // Merge is keyless (§6.3): it never touches the vault, so it works
        // locked. The incoming session is cloned out first because the
        // merge publishes into the base session.
        let incoming = state.book.get(&incoming_session_id)?.clone();
        let merged = {
            let inner = &mut *state;
            let base = inner.book.get_mut(&base_session_id)?;
            signer::merge_sessions(
                base,
                &incoming,
                now_unix(),
                confirm_unbound.unwrap_or(false),
            )
        };
        // The incoming session is consumed either way: it was picked
        // WITHOUT revoking the base (§6.3 merge pick), so leaving it alive
        // would orphan a signable session.
        state.book.revoke(&incoming_session_id);
        merged?;
        state.touch();
        let session = state.book.get(&base_session_id)?;
        Ok(session.inspect_outcome())
    })
    .await
}

#[tauri::command]
pub(crate) fn watch_status(
    window: WebviewWindow,
    watch: State<'_, WatchState>,
) -> Result<WatchSnapshot> {
    authorize(&window, "main")?;
    Ok(WatchSnapshot {
        accounts: watch.0.accounts()?,
    })
}

#[tauri::command]
pub(crate) fn watch_add(
    window: WebviewWindow,
    watch: State<'_, WatchState>,
    address: String,
    label: String,
) -> Result<WatchSnapshot> {
    authorize(&window, "main")?;
    Ok(WatchSnapshot {
        accounts: watch.0.add(&address, label)?,
    })
}

#[tauri::command]
pub(crate) fn watch_rename(
    window: WebviewWindow,
    watch: State<'_, WatchState>,
    address: String,
    label: String,
) -> Result<WatchSnapshot> {
    authorize(&window, "main")?;
    Ok(WatchSnapshot {
        accounts: watch.0.rename(&address, label)?,
    })
}

#[tauri::command]
pub(crate) fn watch_remove(
    window: WebviewWindow,
    watch: State<'_, WatchState>,
    address: String,
) -> Result<WatchSnapshot> {
    authorize(&window, "main")?;
    Ok(WatchSnapshot {
        accounts: watch.0.remove(&address)?,
    })
}

#[tauri::command]
pub(crate) async fn watch_import_public(
    window: WebviewWindow,
    watch: State<'_, WatchState>,
    locale: Option<Locale>,
) -> Result<WatchSnapshot> {
    authorize(&window, "main")?;
    let locale = locale.unwrap_or_default();
    let imported = blocking(move || {
        picker(
            locale.choose("打开公开观察账户", "Open public watch accounts"),
            "hacwatch",
            false,
        )
        .and_then(|path| WatchStore::preview_import(&path))
        .and_then(|imported| {
            prompt::request(
                locale,
                PromptKind::ConfirmWatch,
                imported.addresses(),
                None,
                false,
                &AtomicBool::new(false),
            )?;
            Ok(imported)
        })
    })
    .await?;
    Ok(WatchSnapshot {
        accounts: watch.0.import(imported)?,
    })
}

#[tauri::command]
pub(crate) async fn watch_export_public(
    window: WebviewWindow,
    watch: State<'_, WatchState>,
    account_ids: Vec<String>,
    locale: Option<Locale>,
) -> Result<()> {
    authorize(&window, "main")?;
    let locale = locale.unwrap_or_default();
    let accounts = watch.0.accounts()?;
    blocking(move || {
        let file = picker(
            locale.choose("保存公开观察账户", "Save public watch accounts"),
            "hacwatch",
            true,
        )?;
        vault::export_public(&file, &accounts, &account_ids)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T06: the append command requires the vault UNLOCKED (§6.2.2) — the
    /// phase-1/phase-3 guards read `state.active`, so a locked wallet fails
    /// with `Locked` even when a live session sits in the book; and the
    /// wallet lock path (wallet_lock / idle sweeper / re-import) clears the
    /// outstanding token, so a lock between authorize and append can never
    /// publish (§6.2.4).
    #[test]
    fn lock_kills_signing_tokens_and_locked_wallets_reject_appends() {
        let root = tempfile::tempdir().unwrap();
        let wallet = WalletState::new(root.path().join("vault"), Locale::English);
        {
            let mut state = wallet.access().unwrap();
            assert!(matches!(state.unlocked(), Err(Error::Locked)));
            // Simulate a phase-1 token that exists when the lock lands.
            state.auth = Some(super::super::tx::signer::PendingAuth {
                token: Zeroizing::new([0u8; 32]),
                session_id: [1; 16],
                account_id: "1Abc".into(),
                account_address: field::Address::from([0u8; 21]),
                window: super::super::tx::signer::WINDOW_OFFLINE,
                generation: state.book.generation(),
                vault_revision: 0,
                chain_id: 1,
                tx_bytes_hash: [0u8; 32],
                expires_at_unix: u64::MAX,
            });
            assert_eq!(state.book.generation(), 1);
        }
        // wallet_lock calls revoke(): sessions and tokens are cleared and
        // the generation bumps so outstanding tokens stop validating.
        wallet.revoke();
        let state = wallet.access().unwrap();
        assert!(state.auth.is_none());
        assert_eq!(state.book.generation(), 2);
    }

    #[test]
    fn lock_and_timeout_clear_pending_previews_and_revoke_jobs() {
        let root = tempfile::tempdir().unwrap();
        let wallet = WalletState::new(root.path().join("vault"), Locale::English);
        let job = wallet.begin().unwrap();
        assert!(matches!(wallet.begin(), Err(Error::Busy)));
        let data = || PreviewData::Account {
            record: Record::watch("1271438866CSDpJUqrnchoJAiGGBFSQhjd", String::new()).unwrap(),
            source: AccountKind::Random,
            phrase_fallback: false,
        };
        job.save_preview(PreviewKind::Generate, data()).unwrap();
        assert!(job.access().unwrap().pending.is_some());
        wallet.revoke();
        assert!(matches!(job.access(), Err(Error::ExpiredPreview)));
        assert!(wallet.access().unwrap().pending.is_none());
        drop(job);

        let job = wallet.begin().unwrap();
        job.save_preview(PreviewKind::Generate, data()).unwrap();
        job.access().unwrap().pending.as_mut().unwrap().deadline = Instant::now();
        assert!(job.access().unwrap().pending.is_none());
        assert!(!root.path().join("vault").exists());
    }
}

// ---------------------------------------------------------------------------
// P2 watch transaction commands (WALLET-P2-PLAN.md §7.2 `main` row; task
// T04 second half). Draft creation, handoff export and journal listing for
// the online window. Additive section: the wrappers only do the window
// authorization, the blocking hop and the native save picker — all core
// logic lives in `wallet::tx::commands_support`, whose tests cover the
// policy, journal and shell behavior exercised here.
// ---------------------------------------------------------------------------

use crate::wallet::tx::commands_support as support;

#[tauri::command]
pub(crate) async fn watch_draft_create(
    window: WebviewWindow,
    watch: State<'_, WatchState>,
    registry: State<'_, SourceRegistryState>,
    app: tauri::AppHandle,
    params: support::DraftParams,
) -> Result<support::DraftCreated> {
    support::authorize_window(window.label(), support::MAIN_WINDOW)?;
    // §4.3: the payer only ever resolves against the watch store; unknown
    // accounts are rejected before any policy runs.
    let accounts = watch.0.accounts()?;
    let registry = registry.inner().clone();
    blocking(move || {
        let _operation = registry.registry().operation()?;
        if params.profile.as_deref() == Some(super::tx::profile::MAINNET) {
            let gw = registry.registry().gateway_for(None)?;
            let snap = gw.snapshot().map_err(gateway_error)?;
            if !snap.synced
                || snap.chain_id != crate::next_read::MAINNET_CHAIN_ID
                || snap.genesis_hash != crate::next_read::GENESIS_HASH
            {
                return Err(Error::ChainMismatch);
            }
        } else if !registry.registry().supports_sponsorship()? {
            return Err(Error::SourceUnavailable);
        }
        let data_dir = support::app_data_dir(&app)?;
        let gateway = registry.registry().gateway_for(None).ok();
        support::draft_create_with_gateway(
            &accounts,
            &params,
            &data_dir,
            support::unix_now(),
            gateway.as_deref(),
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn watch_tx_export(
    window: WebviewWindow,
    app: tauri::AppHandle,
    draft_id: String,
    locale: Option<Locale>,
    format: Option<String>,
) -> Result<Option<String>> {
    support::authorize_window(window.label(), support::MAIN_WINDOW)?;
    blocking(move || {
        let data_dir = support::app_data_dir(&app)?;
        match format.as_deref().unwrap_or("file") {
            "hex" => support::tx_export_hex(&data_dir, &draft_id, support::unix_now()).map(Some),
            "file" => {
                let stage = support::export_stage(&data_dir, &draft_id)?;
                let destination =
                    support::handoff_save_picker(&draft_id, stage, locale.unwrap_or_default())?;
                support::tx_export(&data_dir, &draft_id, &destination, support::unix_now())?;
                Ok(None)
            }
            _ => Err(Error::UnsupportedFormat),
        }
    })
    .await
}

#[tauri::command]
pub(crate) async fn watch_tx_archive(
    window: WebviewWindow,
    app: tauri::AppHandle,
    draft_id: String,
) -> Result<()> {
    support::authorize_window(window.label(), support::MAIN_WINDOW)?;
    blocking(move || {
        let journal = crate::wallet::tx::journal::Journal::open(&support::app_data_dir(&app)?)?;
        record_profile(&journal.get(&draft_id)?)?;
        journal.archive(&draft_id, support::unix_now(), Evidence::UserConfirmed)?;
        Ok(())
    })
    .await
}

#[tauri::command]
pub(crate) async fn watch_tx_list(
    window: WebviewWindow,
    app: tauri::AppHandle,
    tx: State<'_, TxSubmitState>,
    registry: State<'_, SourceRegistryState>,
    filter: Option<support::TxListFilter>,
) -> Result<support::TxListReport> {
    support::authorize_window(window.label(), support::MAIN_WINDOW)?;
    let tx = tx.inner().clone();
    let registry = registry.inner().clone();
    blocking(move || {
        let data_dir = support::app_data_dir(&app)?;
        // A source switch or active submit owns this lease. A concurrent
        // refresh does not interrupt a confirmation or submit.
        if let Ok(_operation) = registry.registry().operation() {
            tx.refresh_pending()?;
        }
        support::tx_list(&data_dir, filter.unwrap_or_default())
    })
    .await
}

// ===========================================================================
// Transaction center commands. The provider stays unavailable until the
// user selects a wallet node and grants the necessary permissions.

use base::types::TxProtocol as _;
use field::AddrOrPtr;
use serde::Deserialize;

use crate::wallet::tx::handoff::{self, TxShell};
use crate::wallet::tx::journal::{DraftRecord, Evidence, TxStatus};
use crate::wallet::tx::profile::ChainProfile;
#[cfg(test)]
use crate::wallet::tx::profile::PROFILE_HAC_V1;
use crate::wallet::tx::submit::{
    map_policy, LookupOutcome, SubmitEngine, SubmitOptions, SubmitOutcomeKind, TxGateway,
    TxNodeError,
};

/// Managed state for the transaction center commands. The journal is
/// opened lazily on first use so a second app instance holding the flock
/// surfaces as `Error::Busy` per command instead of failing startup.
#[derive(Clone)]
pub(crate) struct TxSubmitState {
    inner: std::sync::Arc<TxSubmitInner>,
}

struct TxSubmitInner {
    wallet_dir: PathBuf,
    gateway_provider: Mutex<GatewayProvider>,
    refreshed: Mutex<Option<Instant>>,
    refresh_offset: Mutex<usize>,
}

/// Resolves a configured source id (§4.2: business commands accept only a configured source_id)
/// to one gateway. `None` means "the current/default configured source".
type GatewayProvider =
    std::sync::Arc<dyn Fn(Option<&str>) -> Result<std::sync::Arc<dyn TxGateway>> + Send + Sync>;

fn default_gateway_provider(_source: Option<&str>) -> Result<std::sync::Arc<dyn TxGateway>> {
    Err(Error::SourceUnavailable)
}

impl TxSubmitState {
    pub(crate) fn new(wallet_dir: PathBuf) -> Self {
        let provider: GatewayProvider = std::sync::Arc::new(default_gateway_provider);
        TxSubmitState {
            inner: std::sync::Arc::new(TxSubmitInner {
                wallet_dir,
                gateway_provider: Mutex::new(provider),
                refreshed: Mutex::new(None),
                refresh_offset: Mutex::new(0),
            }),
        }
    }

    /// Install the registry resolver once, when the application starts.
    pub(crate) fn set_gateway_provider(&self, provider: GatewayProvider) {
        if let Ok(mut slot) = self.inner.gateway_provider.lock() {
            *slot = provider;
        }
    }

    fn engine(&self) -> Result<std::sync::Arc<SubmitEngine>> {
        Ok(std::sync::Arc::new(SubmitEngine::open(
            &self.inner.wallet_dir,
        )?))
    }

    fn refresh_pending(&self) -> Result<()> {
        {
            let mut last = self.inner.refreshed.lock().map_err(|_| Error::IoFailed)?;
            if last.is_some_and(|at| at.elapsed() < Duration::from_secs(2)) {
                return Ok(());
            }
            *last = Some(Instant::now());
        }
        let engine = self.engine()?;
        let now = unix_now();
        let records = engine
            .journal()
            .list(&crate::wallet::tx::journal::ListFilter {
                statuses: Some(vec![
                    TxStatus::Submitting,
                    TxStatus::Submitted,
                    TxStatus::Unknown,
                    TxStatus::Confirmed,
                ]),
                ..Default::default()
            })?;
        let mut offset = self
            .inner
            .refresh_offset
            .lock()
            .map_err(|_| Error::IoFailed)?;
        if records.is_empty() {
            *offset = 0;
            return Ok(());
        }
        let count = records.len().min(64);
        let start = *offset % records.len();
        *offset = (start + count) % records.len();
        for step in 0..count {
            let record = &records[(start + step) % records.len()];
            // Historical records on a disabled network stay local and unchanged.
            if record_profile(record).is_err() {
                continue;
            }
            let preferred_source = record
                .attempts
                .last()
                .map(|attempt| attempt.source_id.as_str());
            if let Ok(gateway) = self.gateway(preferred_source) {
                if let Err(error) = engine.recheck(&record.draft_id, gateway.as_ref(), now) {
                    engine.apply_unavailable(record, now, error.to_string())?;
                }
            } else {
                engine.apply_unavailable(
                    record,
                    now,
                    "configured submission source unavailable".into(),
                )?;
            }
        }
        Ok(())
    }

    fn gateway(&self, source: Option<&str>) -> Result<std::sync::Arc<dyn TxGateway>> {
        let provider = self
            .inner
            .gateway_provider
            .lock()
            .map_err(|_| Error::IoFailed)?
            .clone();
        provider(source)
    }
}

fn record_profile(record: &DraftRecord) -> Result<ChainProfile> {
    let profile = support::chain_profile(&record.profile)?;
    if profile.chain_id != record.chain_id
        || hex::encode(profile.genesis_hash) != record.genesis_hash
    {
        return Err(Error::ChainMismatch);
    }
    Ok(profile)
}

fn is_known_profile(name: &str) -> bool {
    support::chain_profile(name).is_ok()
}

/// Command-layer clock: the engine and the tx modules are clock-free (§1);
/// the IPC layer injects the wall time as a parameter.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|delta| delta.as_secs())
        .unwrap_or(0)
}

fn gateway_error(error: TxNodeError) -> Error {
    // The wallet Error enum carries codes only; the class string is
    // dropped at this seam (documented in docs/status/c2-submit.md).
    let _ = error.class();
    Error::SourceUnavailable
}

// ---- UI DTOs (shapes follow ui/src/wallet.ts txApi) ------------------------

fn status_label(status: TxStatus) -> &'static str {
    match status {
        TxStatus::Draft => "draft",
        TxStatus::AwaitingSignature => "awaitingSignature",
        TxStatus::PartiallySigned => "partial",
        TxStatus::ReadyToBroadcast => "ready",
        TxStatus::Submitting => "submitting",
        TxStatus::Submitted => "submitted",
        TxStatus::Unknown => "unknown",
        TxStatus::Confirmed => "confirmed",
        TxStatus::Rejected => "rejected",
        TxStatus::Replaced => "replaced",
        TxStatus::Archived => "archived",
    }
}

/// Recipient of one journaled draft, decoded from the stored unsigned
/// bytes (hac-v1 topology: [ChainAllow, TransferHacTo], §3.1). Decoding is
/// independent of the 24h review window, so archived/stale drafts still
/// render.
fn recipient_of_unsigned(record: &DraftRecord) -> Result<String> {
    let bytes = hex::decode(&record.unsigned_bytes_hex).map_err(|_| Error::InvalidFile)?;
    let tx = sdk::decode_transaction(&bytes, sdk::mainnet_address_policy().context())
        .map_err(|_| Error::TxFormat)?;
    for action in tx.actions() {
        let to = match action {
            sdk::SdkAction::TransferHacTo(transfer) => &transfer.to,
            sdk::SdkAction::TransferHacFromTo(transfer) => &transfer.to,
            _ => continue,
        };
        if let AddrOrPtr::Addr(address) = to {
            return Ok(address.to_readable());
        }
    }
    Err(Error::TxFormat)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TxRecordDto {
    profile: String,
    fee_payer: String,
    confirmation_stale: bool,
    included_block_hash: Option<String>,
    draft_id: String,
    parent_draft_id: Option<String>,
    account: String,
    recipient: String,
    amount_zhu: String,
    fee_zhu: String,
    status: &'static str,
    created_at: u64,
    tx_id: String,
    tx_hash: String,
    review_short_code: String,
    confirmations: Option<u64>,
    included_height: Option<u64>,
    last_error: Option<String>,
}

fn tx_record_dto(record: &DraftRecord, engine: &SubmitEngine) -> Result<TxRecordDto> {
    let observe = engine.confirms().get(&record.draft_id)?;
    let last_error = record
        .attempts
        .iter()
        .rev()
        .find_map(|attempt| match &attempt.outcome {
            crate::wallet::tx::journal::AttemptOutcome::Rejected(reason) => Some(reason.clone()),
            _ => None,
        });
    let body = hex::decode(&record.unsigned_bytes_hex).map_err(|_| Error::InvalidFile)?;
    let body = sdk::decode_transaction(&body, sdk::mainnet_address_policy().context())
        .map_err(|_| Error::TxFormat)?;
    Ok(TxRecordDto {
        profile: record.profile.clone(),
        fee_payer: body.main().to_readable(),
        confirmation_stale: observe
            .as_ref()
            .is_some_and(|state| state.confirmation_stale()),
        included_block_hash: observe.as_ref().and_then(|state| {
            state
                .inclusion
                .as_ref()
                .map(|inclusion| inclusion.block_hash.clone())
        }),
        draft_id: record.draft_id.clone(),
        parent_draft_id: record.parent_draft_id.clone(),
        account: record.account.clone(),
        recipient: recipient_of_unsigned(record)?,
        amount_zhu: record.amount_zhu.to_string(),
        fee_zhu: record.fee_zhu.to_string(),
        status: status_label(record.status),
        created_at: record.created_at,
        tx_id: record.tx_id.clone(),
        tx_hash: record.tx_hash.clone(),
        review_short_code: record.review_id_hex.get(..12).unwrap_or("").to_owned(),
        confirmations: observe
            .as_ref()
            .filter(|s| !s.confirmation_stale())
            .and_then(|state| state.confirmations),
        included_height: observe
            .as_ref()
            .and_then(|state| state.inclusion.as_ref().map(|inclusion| inclusion.height)),
        last_error,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ImportResultDto {
    /// "exact" | "unbound" | "none" (the shell's "conflict" value is
    /// unused this wave: hard conflicts reject via error codes instead).
    matched: &'static str,
    draft_id: Option<String>,
    summary: Option<TxRecordDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    matches: Option<Vec<TxRecordDto>>,
    requires_selection: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SubmitOutcomeDto {
    outcome: &'static str,
    reason: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LookupReportDto {
    state: &'static str,
    height: Option<u64>,
    block_hash: Option<String>,
    head_height: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FeeQuoteDto {
    floor_zhu: Option<String>,
    suggested_zhu: Option<String>,
    unit: String,
    applicable_height: Option<u64>,
    absolute_max_zhu: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SubmitRequestDto {
    draft_id: String,
    /// User consent to hand the signed bytes to the preflight interface
    /// (§7.1). Absent = no preflight this call.
    #[serde(default)]
    preflight_ack: bool,
}

// ---- watch_tx_import (T07 return matching, §5.2.2/§5.3) ---------------------

/// A returned transaction: raw bytes plus the shell when it arrived as a
/// JSON file. Raw hex carries no metadata (§5.3: a raw transaction has no genesis hash, trusted
/// source or draft ID).
///
/// `pub(crate)` (T09): the §8 E2E test (`wallet::tx::e2e_tests`) drives this
/// exact import core instead of re-implementing the matching rules; the
/// shape and behavior are unchanged.
pub(crate) struct ReturnedTx {
    pub(crate) tx_bytes: Vec<u8>,
    pub(crate) shell: Option<TxShell>,
}

#[derive(Debug)]
pub(crate) enum ImportDecision {
    /// Signature imported and the record advanced.
    Applied { record: DraftRecord, unbound: bool },
    /// Locate-only: identical repeat or an unsigned shell.
    Idempotent { record: DraftRecord, unbound: bool },
    /// Multiple unbound candidates; the user must pick one (§5.3).
    SelectionRequired { candidates: Vec<DraftRecord> },
    /// Zero matches (stop; no record was created).
    NotFound,
}

#[tauri::command]
pub(crate) async fn watch_tx_import(
    window: WebviewWindow,
    tx: State<'_, TxSubmitState>,
    locale: Option<Locale>,
    raw_hex: Option<String>,
    choose_draft_id: Option<String>,
) -> Result<ImportResultDto> {
    authorize(&window, "main")?;
    let tx = tx.inner().clone();
    let locale = locale.unwrap_or_default();
    blocking(move || import_returned(&tx, locale, raw_hex, choose_draft_id)).await
}

fn import_returned(
    state: &TxSubmitState,
    locale: Locale,
    raw_hex: Option<String>,
    choose_draft_id: Option<String>,
) -> Result<ImportResultDto> {
    let engine = state.engine()?;
    let profile = offline_profile()?;
    let now = unix_now();
    let returned = match raw_hex {
        Some(text) => ReturnedTx {
            tx_bytes: handoff::from_raw_hex(&text, profile.max_tx_bytes)?,
            shell: None,
        },
        None => pick_returned_tx(&locale, profile.max_tx_bytes)?,
    };
    // §5.3: the user's explicit selection re-verifies every field — the
    // chosen id enters the same strict bound path.
    let chosen = match choose_draft_id.as_deref() {
        Some(id) => Some(parse_draft_id(id)?),
        None => None,
    };
    if chosen.is_none()
        && returned
            .shell
            .as_ref()
            .is_none_or(|shell| shell.draft_id.is_none())
    {
        let name = crate::wallet::tx::review::infer_profile_name(&returned.tx_bytes)
            .ok_or(Error::UnsupportedAction)?;
        let selected = support::chain_profile(name)?;
        let reviewed = crate::wallet::tx::review::review_for_history(&selected, &returned.tx_bytes)
            .map_err(map_policy)?;
        let review_id = hex::encode(handoff::compute_review_id(
            selected.name,
            selected.chain_id,
            &selected.genesis_hash,
            reviewed.unsigned_bytes(),
        ));
        let candidates = engine
            .journal()
            .find_by_review_id(&review_id)?
            .into_iter()
            .filter(|record| {
                record.profile == selected.name
                    && record.chain_id == selected.chain_id
                    && record.genesis_hash == hex::encode(selected.genesis_hash)
                    && record.unsigned_bytes_hex == hex::encode(reviewed.unsigned_bytes())
                    && !matches!(record.status, TxStatus::Replaced | TxStatus::Archived)
            })
            .collect::<Vec<_>>();
        if !candidates.is_empty() {
            return Ok(ImportResultDto {
                matched: "unbound",
                draft_id: None,
                summary: None,
                matches: Some(
                    candidates
                        .iter()
                        .map(|record| tx_record_dto(record, &engine))
                        .collect::<Result<_>>()?,
                ),
                requires_selection: true,
            });
        }
    }
    match match_returned_tx(engine.journal(), &profile, &returned, chosen, now)? {
        ImportDecision::Applied { record, unbound }
        | ImportDecision::Idempotent { record, unbound } => Ok(ImportResultDto {
            matched: if unbound { "unbound" } else { "exact" },
            draft_id: Some(record.draft_id.clone()),
            summary: Some(tx_record_dto(&record, &engine)?),
            matches: None,
            requires_selection: false,
        }),
        ImportDecision::SelectionRequired { candidates } => Ok(ImportResultDto {
            matched: "unbound",
            draft_id: None,
            summary: None,
            matches: Some(
                candidates
                    .iter()
                    .map(|record| tx_record_dto(record, &engine))
                    .collect::<Result<Vec<_>>>()?,
            ),
            requires_selection: true,
        }),
        ImportDecision::NotFound => Ok(ImportResultDto {
            matched: "none",
            draft_id: None,
            summary: None,
            matches: None,
            requires_selection: false,
        }),
    }
}

/// Native picker + bounded read of a returned handoff file (§5.1: accept only
/// regular files, length-limited read before parsing; single read, frozen bytes).
fn pick_returned_tx(locale: &Locale, max_tx_bytes: usize) -> Result<ReturnedTx> {
    let dialog = rfd::FileDialog::new()
        .set_title(locale.choose("打开签名交易文件", "Open signed transaction file"))
        .add_filter(
            "Hacash transaction",
            &["hacsigned", "hacpartial", "hacunsigned", "hachex"],
        );
    let path = dialog.pick_file().ok_or(Error::Cancelled)?;
    match signer::read_tx_source(&path)? {
        TxSource::File(bytes) => {
            let shell = handoff::parse_shell_bytes(&bytes, &is_known_profile)?;
            Ok(ReturnedTx {
                tx_bytes: shell.tx_bytes.clone(),
                shell: Some(shell),
            })
        }
        TxSource::RawHex(text) => Ok(ReturnedTx {
            tx_bytes: handoff::from_raw_hex(&text, max_tx_bytes)?,
            shell: None,
        }),
        TxSource::LocalDraft(_) => Err(Error::InvalidFile),
    }
}

#[tauri::command]
pub(crate) async fn watch_tx_intake(
    window: WebviewWindow,
    tx: State<'_, TxSubmitState>,
    registry: State<'_, SourceRegistryState>,
    watch: State<'_, WatchState>,
    raw_hex: Option<String>,
    locale: Option<Locale>,
) -> Result<TxRecordDto> {
    authorize(&window, "main")?;
    let tx = tx.inner().clone();
    let registry = registry.inner().clone();
    let accounts = watch.0.accounts()?;
    blocking(move || {
        let locale = locale.unwrap_or_default();
        let returned = match raw_hex {
            Some(text) => ReturnedTx { tx_bytes: handoff::from_raw_hex(&text, handoff::MAX_TX_BYTES)?, shell: None },
            None => pick_returned_tx(&locale, handoff::MAX_TX_BYTES)?,
        };
        let _operation = registry.registry().operation()?;
        let gateway = tx.gateway(None)?;
        let snapshot = gateway.snapshot().map_err(gateway_error)?;
        let engine = tx.engine()?;
        let (profile, reviewed) = validate_intake(&accounts, &returned, &snapshot)?;
        if !engine.journal().find_by_review_id(&hex::encode(handoff::compute_review_id(profile.name, profile.chain_id, &profile.genesis_hash, reviewed.unsigned_bytes())))?.is_empty() {
            return Err(Error::DraftConflict);
        }
        let description = format!(
            "{}\n{}: {}\n{}: {}\n{}: {}\n{}: {} HAC\n{}: {} HAC\n{}: {} / {}\n{}\n{}",
            locale.choose("仅录入外部签署的原始交易。请逐项复核；随后还需独立确认提交。", "Record this externally signed transaction. Review each field. Submitting requires a separate confirmation."),
            locale.choose("资产发送方", "Sender"), reviewed.sender().to_readable(),
            locale.choose("收款方", "Recipient"), reviewed.recipient().to_readable(),
            locale.choose("手续费付款方", "Fee payer"), reviewed.main().to_readable(),
            locale.choose("金额", "Amount"), reviewed.amount().to_unit_string("mei"),
            locale.choose("手续费", "Fee"), reviewed.fee().to_unit_string("mei"),
            profile.trusted_network, profile.chain_id, hex::encode(profile.genesis_hash),
            hex::encode(reviewed.id()), hex::encode(reviewed.hash()),
        );
        let decision = rfd::MessageDialog::new().set_level(rfd::MessageLevel::Warning)
            .set_title(locale.choose("独立复核外部已签交易", "Review independently signed transaction"))
            .set_description(description).set_buttons(rfd::MessageButtons::OkCancel).show();
        if decision != rfd::MessageDialogResult::Ok { return Err(Error::Cancelled); }
        let current = gateway.snapshot().map_err(gateway_error)?;
        if !crate::wallet::tx::submit::same_chain_head(&snapshot, &current) {
            return Err(Error::SourceUnavailable);
        }
        let record = persist_intake(engine.journal(), &profile, &reviewed, &returned.tx_bytes, gateway.source_id(), unix_now())?;
        tx_record_dto(&record, &engine)
    }).await
}

fn validate_intake(
    accounts: &[PublicAccount],
    returned: &ReturnedTx,
    snapshot: &crate::wallet::tx::submit::SourceSnapshot,
) -> Result<(ChainProfile, crate::wallet::tx::review::TxReview)> {
    let name = crate::wallet::tx::review::infer_profile_name(&returned.tx_bytes)
        .ok_or(Error::UnsupportedAction)?;
    let profile = support::chain_profile(name)?;
    let review = crate::wallet::tx::review::review_for_history(&profile, &returned.tx_bytes)
        .map_err(map_policy)?;
    if !review.complete() {
        return Err(Error::MissingSignature);
    }
    if !snapshot.synced
        || snapshot.chain_id != profile.chain_id
        || snapshot.genesis_hash != profile.genesis_hash
    {
        return Err(Error::ChainMismatch);
    }
    if let Some(shell) = returned.shell.as_ref() {
        if shell.draft_id.is_some()
            || shell.stage != handoff::Stage::Signed
            || shell.profile != profile.name
        {
            return Err(Error::HandoffConflict);
        }
        if shell.chain_id != profile.chain_id || shell.genesis_hash != profile.genesis_hash {
            return Err(Error::ChainMismatch);
        }
    }
    for signer in review.required() {
        if !accounts
            .iter()
            .any(|account| account.address == signer.to_readable())
        {
            return Err(Error::NotFound);
        }
    }
    Ok((profile, review))
}

fn persist_intake(
    journal: &crate::wallet::tx::journal::Journal,
    profile: &ChainProfile,
    reviewed: &crate::wallet::tx::review::TxReview,
    bytes: &[u8],
    source_id: &str,
    now: u64,
) -> Result<DraftRecord> {
    use crate::wallet::tx::draft::{create_draft, DraftFacts, DraftInput};
    let review_id_hex = hex::encode(handoff::compute_review_id(
        profile.name,
        profile.chain_id,
        &profile.genesis_hash,
        reviewed.unsigned_bytes(),
    ));
    if !journal.find_by_review_id(&review_id_hex)?.is_empty() {
        return Err(Error::DraftConflict);
    }
    let draft_id = hex::encode(vault::random_array::<16>()?);
    let record = create_draft(
        DraftInput {
            account: reviewed.sender().to_readable(),
            recipient: reviewed.recipient().to_readable(),
            amount_zhu: reviewed
                .amount()
                .to_zhu_u128_exact()
                .map_err(|_| Error::InvalidFile)?,
            fee_zhu: reviewed
                .fee()
                .to_zhu_u128_exact()
                .map_err(|_| Error::InvalidFile)?,
            timestamp: reviewed.timestamp(),
            profile: profile.name.into(),
            chain_id: profile.chain_id,
            genesis_hash: hex::encode(profile.genesis_hash),
        },
        draft_id,
        DraftFacts {
            created_at: now,
            unsigned_bytes_hex: hex::encode(reviewed.unsigned_bytes()),
            review_id_hex,
            tx_id: hex::encode(reviewed.id()),
            tx_hash: hex::encode(reviewed.hash()),
            source_id: Some(source_id.into()),
            balance_height: None,
        },
    )?;
    journal.create(record.clone())?;
    journal.transition(
        &record.draft_id,
        TxStatus::AwaitingSignature,
        now,
        Evidence::Other("independently reviewed external transaction".into()),
    )?;
    journal.import_signatures(&record.draft_id, bytes, true, now)
}

fn parse_draft_id(text: &str) -> Result<[u8; 16]> {
    let mut out = [0u8; 16];
    let shaped = text.len() == 32
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    if !shaped || hex::decode_to_slice(text, &mut out).is_err() {
        return Err(Error::DraftNotFound);
    }
    Ok(out)
}

/// §5.2.2/§5.3 return matching. Independent decode + review first, then
/// the strict record comparison. NEVER creates a record (no automatic record creation),
/// never revives Replaced/Archived ones, never retries with stripped shell
/// metadata (embedded metadata that contradicts the local draft is rejected outright).
///
/// `pub(crate)` (T09): §8 E2E test entry, as for [`ReturnedTx`].
pub(crate) fn match_returned_tx(
    journal: &crate::wallet::tx::journal::Journal,
    profile: &ChainProfile,
    returned: &ReturnedTx,
    chosen: Option<[u8; 16]>,
    now: u64,
) -> Result<ImportDecision> {
    // Independent decode + review of the actual bytes (decode again, check the protocol,
    // stage, signature set and full unsigned bytes). Wrong role / duplicate / invalid
    // signatures surface here as policy errors.
    let name =
        crate::wallet::tx::review::infer_profile_name(&returned.tx_bytes).unwrap_or(profile.name);
    let selected = support::chain_profile(name)?;
    let profile = &selected;
    let review = crate::wallet::tx::review::review_for_history(profile, &returned.tx_bytes)
        .map_err(map_policy)?;
    if let Some(shell) = &returned.shell {
        if shell.chain_id != profile.chain_id || shell.genesis_hash != profile.genesis_hash {
            return Err(Error::ChainMismatch);
        }
        if shell.profile != profile.name {
            return Err(Error::HandoffConflict);
        }
    }
    let unsigned = review.unsigned_bytes().to_vec();
    let review_id_hex = hex::encode(handoff::compute_review_id(
        profile.name,
        profile.chain_id,
        &profile.genesis_hash,
        &unsigned,
    ));
    let unbound = returned
        .shell
        .as_ref()
        .is_none_or(|shell| shell.draft_id.is_none());

    // The user's explicit choice overrides the shell binding; a bound file
    // that contradicts the choice is a hard reject (no automatic shell-stripping retry).
    let bound = match chosen {
        Some(id) => {
            if let Some(shell) = &returned.shell {
                if shell.draft_id.is_some_and(|shell_id| shell_id != id) {
                    return Err(Error::HandoffConflict);
                }
            }
            Some(id)
        }
        None => returned.shell.as_ref().and_then(|shell| shell.draft_id),
    };

    match bound {
        Some(id) => {
            let draft_id = hex::encode(id);
            let record = match journal.get(&draft_id) {
                Ok(record) => record,
                Err(Error::DraftNotFound) => return Ok(ImportDecision::NotFound),
                Err(error) => return Err(error), // damaged record stays loud
            };
            verify_and_apply(
                journal,
                profile,
                &record,
                returned,
                &review,
                &review_id_hex,
                now,
                unbound,
            )
        }
        None => {
            // Unbound (draft_id null or raw hex): candidates are records on
            // the SAME chain with identical unsigned bytes AND review id
            // (§5.3 list matching originals by chain, review fingerprint and full unsigned bytes).
            let mut candidates = Vec::new();
            let mut retired = false;
            for candidate in journal.find_by_review_id(&review_id_hex)? {
                if candidate.chain_id != profile.chain_id
                    || candidate.profile != profile.name
                    || candidate.genesis_hash != hex::encode(profile.genesis_hash)
                    || candidate.unsigned_bytes_hex != hex::encode(&unsigned)
                {
                    continue;
                }
                if matches!(candidate.status, TxStatus::Replaced | TxStatus::Archived) {
                    retired = true;
                    continue;
                }
                candidates.push(candidate);
            }
            match candidates.len() {
                0 if retired => Err(Error::DraftConflict),
                0 => Ok(ImportDecision::NotFound),
                // Deliberate reading of the wave brief: a SINGLE candidate
                // applies directly (matched: "unbound"); MULTIPLE
                // candidates require the user's explicit selection, after
                // which every field is re-verified.
                1 => verify_and_apply(
                    journal,
                    profile,
                    &candidates[0],
                    returned,
                    &review,
                    &review_id_hex,
                    now,
                    true,
                ),
                _ => Ok(ImportDecision::SelectionRequired { candidates }),
            }
        }
    }
}

/// Strict per-field re-verification of one matched record plus the
/// signature-disposition rules (§5.2.2: only expected signature list changes are allowed).
#[allow(clippy::too_many_arguments)]
fn verify_and_apply(
    journal: &crate::wallet::tx::journal::Journal,
    profile: &ChainProfile,
    record: &DraftRecord,
    returned: &ReturnedTx,
    review: &crate::wallet::tx::review::TxReview,
    review_id_hex: &str,
    now: u64,
    unbound: bool,
) -> Result<ImportDecision> {
    // Replaced/archived → isolated error, no auto-revive (§5.2.2).
    if matches!(record.status, TxStatus::Replaced | TxStatus::Archived) {
        return Err(Error::DraftConflict);
    }
    // Chain + profile + bytes + fingerprint + fee + amount must ALL match
    // (identical draft_id AND identical unsigned bytes AND identical
    // review_id/hash/fee/chain — no automatic record creation).
    if record.profile != profile.name
        || record.chain_id != profile.chain_id
        || record.genesis_hash != hex::encode(profile.genesis_hash)
        || review.chain_id() != record.chain_id
    {
        return Err(Error::ChainMismatch);
    }
    if record.unsigned_bytes_hex != hex::encode(review.unsigned_bytes())
        || record.review_id_hex != review_id_hex
    {
        return Err(Error::UnsignedMismatch);
    }
    let fee_zhu = review
        .fee()
        .to_zhu_u128_exact()
        .map_err(|_| Error::InvalidFile)?;
    let amount_zhu = review
        .amount()
        .to_zhu_u128_exact()
        .map_err(|_| Error::InvalidFile)?;
    if record.fee_zhu != fee_zhu
        || record.amount_zhu != amount_zhu
        || record.account != review.sender().to_readable()
        || record.tx_id != hex::encode(review.id())
        || record.tx_hash != hex::encode(review.hash())
    {
        return Err(Error::UnsignedMismatch);
    }

    // Signature disposition.
    if review.signatures().is_empty() {
        // Unsigned return: locate only (a repeated import only locates the existing record; never store
        // unsigned bytes into the signed slot).
        return Ok(ImportDecision::Idempotent {
            record: record.clone(),
            unbound,
        });
    }
    let next_bytes = match &record.signed_bytes {
        Some(slot) => {
            let previous = journal.load_signed(slot)?;
            if previous == returned.tx_bytes {
                return Ok(ImportDecision::Idempotent {
                    record: record.clone(),
                    unbound,
                });
            }
            if record.status != TxStatus::PartiallySigned {
                return Err(Error::DraftConflict);
            }
            let merged = crate::wallet::tx::signer::merge_signed_bytes(
                profile,
                &previous,
                &returned.tx_bytes,
                now,
            )?;
            if previous == merged {
                return Ok(ImportDecision::Idempotent {
                    record: record.clone(),
                    unbound,
                });
            }
            merged
        }
        None => {
            if record.status != TxStatus::AwaitingSignature {
                return Err(Error::DraftConflict);
            }
            returned.tx_bytes.clone()
        }
    };
    let verified =
        crate::wallet::tx::review::review_for_history(profile, &next_bytes).map_err(map_policy)?;
    journal.import_signatures(&record.draft_id, &next_bytes, verified.complete(), now)?;
    let applied = true;
    let record = journal.get(&record.draft_id)?;
    Ok(if applied {
        ImportDecision::Applied { record, unbound }
    } else {
        ImportDecision::Idempotent { record, unbound }
    })
}

// ---- watch_tx_submit / watch_tx_lookup / watch_fee_quote (§7) ----------------

#[tauri::command]
pub(crate) async fn watch_tx_submit(
    window: WebviewWindow,
    tx: State<'_, TxSubmitState>,
    registry: State<'_, SourceRegistryState>,
    request: SubmitRequestDto,
    source: Option<String>,
    locale: Option<Locale>,
) -> Result<SubmitOutcomeDto> {
    authorize(&window, "main")?;
    let tx = tx.inner().clone();
    let registry = registry.inner().clone();
    blocking(move || {
        let _operation = registry.registry().operation()?;
        submit_draft(&tx, &request, source.as_deref(), locale.unwrap_or_default())
    })
    .await
}

fn submit_draft(
    state: &TxSubmitState,
    request: &SubmitRequestDto,
    source: Option<&str>,
    locale: Locale,
) -> Result<SubmitOutcomeDto> {
    let engine = state.engine()?;
    let record = engine.journal().get(&request.draft_id)?;
    let profile = record_profile(&record)?;
    let gateway = state.gateway(source)?;
    let now = unix_now();
    // Require the CURRENT source snapshot: prepare validates chain identity
    // against it and re-quotes fee + balance before the send (§4.2/§7.1).
    let snapshot = gateway.snapshot().map_err(gateway_error)?;
    if snapshot.chain_id != profile.chain_id || snapshot.genesis_hash != profile.genesis_hash {
        return Err(Error::ChainMismatch);
    }
    let retry = matches!(record.status, TxStatus::Submitted | TxStatus::Unknown);
    if record.status != TxStatus::ReadyToBroadcast && !retry {
        return Err(Error::DraftConflict);
    }
    if retry
        && record
            .attempts
            .last()
            .is_some_and(|attempt| attempt.source_id != gateway.source_id())
    {
        return Err(Error::SourceUnavailable);
    }
    if retry {
        let lookup = gateway
            .lookup_by_id_and_hash(&record.tx_id, &record.tx_hash)
            .map_err(gateway_error)?;
        if !matches!(lookup, crate::wallet::tx::submit::LookupReport::NotSeen { checked_height: Some(height) } if height == snapshot.tip_height)
        {
            return Err(Error::DraftConflict);
        }
    }
    let bytes = engine
        .journal()
        .load_signed(record.signed_bytes.as_ref().ok_or(Error::TxNotSigned)?)?;
    let reviewed =
        crate::wallet::tx::review::review_for_history(&profile, &bytes).map_err(map_policy)?;
    if !reviewed.complete()
        || !snapshot.synced
        || snapshot.chain_id != profile.chain_id
        || snapshot.genesis_hash != profile.genesis_hash
    {
        return Err(Error::ChainMismatch);
    }
    if reviewed.timestamp() > now {
        return Err(Error::TxExpired);
    }
    let payload = crate::wallet::tx::signer::confirmation_payload_for_review(
        &profile, &reviewed, &bytes, now,
    );
    let description = format!(
        "{} · source {} · height {} · {}{}",
        profile.trusted_network,
        gateway.source_id(),
        snapshot.tip_height,
        snapshot.tip_hash,
        if profile.chain_id == crate::next_read::MAINNET_CHAIN_ID {
            locale.choose("\n主网真实付款。确认后将向本机节点发送完整签名交易进行预检和广播。","\nReal mainnet payment. Approval sends the signed transaction to localhost for preflight and broadcast.")
        } else {
            ""
        }
    );
    super::prompt::request_confirm_broadcast(
        locale,
        &payload,
        &description,
        &AtomicBool::new(false),
    )?;
    let current = gateway.snapshot().map_err(gateway_error)?;
    if !crate::wallet::tx::submit::same_chain_head(&snapshot, &current) {
        return Err(Error::SourceUnavailable);
    }
    let now = unix_now();
    let options = SubmitOptions {
        preflight_ack: request.preflight_ack,
    };
    let outcome = if retry {
        // Fresh check following native confirmation. The engine checks it
        // again and revalidates the original signed bytes, fee and balances.
        let report = gateway
            .lookup_by_id_and_hash(&record.tx_id, &record.tx_hash)
            .map_err(gateway_error)?;
        engine.retry_send(&request.draft_id, &current, &report, gateway.as_ref(), now)?
    } else {
        let prepared =
            engine.prepare(&request.draft_id, &current, gateway.as_ref(), now, &options)?;
        engine.send(&prepared.draft_id, gateway.as_ref(), now)?
    };
    Ok(match outcome.kind {
        SubmitOutcomeKind::Accepted => SubmitOutcomeDto {
            outcome: "accepted",
            reason: None,
        },
        SubmitOutcomeKind::KnownDuplicate => SubmitOutcomeDto {
            // Duplicates stay pending until a lookup proves the outcome;
            // the engine already ran the immediate recheck (not counted as a second transaction).
            outcome: "duplicate",
            reason: None,
        },
        SubmitOutcomeKind::Rejected(reason) => SubmitOutcomeDto {
            outcome: "rejected",
            reason: Some(reason),
        },
        SubmitOutcomeKind::Unknown(class) => SubmitOutcomeDto {
            outcome: "unknown",
            reason: Some(class),
        },
    })
}

#[tauri::command]
pub(crate) async fn watch_tx_lookup(
    window: WebviewWindow,
    tx: State<'_, TxSubmitState>,
    registry: State<'_, SourceRegistryState>,
    draft_id: Option<String>,
    tx_id: Option<String>,
) -> Result<LookupReportDto> {
    authorize(&window, "main")?;
    let tx = tx.inner().clone();
    let registry = registry.inner().clone();
    blocking(move || {
        let _operation = registry.registry().operation()?;
        lookup_tx(&tx, draft_id, tx_id)
    })
    .await
}

fn lookup_tx(
    state: &TxSubmitState,
    draft_id: Option<String>,
    tx_id: Option<String>,
) -> Result<LookupReportDto> {
    let engine = state.engine()?;
    let now = unix_now();
    let target = match draft_id {
        Some(id) => id,
        None => {
            // Several fee versions can share a transaction ID. Recheck
            // the first eligible journal record in deterministic order.
            let id = tx_id.as_deref().ok_or(Error::DraftNotFound)?;
            engine
                .journal()
                .find_by_tx_id(id)?
                .into_iter()
                .find(|record| {
                    matches!(
                        record.status,
                        TxStatus::Submitting
                            | TxStatus::Submitted
                            | TxStatus::Unknown
                            | TxStatus::Confirmed
                    )
                })
                .map(|record| record.draft_id)
                .ok_or(Error::DraftNotFound)?
        }
    };
    let record = engine.journal().get(&target)?;
    record_profile(&record)?;
    let gateway = state.gateway(
        record
            .attempts
            .last()
            .map(|attempt| attempt.source_id.as_str()),
    )?;
    let recorded = engine.recheck(&target, gateway.as_ref(), now)?;
    Ok(lookup_dto(&recorded.outcome))
}

fn lookup_dto(outcome: &LookupOutcome) -> LookupReportDto {
    match outcome {
        LookupOutcome::Pool => LookupReportDto {
            state: "pool",
            height: None,
            block_hash: None,
            head_height: None,
        },
        LookupOutcome::Confirmed {
            height,
            block_hash,
            head_height,
            confirmations: _,
        } => LookupReportDto {
            state: "confirmed",
            height: Some(*height),
            block_hash: Some(block_hash.clone()),
            head_height: Some(*head_height),
        },
        LookupOutcome::NotSeen { checked_height } => LookupReportDto {
            state: "notSeen",
            height: None,
            block_hash: None,
            head_height: *checked_height,
        },
        LookupOutcome::Unavailable { .. } => LookupReportDto {
            state: "unavailable",
            height: None,
            block_hash: None,
            head_height: None,
        },
    }
}

/// UI default until the TransferForm supplies the encoded-size estimate:
/// a typical hac-v1 signed transaction plus signature headroom (§3.2:
/// computed from the expected encoded length once fully signed).
const DEFAULT_QUOTE_SIGNED_SIZE: usize = 512;

#[tauri::command]
pub(crate) async fn watch_fee_quote(
    window: WebviewWindow,
    tx: State<'_, TxSubmitState>,
    profile: Option<String>,
    signed_size: Option<u64>,
) -> Result<FeeQuoteDto> {
    authorize(&window, "main")?;
    let tx = tx.inner().clone();
    blocking(move || fee_quote(&tx, profile, signed_size)).await
}

fn fee_quote(
    state: &TxSubmitState,
    profile: Option<String>,
    signed_size: Option<u64>,
) -> Result<FeeQuoteDto> {
    if let Some(name) = &profile {
        if !is_known_profile(name) {
            return Err(Error::TxFormat);
        }
    }
    let gateway = state.gateway(None)?;
    let size = signed_size
        .map(|value| value as usize)
        .unwrap_or(DEFAULT_QUOTE_SIGNED_SIZE)
        .min(handoff::MAX_TX_BYTES);
    let quote = gateway.fee_quote(size).map_err(gateway_error)?;
    let absolute_max = support::chain_profile(
        profile
            .as_deref()
            .unwrap_or(super::tx::profile::PROFILE_HAC_V1),
    )?
    .max_fee
    .to_zhu_u128_exact()
    .map(|zhu| zhu.to_string())
    .map_err(|_| Error::TxFormat)?;
    Ok(FeeQuoteDto {
        floor_zhu: quote.floor_zhu.map(|zhu| zhu.to_string()),
        suggested_zhu: quote.suggested_zhu.map(|zhu| zhu.to_string()),
        unit: quote.unit,
        applicable_height: quote.applicable_height,
        absolute_max_zhu: absolute_max,
    })
}

// ===========================================================================
// The selected source is the sole provider for wallet network access.
// Source selection requires explicit consent and never falls back.
// ===========================================================================

/// Managed state: the source registry over the app data root.
#[derive(Clone)]
pub(crate) struct SourceRegistryState {
    registry: std::sync::Arc<support::SourceRegistry>,
}

impl SourceRegistryState {
    pub(crate) fn new(root: &std::path::Path) -> Self {
        Self {
            registry: std::sync::Arc::new(support::SourceRegistry::new(root)),
        }
    }

    pub(crate) fn registry(&self) -> &support::SourceRegistry {
        &self.registry
    }
}

/// Install the REAL gateway resolver on the submit state (§7.2 seam). The
/// closure resolves the configured active source through the registry;
/// without a started source every business command keeps answering
/// SourceUnavailable.
pub(crate) fn install_gateway_provider(registry: &SourceRegistryState, tx: &TxSubmitState) {
    // The closure must be 'static: it owns the registry Arc, not a borrow.
    let registry = std::sync::Arc::clone(&registry.registry);
    let resolver: GatewayProvider =
        std::sync::Arc::new(move |source: Option<&str>| registry.gateway_for(source));
    tx.set_gateway_provider(resolver);
}

#[tauri::command]
pub(crate) async fn wallet_source_status(
    window: WebviewWindow,
    registry: State<'_, SourceRegistryState>,
) -> Result<support::SourceStatusReportDto> {
    authorize(&window, "main")?;
    let registry = registry.inner().clone();
    blocking(move || registry.registry().status_report()).await
}

#[tauri::command]
pub(crate) async fn wallet_source_save(
    window: WebviewWindow,
    registry: State<'_, SourceRegistryState>,
    config: support::SourceSaveConfig,
) -> Result<support::SourceStatusReportDto> {
    authorize(&window, "main")?;
    let registry = registry.inner().clone();
    blocking(move || {
        registry.registry().save_confirmed(&config, |url, next| {
            let locale = config.locale.unwrap_or_default();
            let payment = next && super::tx::profile::mainnet_enabled() && url == "http://127.0.0.1:8082";
            let notice = if payment {
                locale.choose(
                    "主网付款候选版。手动查余额或制单会向本机节点发送付款地址，确认付款后发送签名原文。",
                    "Mainnet payment candidate. Manual balance queries and drafts disclose the payer to localhost. Confirming payment sends signed bytes.",
                )
            } else if next {
                locale.choose(
                    "主网只读。核验链 ID 和创世块后，手动查询会发送选中地址。请确认你信任该节点。",
                    "Read-only mainnet. A manual query discloses the selected address after chain ID and genesis checks. Use a trusted endpoint.",
                )
            } else {
                locale.choose(
                    "该节点仅供查询，你主动查询的公开地址会发送给此第三方节点。链身份尚未核实，无法制单、签名或提交。",
                    "This connection is read-only. Public addresses you explicitly query will be sent to this third-party node. Chain identity is unverified. Transaction creation and submission are disabled.",
                )
            };
            let detail = format!("{url}\n\n{notice}");
            let result = rfd::MessageDialog::new()
                .set_level(rfd::MessageLevel::Warning)
                .set_title(locale.choose("确认钱包节点及权限", "Confirm wallet node and permissions"))
                .set_description(detail)
                .set_buttons(rfd::MessageButtons::OkCancel).show();
            if result != rfd::MessageDialogResult::Ok {
                return Err(Error::Cancelled);
            }
            Ok(())
        })
    }).await
}

#[tauri::command]
pub(crate) async fn watch_balance(
    window: WebviewWindow,
    registry: State<'_, SourceRegistryState>,
    watch: State<'_, WatchState>,
    address: String,
    explicit: Option<bool>,
) -> Result<support::BalanceReportDto> {
    authorize(&window, "main")?;
    let address = vault::checked_address(&address)?;
    let observed_account = watch
        .0
        .accounts()?
        .iter()
        .any(|account| account.address == address);
    let registry = registry.inner().clone();
    blocking(move || {
        registry.registry().watch_balance_authorized(
            &address,
            support::unix_now(),
            explicit.unwrap_or(false),
            observed_account,
        )
    })
    .await
}

// ---- T07/T08 command-layer tests --------------------------------------------

#[cfg(test)]
mod tx_submit_tests {
    use super::*;
    use crate::wallet::tx::handoff::Stage;
    use crate::wallet::tx::journal::Journal;
    use crate::wallet::tx::profile::{
        build_hac_v1_unsigned, UnsignedParams, DEVKIT_TEST_CHAIN_ID, DEVKIT_TEST_GENESIS_HASH,
    };
    use base::types::TxSign as _;
    use sys::Account;

    const NOW: u64 = 1_766_300_000;

    fn account(seed: u8) -> Account {
        Account::create_by_secret_key_value([seed; 32]).expect("seed account")
    }

    fn hac_bytes(payer: &Account, recipient: &Account, fee: &str) -> (Vec<u8>, Vec<u8>) {
        let profile = ChainProfile::devkit_test();
        let unsigned = build_hac_v1_unsigned(
            &profile,
            &UnsignedParams {
                payer: field::Address::from(*payer.address()),
                recipient: field::Address::from(*recipient.address()),
                amount: field::Amount::from("1.25").expect("amount"),
                fee: field::Amount::from(fee).expect("fee"),
                timestamp: NOW,
            },
            NOW,
        )
        .expect("unsigned builds");
        let unsigned_tx =
            sdk::decode_transaction(&unsigned, sdk::mainnet_address_policy().context())
                .expect("decodes");
        let signed = sdk::txbuild::encode_transaction(
            &sdk::sign_transaction(
                &unsigned_tx,
                &[payer],
                sdk::mainnet_address_policy().context(),
            )
            .expect("signs"),
        );
        (unsigned, signed)
    }

    fn seed_awaiting_record(
        journal: &Journal,
        id: &str,
        unsigned: &[u8],
        account: &str,
        fee_zhu: u128,
    ) {
        let unsigned_tx =
            sdk::decode_transaction(unsigned, sdk::mainnet_address_policy().context())
                .expect("decodes");
        let record = DraftRecord {
            format_version: 2,
            draft_id: id.to_owned(),
            parent_draft_id: None,
            account: account.to_owned(),
            profile: PROFILE_HAC_V1.to_owned(),
            chain_id: DEVKIT_TEST_CHAIN_ID,
            genesis_hash: hex::encode(DEVKIT_TEST_GENESIS_HASH),
            unsigned_bytes_hex: hex::encode(unsigned),
            review_id_hex: hex::encode(handoff::compute_review_id(
                PROFILE_HAC_V1,
                DEVKIT_TEST_CHAIN_ID,
                &DEVKIT_TEST_GENESIS_HASH,
                unsigned,
            )),
            tx_id: hex::encode(unsigned_tx.id().as_array()),
            tx_hash: hex::encode(unsigned_tx.hash().as_array()),
            amount_zhu: 125_000_000,
            fee_zhu,
            source_id: None,
            balance_height: None,
            created_at: NOW - 60,
            status: TxStatus::Draft,
            history: Vec::new(),
            attempts: Vec::new(),
            signed_bytes: None,
        };
        journal.create(record).unwrap();
        journal
            .transition(
                id,
                TxStatus::AwaitingSignature,
                NOW - 50,
                Evidence::FileExported,
            )
            .unwrap();
    }

    fn shell_bytes(
        tx: &[u8],
        _unsigned_for_review: &[u8],
        draft_id: Option<[u8; 16]>,
        stage: Stage,
    ) -> Vec<u8> {
        let shell = TxShell {
            profile: PROFILE_HAC_V1.to_owned(),
            stage,
            chain_id: DEVKIT_TEST_CHAIN_ID,
            genesis_hash: DEVKIT_TEST_GENESIS_HASH,
            draft_id,
            tx_bytes: tx.to_vec(),
        };
        shell.to_shell_bytes().expect("shell serializes")
    }

    fn parse_returned(bytes: &[u8]) -> ReturnedTx {
        // Mirrors import_returned: tx_bytes come from the PARSED shell (the
        // sole transaction data source), never from the raw document bytes.
        let shell = handoff::parse_shell_bytes(bytes, &is_known_profile).expect("shell parses");
        ReturnedTx {
            tx_bytes: shell.tx_bytes.clone(),
            shell: Some(shell),
        }
    }

    fn returned_raw(bytes: &[u8]) -> ReturnedTx {
        ReturnedTx {
            tx_bytes: bytes.to_vec(),
            shell: None,
        }
    }

    fn match_bytes(
        journal: &Journal,
        bytes: &[u8],
        chosen: Option<[u8; 16]>,
    ) -> Result<ImportDecision> {
        let returned = if bytes.starts_with(b"{") {
            parse_returned(bytes)
        } else {
            returned_raw(bytes)
        };
        match_returned_tx(
            journal,
            &ChainProfile::devkit_test(),
            &returned,
            chosen,
            NOW,
        )
    }

    #[test]
    fn status_labels_and_short_codes_match_the_wallet_ts_contract() {
        assert_eq!(
            status_label(TxStatus::AwaitingSignature),
            "awaitingSignature"
        );
        assert_eq!(status_label(TxStatus::PartiallySigned), "partial");
        assert_eq!(status_label(TxStatus::ReadyToBroadcast), "ready");
        assert_eq!(status_label(TxStatus::Unknown), "unknown");
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let engine = {
            let engine = SubmitEngine::open(dir.path());
            assert!(
                engine.is_err(),
                "journal flock already held by the test journal"
            );
            // Open the engine against a separate dir for the DTO helper.
            let own = tempfile::tempdir().unwrap();
            SubmitEngine::open(own.path()).unwrap()
        };
        let payer = account(11);
        let (unsigned, _signed) = hac_bytes(&payer, &account(12), "0.001");
        seed_awaiting_record(
            &journal,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &unsigned,
            &field::Address::from(*payer.address()).to_readable(),
            100_000,
        );
        let record = journal.get("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        let dto = tx_record_dto(&record, &engine).expect("dto");
        assert_eq!(dto.status, "awaitingSignature");
        assert_eq!(
            dto.recipient,
            field::Address::from(*account(12).address()).to_readable()
        );
        assert_eq!(dto.review_short_code.len(), 12);
        assert_eq!(dto.confirmations, None);
        assert_eq!(dto.included_height, None);
        assert_eq!(dto.last_error, None);
    }

    #[test]
    fn exact_signed_import_advances_awaiting_to_ready() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let payer = account(11);
        let recipient = account(12);
        let (unsigned, signed) = hac_bytes(&payer, &recipient, "0.001");
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        seed_awaiting_record(
            &journal,
            id,
            &unsigned,
            &field::Address::from(*payer.address()).to_readable(),
            100_000,
        );
        let draft_id = [0xaa; 16];
        let shell = shell_bytes(&signed, &unsigned, Some(draft_id), Stage::Signed);
        let decision = match_bytes(&journal, &shell, None).expect("import");
        let ImportDecision::Applied { record, unbound } = decision else {
            panic!("expected Applied, got {decision:?}");
        };
        assert!(!unbound);
        assert_eq!(record.status, TxStatus::ReadyToBroadcast);
        assert!(record.signed_bytes.is_some());
        let last = record.history.last().unwrap();
        assert_eq!(
            (last.from, last.to),
            (TxStatus::AwaitingSignature, TxStatus::ReadyToBroadcast)
        );
        assert_eq!(last.evidence, Evidence::SignatureImported);
        // The stored signed bytes are exactly the returned bytes.
        let slot = record.signed_bytes.unwrap();
        assert_eq!(journal.load_signed(&slot).unwrap(), signed);
    }

    #[test]
    fn repeated_identical_imports_are_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let payer = account(11);
        let (unsigned, signed) = hac_bytes(&payer, &account(12), "0.001");
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        seed_awaiting_record(
            &journal,
            id,
            &unsigned,
            &field::Address::from(*payer.address()).to_readable(),
            100_000,
        );
        let shell = shell_bytes(&signed, &unsigned, Some([0xaa; 16]), Stage::Signed);
        let first = match_bytes(&journal, &shell, None).expect("first");
        assert!(matches!(first, ImportDecision::Applied { .. }));
        let history_len = journal.get(id).unwrap().history.len();

        // Same signed file again: locate, no-op.
        let second = match_bytes(&journal, &shell, None).expect("second");
        assert!(matches!(second, ImportDecision::Idempotent { .. }));
        assert_eq!(journal.get(id).unwrap().history.len(), history_len);

        // The ORIGINAL unsigned file again: locate, no-op, no store.
        let unsigned_shell = shell_bytes(&unsigned, &unsigned, Some([0xaa; 16]), Stage::Unsigned);
        let third = match_bytes(&journal, &unsigned_shell, None).expect("third");
        assert!(matches!(third, ImportDecision::Idempotent { .. }));
        assert_eq!(journal.get(id).unwrap().history.len(), history_len);
    }

    #[test]
    fn draft_id_mismatch_and_unknown_draft_id_are_isolated() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let payer = account(11);
        let (unsigned_a, signed_a) = hac_bytes(&payer, &account(12), "0.001");
        let (unsigned_b, _signed_b) = hac_bytes(&payer, &account(13), "0.001");
        seed_awaiting_record(
            &journal,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &unsigned_a,
            &field::Address::from(*payer.address()).to_readable(),
            100_000,
        );
        seed_awaiting_record(
            &journal,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            &unsigned_b,
            &field::Address::from(*payer.address()).to_readable(),
            100_000,
        );

        // B's draft id carrying A's content: UnsignedMismatch (no automatic record creation).
        let mismatched = shell_bytes(&signed_a, &unsigned_a, Some([0xbb; 16]), Stage::Signed);
        assert!(matches!(
            match_bytes(&journal, &mismatched, None),
            Err(Error::UnsignedMismatch)
        ));
        // Unknown draft id: matched "none", nothing created.
        let unknown = shell_bytes(&signed_a, &unsigned_a, Some([0xee; 16]), Stage::Signed);
        assert!(matches!(
            match_bytes(&journal, &unknown, None),
            Ok(ImportDecision::NotFound)
        ));
        assert_eq!(
            journal
                .list(&crate::wallet::tx::journal::ListFilter::default())
                .unwrap()
                .len(),
            2,
            "no record was created"
        );
    }

    #[test]
    fn tampered_unsigned_bytes_reject() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let payer = account(11);
        let (unsigned, _signed) = hac_bytes(&payer, &account(12), "0.001");
        seed_awaiting_record(
            &journal,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &unsigned,
            &field::Address::from(*payer.address()).to_readable(),
            100_000,
        );
        // A properly signed file for a DIFFERENT recipient: unsigned bytes
        // differ from the journaled draft → UnsignedMismatch.
        let (unsigned_other, signed_other) = hac_bytes(&payer, &account(13), "0.001");
        let shell = shell_bytes(
            &signed_other,
            &unsigned_other,
            Some([0xaa; 16]),
            Stage::Signed,
        );
        assert!(matches!(
            match_bytes(&journal, &shell, None),
            Err(Error::UnsignedMismatch)
        ));
        assert!(journal
            .get("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .unwrap()
            .signed_bytes
            .is_none());
    }

    #[test]
    fn fee_changed_file_rejects() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let payer = account(11);
        let (unsigned, _signed) = hac_bytes(&payer, &account(12), "0.001");
        seed_awaiting_record(
            &journal,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &unsigned,
            &field::Address::from(*payer.address()).to_readable(),
            100_000,
        );
        // Same intent, different fee: different unsigned bytes → rejected.
        let (unsigned_fee, signed_fee) = hac_bytes(&payer, &account(12), "0.002");
        assert_ne!(unsigned, unsigned_fee, "fee is part of the unsigned bytes");
        let shell = shell_bytes(&signed_fee, &unsigned_fee, Some([0xaa; 16]), Stage::Signed);
        assert!(matches!(
            match_bytes(&journal, &shell, None),
            Err(Error::UnsignedMismatch)
        ));
    }

    #[test]
    fn wrong_role_signature_rejects() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let payer = account(11);
        let (unsigned, _signed) = hac_bytes(&payer, &account(12), "0.001");
        seed_awaiting_record(
            &journal,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &unsigned,
            &field::Address::from(*payer.address()).to_readable(),
            100_000,
        );
        // A third party signs S's transaction: valid signature, wrong role.
        let tx = sdk::decode_transaction(&unsigned, sdk::mainnet_address_policy().context())
            .expect("decodes");
        let wrong = sdk::txbuild::encode_transaction(
            &sdk::sign_transaction(
                &tx,
                &[&account(13)],
                sdk::mainnet_address_policy().context(),
            )
            .expect("signs"),
        );
        let shell = shell_bytes(&wrong, &unsigned, Some([0xaa; 16]), Stage::Signed);
        assert!(matches!(
            match_bytes(&journal, &shell, None),
            Err(Error::NonSignerAccount)
        ));
    }

    #[test]
    fn unbound_raw_hex_with_zero_matches_stops() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let payer = account(11);
        let (unsigned, signed) = hac_bytes(&payer, &account(12), "0.001");
        seed_awaiting_record(
            &journal,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &unsigned,
            &field::Address::from(*payer.address()).to_readable(),
            100_000,
        );
        // A raw signed tx with NO matching draft: stop, nothing created.
        let stranger = account(21);
        let (unsigned_stranger, signed_stranger) = hac_bytes(&stranger, &account(22), "0.001");
        let _ = unsigned_stranger;
        let decision = match_bytes(&journal, &signed_stranger, None).expect("no matches");
        assert!(matches!(decision, ImportDecision::NotFound));
        let _ = signed;
    }

    #[test]
    fn unbound_import_with_two_candidates_requires_explicit_selection() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let payer = account(11);
        let (unsigned, signed) = hac_bytes(&payer, &account(12), "0.001");
        for id in [
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ] {
            seed_awaiting_record(
                &journal,
                id,
                &unsigned,
                &field::Address::from(*payer.address()).to_readable(),
                100_000,
            );
        }
        // Unbound signed return: TWO candidates → selection required, no
        // mutation.
        let unbound_shell = shell_bytes(&signed, &unsigned, None, Stage::Signed);
        let decision = match_bytes(&journal, &unbound_shell, None).expect("unbound");
        let ImportDecision::SelectionRequired { candidates } = decision else {
            panic!("expected SelectionRequired, got {decision:?}");
        };
        assert_eq!(candidates.len(), 2);
        assert!(candidates
            .iter()
            .all(|record| record.signed_bytes.is_none()));

        // Second call with the user's chosen draft: full re-verification,
        // then success.
        let decision = match_bytes(&journal, &unbound_shell, Some([0xaa; 16])).expect("chosen");
        let ImportDecision::Applied { record, unbound } = decision else {
            panic!("expected Applied, got {decision:?}");
        };
        assert!(unbound, "the applied import was an unbound one");
        assert_eq!(record.draft_id, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(record.status, TxStatus::ReadyToBroadcast);
        // The other candidate is untouched.
        assert!(journal
            .get("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            .unwrap()
            .signed_bytes
            .is_none());
    }

    #[test]
    fn unbound_raw_hex_single_candidate_applies() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let payer = account(11);
        let (unsigned, signed) = hac_bytes(&payer, &account(12), "0.001");
        seed_awaiting_record(
            &journal,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &unsigned,
            &field::Address::from(*payer.address()).to_readable(),
            100_000,
        );
        // Raw signed bytes (no shell at all): single candidate applies.
        let decision = match_bytes(&journal, &signed, None).expect("raw");
        let ImportDecision::Applied { record, unbound } = decision else {
            panic!("expected Applied, got {decision:?}");
        };
        assert!(unbound);
        assert_eq!(record.status, TxStatus::ReadyToBroadcast);
    }

    #[test]
    fn replaced_target_is_isolated_and_never_revived() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let payer = account(11);
        let (unsigned, signed) = hac_bytes(&payer, &account(12), "0.001");
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        seed_awaiting_record(
            &journal,
            id,
            &unsigned,
            &field::Address::from(*payer.address()).to_readable(),
            100_000,
        );
        // Replace the draft with an edited version (§5.2.1).
        let (unsigned_v2, _signed_v2) = hac_bytes(&payer, &account(13), "0.001");
        let replacement = DraftRecord {
            draft_id: "cccccccccccccccccccccccccccccccc".to_owned(),
            account: field::Address::from(*payer.address()).to_readable(),
            unsigned_bytes_hex: hex::encode(&unsigned_v2),
            review_id_hex: hex::encode(handoff::compute_review_id(
                PROFILE_HAC_V1,
                DEVKIT_TEST_CHAIN_ID,
                &DEVKIT_TEST_GENESIS_HASH,
                &unsigned_v2,
            )),
            ..record_template(&payer, &unsigned_v2)
        };
        journal.supersede(id, replacement, NOW - 10).unwrap();
        assert_eq!(journal.get(id).unwrap().status, TxStatus::Replaced);

        // The OLD signed file returned: bound to the replaced id → isolated.
        let shell = shell_bytes(&signed, &unsigned, Some([0xaa; 16]), Stage::Signed);
        assert!(matches!(
            match_bytes(&journal, &shell, None),
            Err(Error::DraftConflict)
        ));
        // Also as an unbound candidate: retired drafts are excluded → the
        // isolated conflict surfaces instead of a silent skip.
        let unbound_shell = shell_bytes(&signed, &unsigned, None, Stage::Signed);
        assert!(matches!(
            match_bytes(&journal, &unbound_shell, None),
            Err(Error::DraftConflict)
        ));
    }

    fn record_template(payer: &Account, unsigned: &[u8]) -> DraftRecord {
        let unsigned_tx =
            sdk::decode_transaction(unsigned, sdk::mainnet_address_policy().context())
                .expect("decodes");
        DraftRecord {
            format_version: 2,
            draft_id: String::new(),
            parent_draft_id: None,
            account: field::Address::from(*payer.address()).to_readable(),
            profile: PROFILE_HAC_V1.to_owned(),
            chain_id: DEVKIT_TEST_CHAIN_ID,
            genesis_hash: hex::encode(DEVKIT_TEST_GENESIS_HASH),
            unsigned_bytes_hex: hex::encode(unsigned),
            review_id_hex: hex::encode(handoff::compute_review_id(
                PROFILE_HAC_V1,
                DEVKIT_TEST_CHAIN_ID,
                &DEVKIT_TEST_GENESIS_HASH,
                unsigned,
            )),
            tx_id: hex::encode(unsigned_tx.id().as_array()),
            tx_hash: hex::encode(unsigned_tx.hash().as_array()),
            amount_zhu: 125_000_000,
            fee_zhu: 100_000,
            source_id: None,
            balance_height: None,
            created_at: NOW - 60,
            status: TxStatus::Draft,
            history: Vec::new(),
            attempts: Vec::new(),
            signed_bytes: None,
        }
    }

    #[test]
    fn shell_metadata_contradicting_the_local_config_is_a_hard_reject() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let payer = account(11);
        let (unsigned, signed) = hac_bytes(&payer, &account(12), "0.001");
        seed_awaiting_record(
            &journal,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &unsigned,
            &field::Address::from(*payer.address()).to_readable(),
            100_000,
        );
        // A shell claiming a DIFFERENT chain id: hard ChainMismatch, no
        // stripped-shell retry against the local record.
        let shell = TxShell {
            profile: PROFILE_HAC_V1.to_owned(),
            stage: Stage::Signed,
            chain_id: 999,
            genesis_hash: DEVKIT_TEST_GENESIS_HASH,
            draft_id: Some([0xaa; 16]),
            tx_bytes: signed.clone(),
        };
        // Feed a locally re-rendered document whose chain_id disagrees
        // with the local configuration: the import is a hard rejection
        // and nothing is mutated.
        let doc = String::from_utf8(shell.to_shell_bytes().unwrap()).unwrap();
        let hacked = doc
            .replace(
                &format!(r#""chain_id":"{DEVKIT_TEST_CHAIN_ID}""#),
                r#""chain_id":"999""#,
            )
            .into_bytes();
        assert!(matches!(
            match_bytes(&journal, &hacked, None),
            Err(Error::TxFormat) | Err(Error::ChainMismatch)
        ));
        assert!(journal
            .get("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .unwrap()
            .signed_bytes
            .is_none());
    }

    #[test]
    fn chosen_id_contradicting_a_bound_shell_is_a_handoff_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let payer = account(11);
        let (unsigned, signed) = hac_bytes(&payer, &account(12), "0.001");
        for id in [
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ] {
            seed_awaiting_record(
                &journal,
                id,
                &unsigned,
                &field::Address::from(*payer.address()).to_readable(),
                100_000,
            );
        }
        let shell = shell_bytes(&signed, &unsigned, Some([0xbb; 16]), Stage::Signed);
        assert!(matches!(
            match_bytes(&journal, &shell, Some([0xaa; 16])),
            Err(Error::HandoffConflict)
        ));
    }

    #[test]
    fn default_gateway_provider_is_unavailable_and_never_falls_back() {
        let state = TxSubmitState::new(std::env::temp_dir().join("c2-nonexistent"));
        assert!(matches!(state.gateway(None), Err(Error::SourceUnavailable)));
        assert!(matches!(
            state.gateway(Some("sample-local")),
            Err(Error::SourceUnavailable)
        ));
    }

    #[test]
    fn map_policy_covers_the_review_error_families() {
        use crate::wallet::tx::profile::PolicyError;
        assert_eq!(map_policy(PolicyError::ChainMismatch), Error::ChainMismatch);
        assert_eq!(
            map_policy(PolicyError::UnsignedMismatch("x".into())),
            Error::UnsignedMismatch
        );
        assert_eq!(
            map_policy(PolicyError::UnknownSigner("x".into())),
            Error::NonSignerAccount
        );
        assert_eq!(
            map_policy(PolicyError::DuplicateSignature),
            Error::DuplicateSignature
        );
        assert_eq!(
            map_policy(PolicyError::TxFormat("x".into())),
            Error::TxFormat
        );
        assert_eq!(map_policy(PolicyError::TimeFuture), Error::TxExpired);
    }
}
