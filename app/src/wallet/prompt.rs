use std::{
    io::{self, IsTerminal as _, Read as _, Write as _},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use eframe::egui;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::{Error, Result};
use crate::locale::Locale;

pub(crate) const ARGUMENT: &str = "--wallet-native-prompt";
const MAX_SECRET: usize = 1024;
const MAX_REQUEST: usize = 192 * 1024;
const TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Clone, Copy, Deserialize, Serialize)]
pub(super) enum Kind {
    Create,
    Unlock,
    Import,
    Restore,
    ConfirmAccount,
    ConfirmRestore,
    ConfirmWatch,
    /// §6.2.3 full-semantics transaction confirmation (T06): the payload
    /// carries the complete payment semantics of the frozen snapshot; the
    /// user must confirm with an explicit click in the native window.
    ConfirmTx,
    ConfirmBroadcast,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
pub(super) enum Source {
    Random,
    PrivateKey,
    Mnemonic,
    Password,
}

impl Kind {
    fn title(self, locale: Locale) -> &'static str {
        match self {
            Self::Create => locale.choose("创建加密钱包", "Create encrypted wallet"),
            Self::Unlock => locale.choose("解锁钱包", "Unlock wallet"),
            Self::Import => locale.choose("输入账户资料", "Enter account material"),
            Self::Restore => locale.choose("验证钱包备份", "Verify wallet backup"),
            Self::ConfirmAccount => locale.choose("确认账户地址", "Confirm account address"),
            Self::ConfirmRestore => locale.choose("确认恢复账户", "Confirm account restoration"),
            Self::ConfirmWatch => locale.choose("确认导入观察账户", "Confirm watch account import"),
            Self::ConfirmTx => locale.choose("确认交易签名", "Confirm transaction signature"),
            Self::ConfirmBroadcast => {
                locale.choose("确认广播交易", "Confirm transaction broadcast")
            }
        }
    }

    fn wants_secret(self) -> bool {
        !matches!(
            self,
            Self::ConfirmAccount
                | Self::ConfirmRestore
                | Self::ConfirmWatch
                | Self::ConfirmTx
                | Self::ConfirmBroadcast
        )
    }
}

/// One reviewed action of the §6.2.3 confirm payload.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ConfirmTxAction {
    ChainAllow {
        chain_id: u32,
    },
    Transfer {
        from: String,
        to: String,
        amount_hac: String,
    },
}

/// Complete payment semantics of the frozen review snapshot (§6.2.3:
/// "show the full payment semantics again, including all recipients, spending per account, actual
/// fee, present and missing signatures, current role and authorization scope"). Built by `tx::signer` from the immutable
/// snapshot; the prompt child renders every LABEL locale-aware via the
/// request's locale field — only data values are pre-rendered.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConfirmTxPayload {
    pub(crate) source_is_file: bool,
    pub(crate) created_locally: bool,
    pub(crate) review_code: String,
    pub(crate) review_id_hex: String,
    pub(crate) tx_hex: String,
    pub(crate) chain_id: String,
    pub(crate) genesis_hex: String,
    pub(crate) timestamp_utc: String,
    pub(crate) timestamp_local: Option<String>,
    pub(crate) clock_skew_seconds: i64,
    pub(crate) payer: String,
    pub(crate) recipient: String,
    pub(crate) fee_payer: String,
    pub(crate) amount_hac: String,
    pub(crate) amount_unit: String,
    pub(crate) fee_hac: String,
    pub(crate) fee_unit: String,
    /// amount + fee in exact decimal HAC (§6.1 P2a total).
    pub(crate) total_hac: String,
    pub(crate) covers_fee: bool,
    pub(crate) authorized_signer: Option<String>,
    pub(crate) broadcast_source: Option<String>,
    pub(crate) high_fee: bool,
    pub(crate) actions: Vec<ConfirmTxAction>,
    pub(crate) signed_done: Vec<String>,
    pub(crate) signed_missing: Vec<String>,
    pub(crate) duplicate_receipt: bool,
    pub(crate) unbound_draft: bool,
    pub(crate) future_dated: bool,
}

impl ConfirmTxPayload {
    pub(crate) fn chain_allow(chain_id: u32) -> ConfirmTxAction {
        ConfirmTxAction::ChainAllow { chain_id }
    }

    pub(crate) fn transfer(from: String, to: String, amount_hac: String) -> ConfirmTxAction {
        ConfirmTxAction::Transfer {
            from,
            to,
            amount_hac,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    locale: Locale,
    kind: Kind,
    addresses: Vec<String>,
    source: Option<Source>,
    phrase_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tx: Option<ConfirmTxPayload>,
}

pub(super) fn request(
    locale: Locale,
    kind: Kind,
    addresses: Vec<String>,
    source: Option<Source>,
    phrase_fallback: bool,
    cancelled: &AtomicBool,
) -> Result<Zeroizing<String>> {
    let request = Request {
        locale,
        kind,
        addresses,
        source,
        phrase_fallback,
        tx: None,
    };
    send(request, cancelled)
}

/// §6.2.3 transaction confirmation: show the native window with the full
/// payment semantics. Returns `Ok(())` only for an explicit in-window
/// confirmation; a cancel, Esc, window close or timeout is
/// [`Error::Cancelled`] / [`Error::ExpiredPreview`] — the caller treats
/// both as "no confirmation, no output".
pub(super) fn request_confirm_tx(
    locale: Locale,
    payload: &ConfirmTxPayload,
    cancelled: &AtomicBool,
) -> Result<()> {
    let signer = payload
        .authorized_signer
        .as_ref()
        .ok_or(Error::NonSignerAccount)?;
    if !payload.signed_missing.contains(signer) || payload.broadcast_source.is_some() {
        return Err(Error::NonSignerAccount);
    }
    let request = Request {
        locale,
        kind: Kind::ConfirmTx,
        addresses: Vec::new(),
        source: None,
        phrase_fallback: false,
        tx: Some(payload.clone()),
    };
    send(request, cancelled).map(|_| ())
}

/// Final native confirmation for the online wallet. The caller supplies
/// the actual reviewed transaction and selected node, never UI text.
pub(super) fn request_confirm_broadcast(
    locale: Locale,
    payload: &ConfirmTxPayload,
    node_source: &str,
    cancelled: &AtomicBool,
) -> Result<()> {
    if !payload.signed_missing.is_empty()
        || payload.signed_done.is_empty()
        || node_source.is_empty()
    {
        return Err(Error::TxFormat);
    }
    let mut payload = payload.clone();
    payload.authorized_signer = None;
    payload.broadcast_source = Some(node_source.to_owned());
    send(
        Request {
            locale,
            kind: Kind::ConfirmBroadcast,
            addresses: Vec::new(),
            source: None,
            phrase_fallback: false,
            tx: Some(payload),
        },
        cancelled,
    )
    .map(|_| ())
}

/// Shared child-process plumbing for both request forms.
fn send(request: Request, cancelled: &AtomicBool) -> Result<Zeroizing<String>> {
    let encoded = serde_json::to_vec(&request).map_err(|_| Error::NativeUnavailable)?;
    if encoded.len() > MAX_REQUEST {
        return Err(Error::NativeUnavailable);
    }
    if cancelled.load(Ordering::Acquire) {
        return Err(Error::ExpiredPreview);
    }
    let mut process = Command::new(std::env::current_exe().map_err(|_| Error::NativeUnavailable)?)
        .arg(ARGUMENT)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::NativeUnavailable)?;
    let deadline = Instant::now() + TIMEOUT;
    let sent = process.stdin.take().is_some_and(|mut input| {
        input
            .write_all(&(encoded.len() as u32).to_be_bytes())
            .and_then(|()| input.write_all(&encoded))
            .is_ok()
    });
    if !sent {
        let _ = process.kill();
        let _ = process.wait();
        return Err(Error::NativeUnavailable);
    }
    let Some(pipe) = process.stdout.take() else {
        let _ = process.kill();
        let _ = process.wait();
        return Err(Error::NativeUnavailable);
    };
    let response = std::thread::spawn(move || {
        let mut bytes = Zeroizing::new(Vec::new());
        pipe.take(MAX_SECRET as u64 + 2)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let status = loop {
        if cancelled.load(Ordering::Acquire) || Instant::now() >= deadline {
            let _ = process.kill();
            let _ = process.wait();
            let _ = response.join();
            return Err(Error::ExpiredPreview);
        }
        match process.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => std::thread::sleep(Duration::from_millis(30)),
            Err(_) => {
                let _ = process.kill();
                let _ = process.wait();
                let _ = response.join();
                return Err(Error::NativeUnavailable);
            }
        }
    };
    let bytes = response
        .join()
        .map_err(|_| Error::NativeUnavailable)?
        .map_err(|_| Error::NativeUnavailable)?;
    if !status.success() {
        return Err(Error::NativeUnavailable);
    }
    if bytes.is_empty() {
        return Err(Error::Cancelled);
    }
    let payload = bytes.strip_prefix(&[1]).ok_or(Error::NativeUnavailable)?;
    if payload.len() > MAX_SECRET || (!request.kind.wants_secret() && !payload.is_empty()) {
        return Err(Error::NativeUnavailable);
    }
    let text = std::str::from_utf8(payload).map_err(|_| Error::NativeUnavailable)?;
    Ok(Zeroizing::new(text.to_owned()))
}

pub(crate) fn child_main() -> Result<()> {
    let input = io::stdin();
    let output = io::stdout();
    if input.is_terminal()
        || output.is_terminal()
        || !private_channels(&input, &output)
        || std::env::args_os().len() != 2
    {
        return Err(Error::NativeUnavailable);
    }
    let mut input = input.lock();
    let mut length = [0; 4];
    input
        .read_exact(&mut length)
        .map_err(|_| Error::NativeUnavailable)?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_REQUEST {
        return Err(Error::NativeUnavailable);
    }
    let mut bytes = vec![0; length];
    input
        .read_exact(&mut bytes)
        .map_err(|_| Error::NativeUnavailable)?;
    let request: Request = serde_json::from_slice(&bytes).map_err(|_| Error::NativeUnavailable)?;
    let title = format!(
        "{} · {}",
        request.locale.choose(
            if matches!(request.kind, Kind::ConfirmBroadcast) {
                "Hacash 观察钱包"
            } else {
                "Hacash 离线钱包"
            },
            if matches!(request.kind, Kind::ConfirmBroadcast) {
                "Hacash Watch Wallet"
            } else {
                "Hacash Offline Wallet"
            },
        ),
        request.kind.title(request.locale)
    );
    let response = Arc::new(Mutex::new(None));
    let response_from_app = Arc::clone(&response);
    let fonts = system_fonts(request.locale)?;
    // The transaction confirmation shows the full §6.1 field set plus the
    // expandable fingerprint view, so it opens with a larger window.
    let viewport = if matches!(request.kind, Kind::ConfirmTx | Kind::ConfirmBroadcast) {
        egui::ViewportBuilder::default()
            .with_inner_size([760.0, 640.0])
            .with_min_inner_size([560.0, 480.0])
    } else {
        egui::ViewportBuilder::default()
            .with_inner_size([620.0, 410.0])
            .with_min_inner_size([440.0, 330.0])
    };
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        &title,
        options,
        Box::new(move |context| {
            context.egui_ctx.set_fonts(fonts);
            Ok(Box::new(Prompt {
                request,
                input: Zeroizing::new(String::with_capacity(MAX_SECRET)),
                repeat: Zeroizing::new(String::with_capacity(MAX_SECRET)),
                started: false,
                invalid: false,
                show_original: false,
                reviewed_fee: false,
                response: response_from_app,
            }))
        }),
    )
    .map_err(|_| Error::NativeUnavailable)?;
    if let Some(text) = response
        .lock()
        .map_err(|_| Error::NativeUnavailable)?
        .take()
    {
        let mut output = output.lock();
        output
            .write_all(&[1])
            .and_then(|()| output.write_all(text.as_bytes()))
            .and_then(|()| output.flush())
            .map_err(|_| Error::NativeUnavailable)?;
    }
    Ok(())
}

#[cfg(unix)]
fn private_channels(input: &io::Stdin, output: &io::Stdout) -> bool {
    unix_pipe(input) && unix_pipe(output)
}

#[cfg(unix)]
fn unix_pipe(file: impl std::os::fd::AsFd) -> bool {
    use rustix::fs::{fstat, FileType};
    fstat(file).is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Fifo)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn private_prompt_requires_pipe_descriptors() {
        let (reader, writer) = std::io::pipe().unwrap();
        let file = tempfile::tempfile().unwrap();
        assert!(unix_pipe(&reader));
        assert!(unix_pipe(&writer));
        assert!(!unix_pipe(&file));
    }

    /// The §6.2.3 payload survives the pipe round trip and a confirm-tx
    /// request carries no address/secret fields.
    #[test]
    fn confirm_tx_payload_round_trips_over_the_request_wire() {
        let payload = ConfirmTxPayload {
            source_is_file: true,
            created_locally: false,
            review_code: "5f3a9c1d2e47".into(),
            review_id_hex: "ab".repeat(32),
            tx_hex: "0202".into(),
            chain_id: "56832".into(),
            genesis_hex: "cd".repeat(32),
            timestamp_utc: "2026-12-21 08:30:00".into(),
            timestamp_local: Some("2026-12-21 16:30:00".into()),
            clock_skew_seconds: -600,
            payer: "1Payer".into(),
            recipient: "1Recipient".into(),
            fee_payer: "1Payer".into(),
            amount_hac: "1.25".into(),
            amount_unit: "125:246".into(),
            fee_hac: "0.001".into(),
            fee_unit: "1:245".into(),
            total_hac: "1.251".into(),
            covers_fee: true,
            authorized_signer: Some("1Payer".into()),
            broadcast_source: None,
            high_fee: false,
            actions: vec![
                ConfirmTxPayload::chain_allow(56832),
                ConfirmTxPayload::transfer("1Payer".into(), "1Recipient".into(), "1.25".into()),
            ],
            signed_done: vec!["1Payer".into()],
            signed_missing: vec![],
            duplicate_receipt: false,
            unbound_draft: false,
            future_dated: true,
        };
        let request = Request {
            locale: Locale::Chinese,
            kind: Kind::ConfirmTx,
            addresses: Vec::new(),
            source: None,
            phrase_fallback: false,
            tx: Some(payload.clone()),
        };
        let encoded = serde_json::to_vec(&request).expect("encode");
        let decoded: Request = serde_json::from_slice(&encoded).expect("decode");
        assert!(matches!(decoded.kind, Kind::ConfirmTx));
        assert!(decoded.addresses.is_empty());
        let restored = decoded.tx.expect("payload kept");
        assert_eq!(restored.review_code, payload.review_code);
        assert_eq!(restored.clock_skew_seconds, payload.clock_skew_seconds);
        assert_eq!(restored.actions.len(), 2);
        assert!(restored.covers_fee);
        assert!(restored.future_dated);
        // Unknown keys stay rejected on the confirm-tx wire too.
        let mut tampered = encoded;
        tampered.truncate(tampered.len() - 1);
        tampered.extend_from_slice(b",\"secret\":1}");
        assert!(serde_json::from_slice::<Request>(&tampered).is_err());
    }
}

#[cfg(windows)]
fn private_channels(input: &io::Stdin, output: &io::Stdout) -> bool {
    use std::os::windows::io::{AsHandle, BorrowedHandle};
    fn inspect(handle: BorrowedHandle<'_>) -> bool {
        handle.try_clone_to_owned().is_ok_and(|owned| {
            // File metadata is available for redirected files and directories.
            // The anonymous pipe supplied by the parent does not have it.
            std::fs::File::from(owned).metadata().is_err()
        })
    }
    inspect(input.as_handle()) && inspect(output.as_handle())
}

#[cfg(not(any(unix, windows)))]
fn private_channels(_: &io::Stdin, _: &io::Stdout) -> bool {
    false
}

struct Prompt {
    request: Request,
    input: Zeroizing<String>,
    repeat: Zeroizing<String>,
    started: bool,
    invalid: bool,
    show_original: bool,
    reviewed_fee: bool,
    response: Arc<Mutex<Option<Zeroizing<String>>>>,
}

impl eframe::App for Prompt {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let locale = self.request.locale;
        let kind = self.request.kind;
        let enter = ui.input(|input| input.key_pressed(egui::Key::Enter));
        let escape = ui.input(|input| input.key_pressed(egui::Key::Escape));
        if matches!(kind, Kind::ConfirmTx | Kind::ConfirmBroadcast) {
            self.confirm_tx_ui(ui, escape);
            return;
        }
        egui::CentralPanel::default().show_inside(ui, |ui| {
            ui.heading(kind.title(locale));
            ui.add_space(12.0);
            if kind.wants_secret() {
                ui.label(match kind {
                    Kind::Create => locale.choose("钱包解锁口令，至少 12 个字符", "Wallet unlock passphrase, at least 12 characters"),
                    Kind::Unlock => locale.choose("钱包解锁口令", "Wallet unlock passphrase"),
                    Kind::Import => locale.choose("64 位十六进制私钥、助记词或旧 MoneyNex 派生口令", "64-character hex private key, mnemonic or legacy MoneyNex password"),
                    Kind::Restore => locale.choose("备份时的钱包解锁口令", "Wallet unlock passphrase used at backup time"),
                    _ => "",
                });
                let input = ui.add(egui::TextEdit::singleline(&mut *self.input).password(true).char_limit(MAX_SECRET).desired_width(540.0));
                if !self.started {
                    input.request_focus();
                    self.started = true;
                }
                if matches!(kind, Kind::Create) {
                    ui.add_space(6.0);
                    ui.label(locale.choose("重输钱包解锁口令", "Repeat the wallet unlock passphrase"));
                    ui.add(egui::TextEdit::singleline(&mut *self.repeat).password(true).char_limit(MAX_SECRET).desired_width(540.0));
                }
            } else {
                ui.label(if matches!(kind, Kind::ConfirmWatch) {
                    locale.choose("请核对全部公开地址。确认后加入本机观察列表。", "Review the full public addresses. Confirm to add them to the local watch list.")
                } else {
                    locale.choose("请核对全部公开地址。确认后写入本机加密钱包。", "Review the full public addresses. Confirm to write to the local encrypted wallet.")
                });
                egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                    for line in &self.request.addresses {
                        ui.monospace(line);
                    }
                });
                if let Some(source) = self.request.source {
                    ui.label(match source {
                        Source::Random => locale.choose("账户来源：系统随机生成", "Source: generated with system randomness"),
                        Source::PrivateKey => locale.choose("账户来源：导入私钥", "Source: imported private key"),
                        Source::Mnemonic => locale.choose("账户来源：导入助记词", "Source: imported mnemonic"),
                        Source::Password => locale.choose("账户来源：旧 MoneyNex 派生口令", "Source: legacy MoneyNex password"),
                    });
                }
                if matches!(self.request.source, Some(Source::Password)) {
                    ui.label(locale.choose("这是旧口令派生的账户。请与已知完整地址核对。", "This account was derived from a legacy password. Check it against the known full address."));
                }
                if self.request.phrase_fallback {
                    ui.label(locale.choose("输入看起来像助记词，但未通过助记词校验，已按旧口令解释。", "The input looked like a mnemonic and failed mnemonic validation. It was interpreted as a legacy password."));
                }
            }
            if self.invalid {
                ui.label(locale.choose("请检查输入长度和两次口令是否相同。", "Check the input length and whether both passphrases match."));
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let cancel = ui.button(locale.choose("取消", "Cancel"));
                if !kind.wants_secret() && !self.started {
                    cancel.request_focus();
                    self.started = true;
                }
                if cancel.clicked() || escape {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    return;
                }
                if ui.button(locale.choose("确认", "Confirm")).clicked() || (enter && kind.wants_secret() && !cancel.has_focus()) {
                    let valid_secret = !kind.wants_secret() || (!self.input.is_empty() && self.input.len() <= MAX_SECRET);
                    let valid_confirmation = !matches!(kind, Kind::Create)
                        || (*self.input == *self.repeat && self.input.chars().count() >= 12 && !self.input.trim().is_empty());
                    if !valid_secret || !valid_confirmation {
                        self.invalid = true;
                        return;
                    }
                    self.repeat.zeroize();
                    if let Ok(mut response) = self.response.lock() {
                        *response = Some(std::mem::take(&mut self.input));
                    }
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
    }
}

impl Prompt {
    /// §6.1/§6.2.3 transaction confirmation view. Field order is fixed by
    /// the plan: source, review short code, time, payer, recipient, fee
    /// payer, authorization scope, actions, signed n/m with names, the
    /// disclaimer; buttons [Cancel][View original and full fingerprint][Confirm and sign]. Default
    /// focus is Cancel; Esc cancels; the confirm action is click-only (no
    /// Enter shortcut); long content scrolls.
    fn confirm_tx_ui(&mut self, ui: &mut egui::Ui, escape: bool) {
        let locale = self.request.locale;
        let Some(tx) = self.request.tx.clone() else {
            // Malformed request: close without a response (= cancel).
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        };
        let broadcasting = matches!(self.request.kind, Kind::ConfirmBroadcast);
        egui::Panel::bottom("confirm_tx_actions").show_inside(ui, |ui| {
            ui.add_space(8.0);
            if tx.high_fee {
                ui.checkbox(
                    &mut self.reviewed_fee,
                    locale.choose(
                        "手续费超过转账金额的 1%，我已再次核对",
                        "The fee exceeds 1% of the transfer. I have checked it again.",
                    ),
                );
            }
            ui.horizontal(|ui| {
                let cancel = ui.button(locale.choose("取消", "Cancel"));
                if !self.started {
                    cancel.request_focus();
                    self.started = true;
                }
                if cancel.clicked() || escape {
                    // No response written => the parent sees a cancel.
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    return;
                }
                let view =
                    locale.choose("查看原文和完整指纹", "View original and full fingerprint");
                let hide =
                    locale.choose("收起原文和完整指纹", "Hide original and full fingerprint");
                if ui
                    .button(if self.show_original { hide } else { view })
                    .clicked()
                {
                    self.show_original = !self.show_original;
                }
                // Confirm sits at the far right and is click-only (§6.2.3).
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let confirm_text = if broadcasting {
                        locale.choose("确认向节点广播", "Confirm broadcast")
                    } else {
                        locale.choose("确认并签名", "Confirm and sign")
                    };
                    let confirm = ui.add_enabled(
                        !tx.high_fee || self.reviewed_fee,
                        egui::Button::new(confirm_text),
                    );
                    if confirm.clicked() {
                        if let Ok(mut response) = self.response.lock() {
                            *response = Some(Zeroizing::new(String::new()));
                        }
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
            ui.add_space(8.0);
        });
        egui::CentralPanel::default().show_inside(ui, |ui| {
            ui.heading(self.request.kind.title(locale));
            ui.add_space(6.0);
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                let source = if tx.created_locally {
                    locale.choose("本机手工制单", "Locally drafted transaction")
                } else if tx.source_is_file {
                    locale.choose("交易文件", "Transaction file")
                } else {
                    locale.choose("裸交易", "Raw transaction")
                };
                let chain_line = format!(
                    "{} · {} {}",
                    tx.chain_id,
                    locale.choose("本机创世哈希", "local genesis"),
                    tx.genesis_hex
                );
                ui.label(format!(
                    "{}: {} · {}: {} · {}: {}",
                    locale.choose("来源", "Source"),
                    source,
                    locale.choose("核对码", "Review code"),
                    tx.review_code,
                    locale.choose("链", "Chain"),
                    chain_line
                ));
                if let Some(node) = &tx.broadcast_source {
                    ui.label(format!("{}: {}", locale.choose("将接收交易的节点", "Destination node"), node));
                    ui.label(locale.choose("确认后将向该节点发送已签交易，对方收到原文即可提交。", "Confirmation sends the signed transaction to this node, which can submit it."));
                }
                let mut time = format!(
                    "{}: UTC {}",
                    locale.choose("交易时间", "Transaction time"),
                    tx.timestamp_utc
                );
                if let Some(local) = &tx.timestamp_local {
                    time.push_str(&format!(" · {} {}", locale.choose("本地", "local"), local));
                }
                ui.label(time);
                ui.label(format!(
                    "{}: {}{:+}{}",
                    locale.choose("与本机检查时钟相差", "Against this machine's check-time clock"),
                    "",
                    tx.clock_skew_seconds,
                    locale.choose(" 秒", " s")
                ));
                ui.add_space(4.0);
                egui::Grid::new("confirm_tx_fields")
                    .num_columns(2)
                    .spacing([12.0, 5.0])
                    .show(ui, |ui| {
                        field(
                            ui,
                            locale.choose("资产来源", "Payer"),
                            &tx.payer,
                            &format!(
                                "{} {} HAC（{}）",
                                locale.choose("转出", "sends"),
                                tx.amount_hac,
                                tx.amount_unit
                            ),
                        );
                        field(
                            ui,
                            locale.choose("收款方", "Recipient"),
                            &tx.recipient,
                            &format!(
                                "{} {} HAC",
                                locale.choose("收到", "receives"),
                                tx.amount_hac
                            ),
                        );
                        field(
                            ui,
                            locale.choose("手续费方", "Fee payer"),
                            &tx.fee_payer,
                            &format!(
                                "{} {} HAC（{}）",
                                locale.choose("支付", "pays"),
                                tx.fee_hac,
                                tx.fee_unit
                            ),
                        );
                        ui.label(locale.choose("本次授权", "This authorization"));
                        ui.vertical(|ui| {
                            if broadcasting {
                                ui.label(locale.choose("仅授权广播本笔已签交易。", "Authorize the broadcast of this signed transaction."));
                            } else if let Some(signer) = &tx.authorized_signer {
                                ui.label(signer);
                                if signer == &tx.payer {
                                    ui.label(format!("{} {} HAC", locale.choose("转出", "Sends"), tx.amount_hac));
                                }
                                if signer == &tx.fee_payer && tx.covers_fee {
                                    ui.label(format!("{} {} HAC", locale.choose("支付手续费", "Pays fee"), tx.fee_hac));
                                    ui.label(locale.choose("本次签名包含手续费。", "This signature covers the fee."));
                                } else {
                                    ui.label(locale.choose("该签名不绑定手续费金额。", "This signature does not bind the fee amount."));
                                }
                            }
                            ui.label(format!(
                                "{}: {} + {} = {} HAC",
                                locale.choose("全交易支出", "Transaction total"),
                                tx.amount_hac,
                                tx.fee_hac,
                                tx.total_hac
                            ));
                        });
                        ui.end_row();
                        ui.label(locale.choose("动作", "Actions"));
                        ui.vertical(|ui| {
                            for (index, action) in tx.actions.iter().enumerate() {
                                let line = match action {
                                    ConfirmTxAction::ChainAllow { chain_id } => format!(
                                        "{}. {} {}",
                                        index + 1,
                                        locale.choose("仅允许链", "Allow chain only"),
                                        chain_id
                                    ),
                                    ConfirmTxAction::Transfer { from, to, amount_hac } => {
                                        format!(
                                            "{}. {} → {} {} {} HAC",
                                            index + 1,
                                            from,
                                            to,
                                            locale.choose("转出", "sends"),
                                            amount_hac
                                        )
                                    }
                                };
                                ui.label(line);
                            }
                        });
                        ui.end_row();
                        let total = tx.signed_done.len() + tx.signed_missing.len();
                        ui.label(locale.choose("已签", "Signed"));
                        ui.vertical(|ui| {
                            ui.label(format!(
                                "{} {}/{}",
                                locale.choose("已签", "Signed"),
                                tx.signed_done.len(),
                                total
                            ));
                            for who in &tx.signed_done {
                                ui.label(format!(
                                    "{} {}",
                                    who,
                                    locale.choose("已验证", "verified")
                                ));
                            }
                            for who in &tx.signed_missing {
                                ui.label(format!("{} {}", who, locale.choose("待签", "to sign")));
                            }
                        });
                        ui.end_row();
                    });
                if tx.duplicate_receipt {
                    ui.add_space(4.0);
                    ui.label(locale.choose(
                        "提示：本机收据显示此前已签署过同指纹交易，请先核实是否已导出。",
                        "Note: a local receipt shows this exact fingerprint was signed before. Check whether it was already exported.",
                    ));
                }
                if tx.unbound_draft {
                    ui.add_space(4.0);
                    ui.label(locale.choose(
                        "提示：未绑定草稿（draft_id 为 null）。",
                        "Note: unbound draft (draft_id is null).",
                    ));
                }
                if tx.future_dated {
                    ui.add_space(4.0);
                    ui.label(locale.choose(
                        "提示：交易时间晚于本机时钟，请核对双方时钟。",
                        "Note: the transaction time is ahead of this machine's clock. Check both clocks.",
                    ));
                }
                ui.add_space(6.0);
                if broadcasting {
                    ui.label(locale.choose(
                        "节点接纳与链上确认需另行核实。",
                        "Node acceptance and chain confirmation must be checked separately.",
                    ));
                } else {
                    ui.label(locale.choose(
                        "无法离线核实余额、当前费率、收款方身份和节点是否接纳。",
                        "Balances, current fee levels, the recipient identity, and node acceptance cannot be verified offline.",
                    ));
                }
                if self.show_original {
                    ui.add_space(6.0);
                    ui.separator();
                    ui.label(locale.choose("完整核对指纹", "Full review fingerprint"));
                    egui::ScrollArea::vertical().max_height(120.0).show(ui, |ui| {
                        ui.monospace(&tx.review_id_hex);
                    });
                    ui.label(locale.choose("交易原文（hex）", "Transaction original (hex)"));
                    egui::ScrollArea::vertical().max_height(160.0).show(ui, |ui| {
                        // Chunked so the monospace area scrolls instead of
                        // one endless line.
                        for chunk in chunk_lines(&tx.tx_hex, 96) {
                            ui.monospace(chunk);
                        }
                    });
                }
            });
        });
    }
}

/// One §6.1 field row: label plus the full address with its amount text,
/// wrapped so nothing is cut off (§4.3: no ellipsis for key data).
fn field(ui: &mut egui::Ui, label: &'static str, address: &str, amount: &str) {
    ui.label(label);
    ui.vertical(|ui| {
        ui.monospace(address);
        ui.label(amount);
    });
    ui.end_row();
}

fn chunk_lines(text: &str, width: usize) -> Vec<&str> {
    let mut lines = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    while start < bytes.len() {
        let end = (start + width).min(bytes.len());
        lines.push(&text[start..end]);
        start = end;
    }
    lines
}

fn system_fonts(locale: Locale) -> Result<egui::FontDefinitions> {
    let mut fonts = egui::FontDefinitions::default();
    if locale == Locale::English {
        return Ok(fonts);
    }
    let mut fonts_database = fontdb::Database::new();
    fonts_database.load_system_fonts();
    let family = [
        fontdb::Family::Name("Noto Sans CJK SC"),
        fontdb::Family::Name("Microsoft YaHei"),
        fontdb::Family::Name("PingFang SC"),
        fontdb::Family::Name("WenQuanYi Micro Hei"),
    ];
    let candidate = fonts_database
        .query(&fontdb::Query {
            families: &family,
            ..Default::default()
        })
        .ok_or(Error::NativeUnavailable)?;
    let data = fonts_database
        .with_face_data(candidate, |bytes, index| {
            let mut face = egui::FontData::from_owned(bytes.to_vec());
            face.index = index;
            face
        })
        .ok_or(Error::NativeUnavailable)?;
    let name = "system-cjk".to_owned();
    fonts.font_data.insert(name.clone(), Arc::new(data));
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        fonts.families.entry(family).or_default().push(name.clone());
    }
    Ok(fonts)
}
