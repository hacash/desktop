#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

mod managed;
use hacash_mainnet_rpc as next_read;
use managed::{Managed, NodeState};
use tauri::webview::NewWindowResponse;
use tauri::{async_runtime, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent};

mod explorer;
mod locale;
mod preferences;
mod wallet;

use locale::Locale;

static EXIT_PHASE: AtomicU8 = AtomicU8::new(0);

// Only the bundled app may open a separate offline workspace. The caller
// cannot pass paths, payment flags, account data or arbitrary arguments.
#[tauri::command]
fn open_offline_wallet() -> Result<bool, String> {
    use std::process::{Child, Command, Stdio};
    static CHILD: Mutex<Option<Child>> = Mutex::new(None);
    if tauri::is_dev() {
        return Err("embedded_assets_required".into());
    }
    let mut slot = CHILD.lock().map_err(|_| "offline_unavailable")?;
    if let Some(child) = slot.as_mut() {
        if child
            .try_wait()
            .map_err(|_| "offline_unavailable")?
            .is_none()
        {
            return Ok(false);
        }
    }
    let executable = std::env::current_exe().map_err(|_| "offline_unavailable")?;
    *slot = Some(
        Command::new(executable)
            .arg("--offline")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "offline_unavailable")?,
    );
    Ok(true)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "embedded-node")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--check-node")
    {
        let dir = tempfile::tempdir()?;
        if !matches!(
            desktop::settings(dir.path()).storage,
            fullnode::StoragePlan::Persistent {
                backend: fullnode::Backend::Redb,
                sync: false,
                ..
            }
        ) {
            return Err("Expected redb with asynchronous writes".into());
        }
        desktop::launch(dir.path())?;
        desktop::launch(dir.path())?;
        return Ok(());
    }
    if std::env::args_os()
        .nth(1)
        .is_some_and(|flag| flag == wallet::ARGUMENT)
    {
        return wallet::child_main().map_err(Into::into);
    }
    let offline = std::env::args_os().any(|arg| arg == "--offline");
    let check_ui = std::env::args_os().any(|arg| arg == "--check-ui");
    if offline && tauri::is_dev() {
        return Err("--offline requires the desktop build with embedded frontend assets".into());
    }

    let mut builder = tauri::Builder::default();
    if offline {
        builder = builder.invoke_handler(tauri::generate_handler![
            wallet::commands::wallet_status,
            wallet::commands::wallet_set_locale,
            wallet::commands::wallet_lock,
            wallet::commands::wallet_create,
            wallet::commands::wallet_unlock,
            wallet::commands::wallet_preview_generate,
            wallet::commands::wallet_preview_import,
            wallet::commands::wallet_preview_restore,
            wallet::commands::wallet_confirm_preview,
            wallet::commands::wallet_cancel_preview,
            wallet::commands::wallet_rename_account,
            wallet::commands::wallet_add_watch,
            wallet::commands::wallet_remove_watch,
            wallet::commands::wallet_export_backup,
            wallet::commands::wallet_verify_backup,
            wallet::commands::wallet_export_public,
            wallet::commands::wallet_tx_create,
            wallet::commands::wallet_tx_inspect,
            wallet::commands::wallet_tx_append,
            wallet::commands::wallet_tx_export,
            wallet::commands::wallet_tx_cancel,
            wallet::commands::wallet_tx_merge
        ]);
    } else {
        builder = builder.invoke_handler(tauri::generate_handler![
            open_offline_wallet,
            managed::node_snapshot,
            managed::node_directory,
            managed::node_start,
            managed::node_stop,
            explorer::desktop_locale,
            explorer::set_desktop_locale,
            explorer::explorer_settings,
            explorer::explorer_status,
            explorer::save_explorer_settings,
            explorer::start_explorer,
            explorer::stop_explorer,
            explorer::set_index_paused,
            explorer::launch_embedded_explorer,
            wallet::commands::watch_status,
            wallet::commands::watch_add,
            wallet::commands::watch_rename,
            wallet::commands::watch_remove,
            wallet::commands::watch_import_public,
            wallet::commands::watch_export_public,
            wallet::commands::watch_draft_create,
            wallet::commands::wallet_source_status,
            wallet::commands::wallet_source_save,
            wallet::commands::watch_balance,
            wallet::commands::watch_tx_export,
            wallet::commands::watch_tx_list,
            wallet::commands::watch_tx_archive,
            wallet::commands::watch_tx_import,
            wallet::commands::watch_tx_intake,
            wallet::commands::watch_tx_submit,
            wallet::commands::watch_tx_lookup,
            wallet::commands::watch_fee_quote
        ]);
    }
    let app = builder
        .setup(move |app| {
            let root = app.path().app_data_dir()?;
            let locale = locale::load(&root);
            let mut flags = format!(
                "payments={}&fixture={}",
                wallet::tx::profile::mainnet_enabled(),
                wallet::tx::commands_support::SPONSORED,
            );
            if check_ui {
                flags.push_str("&check_ui=1");
            }
            let (label, title, entry) = if offline {
                let wallet =
                    wallet::commands::WalletState::new(root.join("offline-wallet"), locale);
                app.manage(wallet);
                (
                    "offline",
                    locale.offline_title(),
                    format!("index.html?mode=offline&lang={}&{flags}", locale.tag()),
                )
            } else {
                app.manage(Arc::new(Mutex::new(Managed::new(root.clone()))));
                app.manage(explorer::ExplorerState::new(root.join("explorer"), locale));
                app.manage(wallet::commands::WatchState::new(root.join("watch-wallet")));
                app.manage(wallet::commands::TxSubmitState::new(root.clone()));
                // Starting a managed node never selects a wallet source.
                let sources = wallet::commands::SourceRegistryState::new(&root);
                // §7.2 seam: install the real gateway resolver so the submit
                // engine talks to the configured active source; without one
                // it keeps answering SourceUnavailable (no fallback).
                let tx_submit = app
                    .state::<wallet::commands::TxSubmitState>()
                    .inner()
                    .clone();
                wallet::commands::install_gateway_provider(&sources, &tx_submit);
                app.manage(sources);
                (
                    "main",
                    locale.desktop_title(),
                    format!("index.html?{flags}"),
                )
            };
            let dev_url = app
                .config()
                .build
                .dev_url
                .clone()
                .filter(|_| tauri::is_dev());
            let window = WebviewWindowBuilder::new(app, label, WebviewUrl::App(entry.into()))
                .title(title)
                .inner_size(1280.0, 800.0)
                .min_inner_size(750.0, 600.0)
                .on_navigation(move |url| {
                    let local_asset = matches!(
                        (url.scheme(), url.host_str(), url.port()),
                        ("tauri", Some("localhost"), None)
                            | ("http", Some("tauri.localhost"), None)
                    );
                    let local_dev = !offline
                        && dev_url
                            .as_ref()
                            .is_some_and(|dev| url.origin() == dev.origin());
                    local_asset || local_dev
                })
                .on_new_window(|_, _| NewWindowResponse::Deny)
                .on_document_title_changed(move |window, title| {
                    if check_ui && title == format!("hacash-ready-{label}") {
                        // A normal window close must not pass the release check.
                        window.app_handle().exit(42);
                        return;
                    }
                    if offline
                        && [
                            Locale::Chinese.offline_title(),
                            Locale::English.offline_title(),
                        ]
                        .contains(&title.as_str())
                    {
                        let _ = window.set_title(&title);
                    }
                })
                .build()?;
            if offline {
                let wallet = app.state::<wallet::commands::WalletState>().inner().clone();
                let handle = app.handle().clone();
                async_runtime::spawn(async move {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        if handle.get_webview_window("offline").is_none() {
                            wallet.revoke();
                            break;
                        }
                        wallet.expire();
                    }
                });
            } else {
                let handle = app.handle().clone();
                window.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        if EXIT_PHASE.load(Ordering::Acquire) != 2 {
                            api.prevent_close();
                            handle.exit(0);
                        }
                    }
                });
            }
            Ok(())
        })
        .build(tauri::generate_context!())?;
    app.run(move |handle, event| {
        if let RunEvent::ExitRequested { code, api, .. } = event {
            if offline {
                if let Some(wallet) = handle.try_state::<wallet::commands::WalletState>() {
                    wallet.revoke();
                }
                return;
            }
            if EXIT_PHASE.load(Ordering::Acquire) == 2 {
                return;
            }
            api.prevent_exit();
            if EXIT_PHASE
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
            let handle = handle.clone();
            async_runtime::spawn(async move {
                if let Err(error) = explorer::shutdown(&handle).await {
                    eprintln!("Explorer shutdown: {error}");
                }
                let app = handle.clone();
                let join = async_runtime::spawn_blocking(move || {
                    if let Some(node) = app.try_state::<NodeState>() {
                        if let Err(error) = node.lock().expect("desktop node state").shutdown() {
                            eprintln!("Mainnet shutdown: {error}");
                        }
                    }
                    // T03: stop the wallet's embedded devkit node as well.
                    if let Some(sources) = app.try_state::<wallet::commands::SourceRegistryState>()
                    {
                        sources.registry().shutdown();
                    }
                });
                if let Err(error) = join.await {
                    eprintln!("Mainnet shutdown task: {error}");
                }
                EXIT_PHASE.store(2, Ordering::Release);
                handle.exit(code.unwrap_or(0));
            });
        }
    });
    Ok(())
}
