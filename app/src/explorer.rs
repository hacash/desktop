mod backend;
mod external;
mod settings;

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use explorernext::{EmbeddedExplorer, ExplorerApi, ExplorerConfig, Host, IndexAccess};
mod service;
use serde::Serialize;
use service::{HistoryProfile, MainnetService, ScanPhase, ServiceConfig};
use tauri::async_runtime;
use tauri::webview::{NewWindowResponse, PageLoadEvent};
use tauri::{
    AppHandle, Manager, State, Url, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent,
};

use external::ExternalMonitor;
use settings::{ExplorerMode, ExplorerSettings, IndexLease};

use crate::locale::{self, Locale, Message};

const SEARCH_SCRIPT: &str = r#"
(() => {
    if (location.pathname !== '/') return;
    const url = new URL(location.href);
    const query = url.searchParams.get('desktop_search');
    if (!query || typeof doHeaderSearch !== 'function') return;
    url.searchParams.delete('desktop_search');
    history.replaceState(null, '', url);
    window.open = target => {
        const destination = new URL(target, location.href);
        if (destination.origin === location.origin && destination.protocol === location.protocol) {
            location.assign(destination);
        }
        return null;
    };
    doHeaderSearch(query);
})();
"#;

pub(crate) struct ExplorerState {
    root: PathBuf,
    operation: tokio::sync::Mutex<()>,
    current: Mutex<Controller>,
}

struct Controller {
    locale: Locale,
    settings: ExplorerSettings,
    session: Option<Session>,
    phase: Option<&'static str>,
    error: Option<Message>,
    next_label: u64,
    exiting: bool,
}

struct PreparedSession {
    host: Host,
    external: Option<ExternalMonitor>,
}

struct Session {
    height_at_start: u64,
    server: EmbeddedExplorer,
    index: IndexRuntime,
    label: Option<String>,
}

enum IndexRuntime {
    None,
    Local {
        service: MainnetService,
        lease: IndexLease,
        path: PathBuf,
    },
    External {
        monitor: ExternalMonitor,
        url: String,
    },
}

#[derive(Serialize)]
pub(crate) struct ExplorerView {
    mode: ExplorerMode,
    phase: &'static str,
    running: bool,
    origin: Option<String>,
    index_origin: Option<String>,
    first_height: Option<u64>,
    checkpoint_height: Option<u64>,
    checkpoint_hash: Option<String>,
    height_at_start: Option<u64>,
    target_height: Option<u64>,
    data_dir: Option<PathBuf>,
    database_path: Option<PathBuf>,
    ranking_height: Option<u64>,
    ranking_state: Option<&'static str>,
    coverage_state: Option<String>,
    identity: &'static str,
    error: Option<String>,
    ranking_error: Option<String>,
    message: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct SettingsView {
    draft: ExplorerSettings,
    status: ExplorerView,
}

impl ExplorerState {
    pub(crate) fn new(root: PathBuf, locale: Locale) -> Self {
        let loaded = ExplorerSettings::load(&root);
        let error = loaded.as_ref().err().cloned();
        Self {
            root,
            operation: tokio::sync::Mutex::new(()),
            current: Mutex::new(Controller {
                locale,
                settings: loaded.unwrap_or_default(),
                session: None,
                phase: None,
                error,
                next_label: 0,
                exiting: false,
            }),
        }
    }

    pub(crate) fn locale(&self) -> Locale {
        self.current.lock().expect("explorer state").locale
    }

    fn text(&self, message: Message) -> String {
        message.text(self.locale())
    }

    fn status(&self) -> ExplorerView {
        self.current
            .lock()
            .expect("explorer state")
            .status(&self.root)
    }

    async fn enter(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, Message> {
        let operation = self.operation.lock().await;
        if self.current.lock().expect("explorer state").exiting {
            return Err(Message::new(
                "Desktop 正在退出。",
                "Desktop is shutting down.",
            ));
        }
        Ok(operation)
    }

    fn set_phase(&self, phase: &'static str) {
        let mut state = self.current.lock().expect("explorer state");
        state.phase = Some(phase);
        state.error = None;
    }

    fn finish(&self, result: Result<(), Message>) -> Result<ExplorerView, Message> {
        let mut state = self.current.lock().expect("explorer state");
        state.phase = None;
        state.error = result.as_ref().err().cloned();
        result.map(|()| state.status(&self.root))
    }

    async fn start(&self) -> Result<(), Message> {
        let settings = {
            let state = self.current.lock().expect("explorer state");
            if state.session.is_some() {
                return Ok(());
            }
            state.settings.clone()
        };
        self.set_phase(starting_phase(settings.mode));
        let session = Session::start(&self.root, &settings).await?;
        self.current.lock().expect("explorer state").session = Some(session);
        Ok(())
    }

    async fn stop(&self, app: &AppHandle) -> Result<Option<Url>, Message> {
        let session = self.current.lock().expect("explorer state").session.take();
        let Some(session) = session else {
            return Ok(None);
        };
        let previous = session
            .label
            .as_ref()
            .and_then(|label| app.get_webview_window(label))
            .and_then(|view| {
                let url = view.url().ok();
                let _ = view.destroy();
                url
            });
        session.shutdown().await?;
        Ok(previous)
    }

    async fn replace(
        &self,
        app: &AppHandle,
        settings: ExplorerSettings,
    ) -> Result<Option<Message>, Message> {
        let (old, running) = {
            let state = self.current.lock().expect("explorer state");
            (state.settings.clone(), state.session.is_some())
        };
        if !running || settings == old {
            self.persist(settings.clone()).await?;
            self.current.lock().expect("explorer state").settings = settings;
            return Ok(None);
        }
        self.set_phase(starting_phase(settings.mode));
        let prepared = Session::prepare(&settings).await?;
        self.set_phase("stopping");
        let previous = self.stop(app).await?;
        self.set_phase(starting_phase(settings.mode));
        let result = self.swap(settings, prepared).await;
        if let Err(error) = result {
            if let Err(restart_error) = self.start().await {
                return Err(error.append(Message::caused_by(
                    "原配置恢复失败",
                    "Could not restore the previous configuration",
                    restart_error,
                )));
            }
            if let Some(reopen) =
                previous.and_then(|url| self.open_window(app, None, Some(url)).err())
            {
                return Err(error.append(Message::caused_by(
                    "原浏览器窗口未能重新打开",
                    "Could not reopen the previous Explorer window",
                    reopen,
                )));
            }
            return Err(error);
        }
        Ok(previous
            .and_then(|url| self.open_window(app, None, Some(url)).err())
            .map(|error| {
                Message::caused_by(
                    "配置已保存，浏览器窗口未能重新打开",
                    "Settings saved, but the Explorer window could not reopen",
                    error,
                )
            }))
    }

    async fn swap(
        &self,
        settings: ExplorerSettings,
        prepared: PreparedSession,
    ) -> Result<(), Message> {
        let session = Session::start_prepared(&self.root, &settings, prepared).await?;
        if let Err(error) = self.persist(settings.clone()).await {
            return match session.shutdown().await {
                Ok(()) => Err(error),
                Err(shutdown) => Err(error.append(Message::caused_by(
                    "新会话停止失败",
                    "Could not stop the new Explorer session",
                    shutdown,
                ))),
            };
        }
        let mut state = self.current.lock().expect("explorer state");
        state.settings = settings;
        state.session = Some(session);
        Ok(())
    }

    async fn persist(&self, settings: ExplorerSettings) -> Result<(), Message> {
        let root = self.root.clone();
        async_runtime::spawn_blocking(move || settings.save(&root))
            .await
            .map_err(display)?
    }

    fn sync_explorer_locale(&self, app: &AppHandle, locale: Locale) -> Result<(), Message> {
        let label = self
            .current
            .lock()
            .expect("explorer state")
            .session
            .as_ref()
            .and_then(|session| session.label.clone());
        if let Some(view) = label.and_then(|label| app.get_webview_window(&label)) {
            let mut url = view.url().map_err(display)?;
            set_url_language(&mut url, locale);
            view.set_title(locale.explorer_title()).map_err(display)?;
            view.navigate(url).map_err(display)?;
        }
        Ok(())
    }

    fn open_window(
        &self,
        app: &AppHandle,
        query: Option<&str>,
        previous: Option<Url>,
    ) -> Result<(), Message> {
        let (label, existing, origin, locale) = {
            let mut state = self.current.lock().expect("explorer state");
            let session = state.session.as_ref().ok_or(Message::new(
                "请先启动区块浏览器。",
                "Start Explorer first.",
            ))?;
            let (existing, origin) = (session.label.clone(), session.server.origin());
            state.next_label = state.next_label.wrapping_add(1);
            (
                format!("explorer-{}", state.next_label),
                existing,
                origin,
                state.locale,
            )
        };
        let navigate = query.is_some() || previous.is_some();
        let url = start_url(&origin, query, previous, locale)?;
        if let Some(view) = existing
            .as_ref()
            .and_then(|label| app.get_webview_window(label))
        {
            if navigate {
                view.navigate(url).map_err(display)?;
            }
            view.set_focus().map_err(display)?;
            return Ok(());
        }
        let view = build_window(app, &label, url, locale)?;
        let event_app = app.clone();
        let event_label = label.clone();
        view.on_window_event(move |event| {
            if matches!(event, WindowEvent::Destroyed) {
                if let Some(state) = event_app.try_state::<ExplorerState>() {
                    let mut state = state.current.lock().expect("explorer state");
                    if let Some(session) = state.session.as_mut() {
                        if session.label.as_ref() == Some(&event_label) {
                            session.label = None;
                        }
                    }
                }
            }
        });
        if let Some(session) = self
            .current
            .lock()
            .expect("explorer state")
            .session
            .as_mut()
        {
            session.label = Some(label);
        }
        Ok(())
    }
}

impl Controller {
    fn status(&self, root: &std::path::Path) -> ExplorerView {
        let database_path = self
            .settings
            .local_dir(root)
            .map(|data_dir| data_dir.join("index.sqlite"));
        let mut view = ExplorerView {
            mode: self.settings.mode,
            phase: "stopped",
            running: self.session.is_some(),
            origin: self.session.as_ref().map(|session| session.server.origin()),
            index_origin: None,
            first_height: None,
            checkpoint_height: None,
            checkpoint_hash: None,
            height_at_start: self.session.as_ref().map(|s| s.height_at_start),
            target_height: None,
            data_dir: database_path
                .as_deref()
                .and_then(std::path::Path::parent)
                .map(std::path::Path::to_path_buf),
            database_path,
            ranking_height: None,
            ranking_state: None,
            coverage_state: None,
            identity: "not_applicable",
            error: None,
            ranking_error: None,
            message: None,
        };
        match self.session.as_ref().map(|session| &session.index) {
            Some(IndexRuntime::None) => {
                view.phase = "running";
                view.identity = "verified";
                view.coverage_state = Some("unavailable".into());
                view.message = Some(self.locale.choose("无索引模式仅访问主网及配置的备用合约节点。", "Explorer reads only the mainnet node and the configured backup contract node in this mode.").into());
            }
            Some(IndexRuntime::Local { service, path, .. }) => {
                let snapshot = service.snapshot();
                view.phase = scan_phase(snapshot.phase);
                view.error = snapshot.error.map(|detail| {
                    Message::detail("本地索引运行失败", "Local indexing failed", detail)
                        .text(self.locale)
                });
                view.index_origin = Some(service.query_url());
                view.target_height = snapshot.target.as_ref().map(|point| point.height);
                view.first_height = snapshot
                    .first_height
                    .or_else(|| view.target_height.map(|_| 1));
                let caught_up = snapshot.target.is_some()
                    && snapshot.checkpoint == snapshot.target
                    && view.error.is_none()
                    && snapshot.phase == ScanPhase::CaughtUp;
                view.checkpoint_height = snapshot.checkpoint.as_ref().map(|point| point.height);
                view.checkpoint_hash = snapshot.checkpoint.map(|point| point.hash);
                view.ranking_height = snapshot.ranking.as_ref().map(|r| r.height);
                view.ranking_error = snapshot.ranking_error;
                view.ranking_state = Some(if snapshot.phase == ScanPhase::Ranking {
                    "building"
                } else if view.ranking_height.is_none() {
                    "unavailable"
                } else if view.ranking_height != view.checkpoint_height
                    || view.ranking_error.is_some()
                    || view.error.is_some()
                {
                    "stale"
                } else {
                    "ready"
                });
                view.coverage_state = Some(
                    match (view.first_height, view.checkpoint_height) {
                        (Some(1), Some(_))
                            if self.settings.mode == ExplorerMode::Full && caught_up =>
                        {
                            "complete"
                        }
                        (Some(_), Some(_)) => "partial",
                        _ => "unavailable",
                    }
                    .into(),
                );
                view.identity = if view.target_height.is_some()
                    && view.error.is_none()
                    && matches!(
                        snapshot.phase,
                        ScanPhase::Indexing | ScanPhase::Ranking | ScanPhase::CaughtUp
                    ) {
                    "verified"
                } else {
                    "unverified"
                };
                view.database_path = Some(path.clone());
            }
            Some(IndexRuntime::External { monitor, url }) => {
                let snapshot = monitor.snapshot();
                view.phase = if snapshot.error.is_some() {
                    "error"
                } else {
                    "running"
                };
                view.index_origin = Some(url.clone());
                view.first_height = snapshot.first_height;
                view.checkpoint_height = snapshot.checkpoint_height;
                view.checkpoint_hash = snapshot.checkpoint_hash;
                view.coverage_state = snapshot.coverage_state;
                view.identity = snapshot.identity.as_str();
                view.message = snapshot.message.map(|text| text.text(self.locale));
                view.error = snapshot.error.map(|error| error.text(self.locale));
            }
            None => {}
        }
        if let Some(phase) = self.phase {
            view.phase = phase;
        }
        if let Some(error) = &self.error {
            view.error = Some(error.text(self.locale));
        }
        view
    }
}

fn starting_phase(mode: ExplorerMode) -> &'static str {
    if mode == ExplorerMode::External {
        "connecting"
    } else {
        "starting"
    }
}

fn scan_phase(phase: ScanPhase) -> &'static str {
    match phase {
        ScanPhase::Starting => "starting",
        ScanPhase::Probing => "probing",
        ScanPhase::Verifying => "verifying",
        ScanPhase::Indexing => "indexing",
        ScanPhase::Ranking => "ranking",
        ScanPhase::CaughtUp => "caught_up",
        ScanPhase::Paused => "paused",
        ScanPhase::Error => "error",
    }
}

fn explorer_config(
    settings: &ExplorerSettings,
    index_url: Option<&str>,
    access: Option<Arc<IndexAccess>>,
) -> ExplorerConfig {
    let mut config = ExplorerConfig::desktop();
    config.upstream.next_genesis = Some(crate::next_read::genesis_hex().into());
    config
        .upstream
        .fullnode_url
        .clone_from(&settings.fullnode_url);
    config
        .upstream
        .contract_node_url
        .clone_from(&settings.contract_node_url);
    config.upstream.hascan_enabled = index_url.is_some();
    config.upstream.hascan_url = index_url.unwrap_or_default().into();
    config.upstream.index_access = access;
    config.upstream.cache.enabled = settings.cache_enabled;
    config
}

fn explorer_host(settings: &ExplorerSettings) -> Result<Host, Message> {
    settings
        .runtime
        .host(|| async_runtime::handle().inner().clone())
        .map_err(display)
}

async fn verify_next(settings: &ExplorerSettings, host: Host) -> Result<u64, Message> {
    let mut config = explorer_config(settings, None, None);
    config.upstream.cache.enabled = false;
    let api = ExplorerApi::new(config.upstream, host).map_err(display)?;
    let tip = api
        .fullnode("latest", serde_json::json!({}))
        .await
        .map_err(display)?;
    tip["height"]
        .as_u64()
        .ok_or(Message::new("无效的链高度", "Invalid chain height"))
}

#[derive(serde::Deserialize)]
pub(crate) struct WalletDetail {
    expected: ExplorerSettings,
    kind: String,
    value: String,
}

impl WalletDetail {
    fn destination(&self, settings: &ExplorerSettings) -> Result<Url, Message> {
        if &self.expected != settings {
            return Err(Message::new(
                "浏览器设置已变化，请重新核对。",
                "Explorer settings changed. Review again.",
            ));
        }
        let v = &self.value;
        let valid = match self.kind.as_str() {
            "address" => {
                v.len() <= 64
                    && field::Address::from_readable(v, sdk::mainnet_address_policy().context())
                        .is_ok_and(|a| a.to_readable() == *v)
            }
            "tx" => v.len() == 64 && v.bytes().all(|c| c.is_ascii_hexdigit()),
            "block" => v.parse::<u64>().is_ok_and(|n| n.to_string() == *v),
            _ => false,
        };
        if !valid {
            return Err(Message::new("无效的链上详情。", "Invalid explorer detail."));
        }
        // Only the validated path is copied to the current embedded origin.
        let mut route = Url::parse("http://127.0.0.1/").map_err(display)?;
        route.set_path(&format!("/{}/{}", self.kind, v));
        Ok(route)
    }
}

impl Session {
    async fn prepare(settings: &ExplorerSettings) -> Result<PreparedSession, Message> {
        let host = explorer_host(settings)?;
        let external = if settings.mode == ExplorerMode::External {
            let mut config =
                explorer_config(settings, settings.external_hascan_url.as_deref(), None);
            config.upstream.cache.enabled = false;
            let api = ExplorerApi::new(config.upstream, host.clone()).map_err(display)?;
            Some(ExternalMonitor::connect(api).await?)
        } else {
            None
        };
        Ok(PreparedSession { host, external })
    }

    async fn start(root: &std::path::Path, settings: &ExplorerSettings) -> Result<Self, Message> {
        let prepared = Self::prepare(settings).await?;
        Self::start_prepared(root, settings, prepared).await
    }

    async fn start_prepared(
        root: &std::path::Path,
        settings: &ExplorerSettings,
        prepared: PreparedSession,
    ) -> Result<Self, Message> {
        let PreparedSession { host, external } = prepared;
        let height_at_start = match verify_next(settings, host.clone()).await {
            Ok(height) => height,
            Err(error) => {
                if let Some(monitor) = external {
                    monitor.disconnect().await;
                }
                return Err(error);
            }
        };
        let index = match settings.mode {
            ExplorerMode::None => IndexRuntime::None,
            ExplorerMode::External => IndexRuntime::External {
                monitor: external.ok_or(Message::new(
                    "外部 Hascan v1 尚未通过连接检查。",
                    "The external Hascan v1 connection has not been checked.",
                ))?,
                url: settings.external_hascan_url.clone().ok_or(Message::new(
                    "请输入外部 Hascan v1 地址。",
                    "Enter the external Hascan v1 URL.",
                ))?,
            },
            ExplorerMode::Light | ExplorerMode::Full => {
                let dir = settings.local_dir(root).expect("local explorer directory");
                let profile = if settings.mode == ExplorerMode::Light {
                    HistoryProfile::Light
                } else {
                    HistoryProfile::Full
                };
                let path = dir.join("index.sqlite");
                let mut config =
                    ServiceConfig::new(settings.fullnode_url.clone(), path.clone(), profile);
                config.light_blocks = settings.light_blocks;
                let runtime = host.runtime().clone();
                let (service, lease) =
                    async_runtime::spawn_blocking(move || -> Result<_, Message> {
                        let lease = IndexLease::acquire(&dir)?;
                        let service = MainnetService::start(config, runtime).map_err(display)?;
                        Ok((service, lease))
                    })
                    .await
                    .map_err(display)??;
                IndexRuntime::Local {
                    service,
                    lease,
                    path,
                }
            }
        };
        let (index_url, access) = match &index {
            IndexRuntime::None => (None, None),
            IndexRuntime::Local { service, .. } => (Some(service.query_url()), None),
            IndexRuntime::External { monitor, url } => {
                (Some(url.clone()), Some(Arc::clone(&monitor.access)))
            }
        };
        let config = explorer_config(settings, index_url.as_deref(), access);
        match EmbeddedExplorer::start_with(config, host).await {
            Ok(server) => Ok(Self {
                height_at_start,
                server,
                index,
                label: None,
            }),
            Err(error) => {
                let _ = index.shutdown().await;
                Err(display(error))
            }
        }
    }

    async fn shutdown(self) -> Result<(), Message> {
        if let IndexRuntime::External { monitor, .. } = self.index {
            monitor.disconnect().await;
            return self.server.shutdown().await.map_err(display);
        }
        let explorer = self.server.shutdown().await.map_err(display);
        let index = self.index.shutdown().await;
        explorer.and(index)
    }
}

impl IndexRuntime {
    async fn shutdown(self) -> Result<(), Message> {
        match self {
            Self::None => Ok(()),
            Self::External { monitor, .. } => {
                monitor.disconnect().await;
                Ok(())
            }
            Self::Local { service, lease, .. } => async_runtime::spawn_blocking(move || {
                let result = service.shutdown().map_err(display);
                drop(lease);
                result
            })
            .await
            .map_err(display)?,
        }
    }
}

fn require_main(window: &WebviewWindow, locale: Locale) -> Result<(), String> {
    (window.label() == "main").then_some(()).ok_or_else(|| {
        locale
            .choose(
                "只能从桌面主窗口更改设置。",
                "Only the main Desktop window can change settings.",
            )
            .into()
    })
}

#[tauri::command]
pub(crate) fn desktop_locale(
    window: WebviewWindow,
    state: State<'_, ExplorerState>,
) -> Result<Locale, String> {
    let locale = state.locale();
    require_main(&window, locale)?;
    Ok(locale)
}

#[tauri::command]
pub(crate) async fn set_desktop_locale(
    window: WebviewWindow,
    state: State<'_, ExplorerState>,
    locale: Locale,
) -> Result<Locale, String> {
    require_main(&window, state.locale())?;
    let _operation = state.enter().await.map_err(|error| state.text(error))?;
    let root = state
        .root
        .parent()
        .expect("application data root")
        .to_path_buf();
    if state.locale() != locale {
        let saved = async_runtime::spawn_blocking(move || locale::save(root, locale)).await;
        let failed = |error: &dyn std::fmt::Display| {
            state.text(Message::detail(
                "保存语言偏好失败",
                "Could not save the language preference",
                error,
            ))
        };
        saved
            .map_err(|error| failed(&error))?
            .map_err(|error| failed(&error))?;
        state.current.lock().expect("explorer state").locale = locale;
    }
    if let Err(error) = window.set_title(locale.desktop_title()) {
        eprintln!("Desktop window title: {error}");
    }
    if let Err(error) = state.sync_explorer_locale(window.app_handle(), locale) {
        state.current.lock().expect("explorer state").error = Some(Message::caused_by(
            "语言已保存，未能刷新区块浏览器",
            "Language saved, but Explorer could not refresh",
            error,
        ));
    }
    Ok(locale)
}

#[tauri::command]
pub(crate) fn explorer_settings(
    window: WebviewWindow,
    state: State<'_, ExplorerState>,
) -> Result<SettingsView, String> {
    require_main(&window, state.locale())?;
    let controller = state.current.lock().expect("explorer state");
    Ok(SettingsView {
        draft: controller.settings.clone(),
        status: controller.status(&state.root),
    })
}

#[tauri::command]
pub(crate) fn explorer_status(
    window: WebviewWindow,
    state: State<'_, ExplorerState>,
) -> Result<ExplorerView, String> {
    require_main(&window, state.locale())?;
    Ok(state.status())
}

#[tauri::command]
pub(crate) async fn save_explorer_settings(
    window: WebviewWindow,
    state: State<'_, ExplorerState>,
    settings: ExplorerSettings,
) -> Result<ExplorerView, String> {
    require_main(&window, state.locale())?;
    let _operation = state.enter().await.map_err(|error| state.text(error))?;
    let settings = settings.normalize().map_err(|error| state.text(error))?;
    match state.replace(window.app_handle(), settings).await {
        Ok(warning) => {
            let mut controller = state.current.lock().expect("explorer state");
            controller.phase = None;
            controller.error = warning;
            Ok(controller.status(&state.root))
        }
        Err(error) => state.finish(Err(error)).map_err(|error| state.text(error)),
    }
}

#[tauri::command]
pub(crate) async fn start_explorer(
    window: WebviewWindow,
    state: State<'_, ExplorerState>,
) -> Result<ExplorerView, String> {
    require_main(&window, state.locale())?;
    let _operation = state.enter().await.map_err(|error| state.text(error))?;
    let result = state.start().await;
    state.finish(result).map_err(|error| state.text(error))
}

#[tauri::command]
pub(crate) async fn stop_explorer(
    window: WebviewWindow,
    state: State<'_, ExplorerState>,
) -> Result<ExplorerView, String> {
    require_main(&window, state.locale())?;
    let _operation = state.enter().await.map_err(|error| state.text(error))?;
    state.set_phase("stopping");
    let result = state.stop(window.app_handle()).await.map(|_| ());
    state.finish(result).map_err(|error| state.text(error))
}

#[tauri::command]
pub(crate) async fn set_index_paused(
    window: WebviewWindow,
    state: State<'_, ExplorerState>,
    paused: bool,
) -> Result<ExplorerView, String> {
    require_main(&window, state.locale())?;
    let _operation = state.enter().await.map_err(|error| state.text(error))?;
    let controller = state.current.lock().expect("explorer state");
    match controller.session.as_ref().map(|session| &session.index) {
        Some(IndexRuntime::Local { service, .. }) => {
            if paused {
                service.pause();
            } else {
                service.resume();
            }
            Ok(controller.status(&state.root))
        }
        _ => Err(controller
            .locale
            .choose(
                "只能暂停或继续正在运行的本地索引。",
                "Pause and resume are available while a local index is running.",
            )
            .into()),
    }
}

#[tauri::command]
pub(crate) async fn launch_embedded_explorer(
    window: WebviewWindow,
    state: State<'_, ExplorerState>,
    query: Option<String>,
    detail: Option<WalletDetail>,
) -> Result<(), String> {
    require_main(&window, state.locale())?;
    if query.as_ref().is_some_and(|query| query.len() > 2048) {
        return Err(state
            .locale()
            .choose("搜索内容过长。", "Search text is too long.")
            .into());
    }
    let _operation = state.enter().await.map_err(|error| state.text(error))?;
    let destination = if let Some(detail) = detail {
        let settings = state
            .current
            .lock()
            .expect("explorer state")
            .settings
            .clone();
        let route = detail.destination(&settings).map_err(|e| state.text(e))?;
        // Recheck even if the embedded server was started earlier.
        let host = explorer_host(&settings).map_err(|e| state.text(e))?;
        verify_next(&settings, host)
            .await
            .map_err(|e| state.text(e))?;
        Some(route)
    } else {
        None
    };
    let result = state.start().await.and_then(|()| {
        let search = if destination.is_none() {
            query.as_deref()
        } else {
            None
        };
        state.open_window(window.app_handle(), search, destination)
    });
    state
        .finish(result)
        .map(|_| ())
        .map_err(|error| state.text(error))
}

pub(crate) async fn shutdown(app: &AppHandle) -> Result<(), String> {
    if let Some(state) = app.try_state::<ExplorerState>() {
        state.current.lock().expect("explorer state").exiting = true;
        let _operation = state.operation.lock().await;
        state.stop(app).await.map_err(|error| state.text(error))?;
    }
    Ok(())
}

fn start_url(
    origin: &str,
    query: Option<&str>,
    previous: Option<Url>,
    locale: Locale,
) -> Result<Url, Message> {
    let mut url = Url::parse(origin).map_err(display)?;
    if let Some(previous) = previous {
        url.set_path(previous.path());
        url.set_query(previous.query());
        url.set_fragment(previous.fragment());
    }
    if let Some(query) = query.map(str::trim).filter(|query| !query.is_empty()) {
        url.query_pairs_mut().append_pair("desktop_search", query);
    }
    set_url_language(&mut url, locale);
    Ok(url)
}

fn set_url_language(url: &mut Url, locale: Locale) {
    let pairs: Vec<_> = url
        .query_pairs()
        .filter(|(name, _)| name != "lang")
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    url.query_pairs_mut()
        .clear()
        .extend_pairs(pairs)
        .append_pair("lang", locale.explorer_tag());
}

fn build_window(
    app: &AppHandle,
    label: &str,
    url: Url,
    locale: Locale,
) -> Result<WebviewWindow, Message> {
    let origin = url.origin();
    let popup_origin = origin.clone();
    let search_origin = origin.clone();
    let popup_app = app.clone();
    let popup_label = label.to_owned();
    WebviewWindowBuilder::new(app, label, WebviewUrl::External(url))
        .title(locale.explorer_title())
        .inner_size(1280.0, 800.0)
        .min_inner_size(750.0, 600.0)
        .on_navigation(move |url| url.origin() == origin)
        .on_page_load(move |view, page| {
            if matches!(page.event(), PageLoadEvent::Finished)
                && page.url().origin() == search_origin
                && page
                    .url()
                    .query_pairs()
                    .any(|(key, _)| key == "desktop_search")
            {
                async_runtime::spawn(async move {
                    let _ = view.eval(SEARCH_SCRIPT);
                });
            }
        })
        .on_new_window(move |url, _| {
            if url.origin() == popup_origin {
                let app = popup_app.clone();
                let label = popup_label.clone();
                async_runtime::spawn(async move {
                    if let Some(view) = app.get_webview_window(&label) {
                        let _ = view.navigate(url);
                    }
                });
            }
            NewWindowResponse::Deny
        })
        .build()
        .map_err(display)
}

fn display(error: impl std::fmt::Display) -> Message {
    Message::detail("区块浏览器操作失败", "Explorer operation failed", error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wallet_link_is_bound_to_settings_and_validated_path() {
        let mut cfg = ExplorerSettings::default();
        let mut detail = WalletDetail {
            expected: cfg.clone(),
            kind: "address".into(),
            value: "15V73LBNdoN5zLPUog2DCKTTjj1pu4CH73".into(),
        };
        assert!(detail
            .destination(&cfg)
            .unwrap()
            .path()
            .starts_with("/address/"));
        detail.kind = "block".into();
        detail.value = "1?address=x".into();
        assert!(detail.destination(&cfg).is_err());
        detail.value = "0".into();
        assert_eq!(detail.destination(&cfg).unwrap().path(), "/block/0");
        cfg.fullnode_url.push_str("/new");
        assert!(detail.destination(&cfg).is_err());
    }

    #[test]
    fn locale_follows_reopened_view_and_preserves_path_parameters_and_fragment() {
        let previous = Url::parse(
            "http://127.0.0.1:12000/address/a%2Fb?theme=1&asset=3&asset=9&lang=zh_CN#history",
        )
        .unwrap();
        let mut reopened = start_url(
            "http://127.0.0.1:12001",
            None,
            Some(previous),
            Locale::English,
        )
        .unwrap();
        assert_eq!(
            reopened.as_str(),
            "http://127.0.0.1:12001/address/a%2Fb?theme=1&asset=3&asset=9&lang=en_US#history"
        );
        set_url_language(&mut reopened, Locale::Chinese);
        assert_eq!(
            reopened.as_str(),
            "http://127.0.0.1:12001/address/a%2Fb?theme=1&asset=3&asset=9&lang=zh_CN#history"
        );
    }

    #[test]
    fn search_uses_selected_locale_with_encoded_query() {
        let url = start_url("http://127.0.0.1:12001", Some("a&b"), None, Locale::English).unwrap();
        assert_eq!(
            url.as_str(),
            "http://127.0.0.1:12001/?desktop_search=a%26b&lang=en_US"
        );
    }
}
