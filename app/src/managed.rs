//! Only this process's fullnode handle can be stopped. The blocking runtime
//! and all persistence work live on a dedicated thread, including Drop.
use serde::Serialize;
use serde_json::Value;
#[cfg(feature = "embedded-node")]
use std::thread;
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    thread::JoinHandle,
    time::{Duration, Instant},
};
use tauri::State;
pub type NodeState = Arc<Mutex<Managed>>;
#[derive(Default)]
struct Life {
    stop: bool,
    request_stop: Option<Box<dyn Fn() + Send>>,
}
pub struct Managed {
    root: PathBuf,
    dir: PathBuf,
    life: Arc<Mutex<Life>>,
    worker: Option<JoinHandle<Result<(), String>>>,
    error: Option<String>,
    progress: Option<(u64, Instant)>,
    port: u16,
    #[cfg(feature = "embedded-node")]
    online: bool,
    local_peer: bool,
}
#[derive(Serialize, Default)]
pub struct NodeView {
    phase: &'static str,
    embedded: bool,
    network: &'static str,
    local_peer: bool,
    local_peer_locked: bool,
    sync_target: Option<u64>,
    height: Option<String>,
    error: Option<String>,
    directory: PathBuf,
    free_gib: Option<u64>,
    url: String,
    stable: Option<u64>,
    timestamp: Option<u64>,
    tx_count: Option<u64>,
    sync: Option<String>,
    peers: Vec<Peer>,
    stalled: bool,
    tip: Option<String>,
}
#[derive(Serialize, serde::Deserialize)]
struct Peer {
    direction: String,
    group: String,
    connected_seconds: u64,
    idle_seconds: u64,
}
fn query(url: &str, path: &str) -> Option<Value> {
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            // Let the Next read helper inspect retryable HTTP 503 bodies.
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(1)))
            .max_redirects(0)
            .proxy(None)
            .build(),
    );
    let body = crate::next_read::get(|| {
        let mut response = agent.get(format!("{url}/{path}")).call()?;
        let status = response.status().as_u16();
        if !matches!(status, 200 | 503) {
            return Ok::<_, ureq::Error>(Vec::new());
        }
        let bytes = response
            .body_mut()
            .with_config()
            .limit(512 * 1024)
            .read_to_vec()?;
        if status == 503
            && !serde_json::from_slice(&bytes).is_ok_and(|v| crate::next_read::transient(&v))
        {
            return Ok(Vec::new());
        }
        Ok(bytes)
    })
    .ok()?;
    let value: Value = serde_json::from_slice(&body).ok()?;
    (value["ret"] == 0).then_some(value)
}
fn local_peer_locked() -> bool {
    std::env::args_os().any(|arg| arg == "--local-peer")
}

impl Managed {
    pub fn new(root: PathBuf) -> Self {
        let dir = fs::read_to_string(root.join("mainnet-directory"))
            .ok()
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| root.join("mainnet"));
        let local_peer = local_peer_locked()
            || fs::read_to_string(root.join("sync-source")).is_ok_and(|v| v == "localhost");
        Self {
            root,
            dir,
            life: Default::default(),
            worker: None,
            error: None,
            progress: None,
            port: 8082,
            #[cfg(feature = "embedded-node")]
            online: true,
            local_peer,
        }
    }
    #[cfg(feature = "embedded-node")]
    fn select_peer(&mut self, local: bool) -> Result<(), String> {
        self.reap();
        if self.local_peer == local {
            return Ok(());
        }
        if local_peer_locked() || self.worker.is_some() {
            return Err("Sync source is locked".into());
        }
        let mode = if local { "localhost" } else { "network" };
        crate::preferences::write(&self.root, "sync-source", mode.as_bytes())
            .map_err(|e| e.to_string())?;
        self.local_peer = local;
        Ok(())
    }

    #[cfg(feature = "embedded-node")]
    fn start(&mut self) {
        self.reap();
        if self.worker.is_some() {
            return;
        }
        self.error = None;
        self.progress = None;
        self.life = Default::default();
        let life = self.life.clone();
        let dir = self.dir.clone();
        let port = self.port;
        let online = self.online;
        let local_peer = self.local_peer;
        self.worker = Some(thread::spawn(move || {
            fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let lock = fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(dir.join(".desktop.lock"))
                .map_err(|e| e.to_string())?;
            lock.try_lock().map_err(|_| "Mainnet directory locked")?;
            if fs2::available_space(&dir).map_err(|e| e.to_string())? < 1024 * 1024 * 1024 {
                return Err("Less than 1 GiB free".into());
            }
            if life.lock().unwrap().stop {
                return Ok(());
            }
            let mut cfg = desktop::settings(&dir);
            cfg.p2p.enable = online;
            cfg.p2p.listen_port = 0;
            if local_peer {
                cfg.p2p.boot_nodes = vec!["127.0.0.1:3337".into()];
                cfg.p2p.find_nodes = false;
                cfg.p2p.accept_nodes = false;
                cfg.p2p.use_stable_nodes = false;
                cfg.p2p.sync_window = 2;
                cfg.p2p.sync_max_blocks = 2048;
            }
            cfg.server.enable = true;
            cfg.server.listen_port = port;
            let host = fullnode::FullnodeConfig::new(cfg)
                .and_then(|c| {
                    let app = fullnode::tokio_host::app(c.runtime_config())?;
                    c.open(app)
                })
                .map_err(|e| e.msg)?;
            let handle = host.shutdown_handle();
            let running = host.start().map_err(|e| e.msg)?;
            {
                let mut l = life.lock().unwrap();
                if l.stop {
                    handle.request_stop()
                }
                l.request_stop = Some(Box::new(move || handle.request_stop()));
            }
            running.wait().map_err(|e| e.msg)
        }));
    }
    fn stop(&mut self) {
        let mut l = self.life.lock().unwrap();
        l.stop = true;
        if let Some(request_stop) = &l.request_stop {
            request_stop()
        }
    }
    fn reap(&mut self) {
        if self.worker.as_ref().is_some_and(|w| w.is_finished()) {
            let _ = self.shutdown();
        }
    }
    pub fn shutdown(&mut self) -> Result<(), String> {
        self.stop();
        if let Some(w) = self.worker.take() {
            let r = w.join().unwrap_or_else(|_| Err("Node worker panic".into()));
            self.error = r.clone().err();
            return r;
        }
        Ok(())
    }
    fn view(&mut self) -> NodeView {
        self.reap();
        let phase = {
            let l = self.life.lock().unwrap();
            match () {
                _ if self.worker.is_none() => {
                    if self.error.is_some() {
                        "failed"
                    } else {
                        "stopped"
                    }
                }
                _ if l.stop => "stopping",
                _ if l.request_stop.is_none() => "starting",
                _ => "running",
            }
        };
        let mut v = NodeView {
            phase,
            embedded: cfg!(feature = "embedded-node"),
            error: self.error.clone(),
            directory: self.dir.clone(),
            free_gib: fs2::available_space(if self.dir.exists() {
                &self.dir
            } else {
                &self.root
            })
            .ok()
            .map(|n| n >> 30),
            url: format!("http://127.0.0.1:{}", self.port),
            network: "Hacash Mainnet · 0",
            local_peer: self.local_peer,
            local_peer_locked: local_peer_locked(),
            ..Default::default()
        };
        if phase == "running" {
            if let Some(status) = query(&v.url, "status")
                .filter(|s| s["chain_id"] == crate::next_read::MAINNET_CHAIN_ID)
            {
                if let Some(h) = status["height"].as_u64() {
                    v.height = Some(h.to_string());
                    v.sync_target = status["sync_target"].as_u64();
                    v.stable = status["stable_height"].as_u64();
                    v.sync = status["sync"].as_str().map(String::from);
                    if self.progress.is_none_or(|(prev, _)| prev != h) {
                        self.progress = Some((h, Instant::now()))
                    }
                    v.stalled = matches!(v.sync.as_deref(), Some("synchronizing" | "publishing"))
                        && self.progress.unwrap().1.elapsed().as_secs() > 600;
                    if let Some(tip) = query(&v.url, &format!("block?height={h}")) {
                        v.timestamp = tip["timestamp"].as_u64();
                        v.tx_count = tip["tx_count"].as_u64();
                        v.tip = tip["hash"].as_str().map(String::from);
                    }
                }
                if let Some(list) = query(&v.url, "peers") {
                    v.peers = serde_json::from_value(list["list"].clone()).unwrap_or_default();
                }
            } else {
                v.error = Some("Loopback API unavailable".into())
            }
        }
        v
    }
}
impl Drop for Managed {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
async fn change_node(
    state: State<'_, NodeState>,
    action: impl FnOnce(&mut Managed) -> Result<(), String> + Send + 'static,
) -> Result<NodeView, String> {
    let node = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        let mut n = node.lock().map_err(|_| "Node state unavailable")?;
        action(&mut n)?;
        Ok(n.view())
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
pub async fn node_snapshot(node: State<'_, NodeState>) -> Result<NodeView, String> {
    change_node(node, |_| Ok(())).await
}
#[tauri::command]
pub async fn node_start(
    node: State<'_, NodeState>,
    local_peer: Option<bool>,
) -> Result<NodeView, String> {
    #[cfg(not(feature = "embedded-node"))]
    {
        let _ = (node, local_peer);
        Err("This build uses an external node".into())
    }
    #[cfg(feature = "embedded-node")]
    change_node(node, move |n| {
        if let Some(local) = local_peer {
            n.select_peer(local)?;
        }
        n.start();
        Ok(())
    })
    .await
}
#[tauri::command]
pub async fn node_stop(node: State<'_, NodeState>) -> Result<NodeView, String> {
    change_node(node, |n| {
        n.stop();
        Ok(())
    })
    .await
}
#[tauri::command]
pub async fn node_directory(node: State<'_, NodeState>) -> Result<NodeView, String> {
    if !cfg!(feature = "embedded-node") {
        return Err("This build uses an external node".into());
    }
    let path = rfd::AsyncFileDialog::new().pick_folder().await;
    change_node(node, move |n| {
        n.reap();
        if n.worker.is_some() {
            return Err("Stop the node first".into());
        }
        if let Some(folder) = path {
            let dir = folder.path().join("hacash-mainnet");
            fs::create_dir_all(&n.root).map_err(|e| e.to_string())?;
            fs::write(
                n.root.join("mainnet-directory"),
                dir.to_str().ok_or("Invalid path")?,
            )
            .map_err(|e| e.to_string())?;
            n.dir = dir;
            n.error = None;
        }
        Ok(())
    })
    .await
}

#[cfg(all(test, feature = "embedded-node"))]
mod tests {
    use super::*;
    #[test]
    fn peer_preference_is_explicit_and_persistent() {
        let root = tempfile::tempdir().unwrap();
        let new = || Managed::new(root.path().into());
        let mut node = new();
        assert!(!node.local_peer);
        node.select_peer(true).unwrap();
        assert!(new().local_peer);
        node.select_peer(false).unwrap();
        assert!(!new().local_peer);
    }

    #[test]
    fn next_offline_restart_and_queries() {
        let root = tempfile::tempdir().unwrap();
        let mut node = Managed::new(root.path().into());
        node.online = false;
        node.port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        for round in 0..2 {
            node.start();
            let limit = Instant::now() + Duration::from_secs(30);
            let view = loop {
                let v = node.view();
                assert!(v.error.is_none(), "{:?}", v.error);
                if v.phase == "running" {
                    break v;
                }
                assert!(Instant::now() < limit);
                thread::sleep(Duration::from_millis(30));
            };
            assert_eq!(view.height.as_deref(), Some("0"));
            assert_eq!(view.stable, Some(0));
            assert_eq!(view.sync_target, None);
            assert_eq!(view.tx_count, Some(0));
            assert!(node.select_peer(true).is_err());
            assert_eq!(view.tip.as_deref(), Some(crate::next_read::genesis_hex()));
            if round == 0 {
                let mut other = Managed::new(root.path().into());
                other.online = false;
                other.start();
                while other.view().phase == "starting" {
                    assert!(Instant::now() < limit);
                    thread::sleep(Duration::from_millis(25));
                }
                assert_eq!(other.view().phase, "failed");
                assert_eq!(node.view().phase, "running");
            }
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                use serde_json::json;
                let api = explorer::ExplorerApi::new(
                    explorer::ApiConfig {
                        fullnode_url: view.url.clone(),
                        next_genesis: Some(crate::next_read::genesis_hex().into()),
                        hascan_enabled: false,
                        ..Default::default()
                    },
                    explorer_tokio::host(rt.handle().clone()).unwrap(),
                )
                .unwrap();
                let block = api
                    .fullnode("block/intro", json!({"height":0}))
                    .await
                    .unwrap();
                assert_eq!(block["hash"], crate::next_read::genesis_hex());
                assert_eq!(
                    api.fullnode("latest", json!({})).await.unwrap()["height"],
                    0
                );
                let tx = api
                    .fullnode("transaction", json!({"height":0,"tx_index":0}))
                    .await
                    .unwrap();
                assert_eq!(tx["confirmations"], 1);
                assert_eq!(tx["subsequent_blocks"], 0);
                assert_eq!(tx["stable"], true);
                let row = api
                    .fullnode("balance", json!({"address":block["miner"]}))
                    .await
                    .unwrap();
                assert_eq!(row["height"], 0);
                assert!(row["list"][0]["assets"].is_array());
                assert!(api
                    .fullnode("fee/average", json!({"consumption":200}))
                    .await
                    .unwrap()["minimum"]
                    .is_string());
                for (path, p) in [
                    ("block/intro", json!({"height":999})),
                    ("transaction", json!({"hash":"bad"})),
                    ("balance", json!({"address":"bad"})),
                    ("fee/average", json!({"consumption":"bad"})),
                ] {
                    assert!(api.fullnode(path, p).await.is_err(), "{path}");
                }
            });
            node.shutdown().unwrap();
            assert_eq!(node.view().phase, "stopped");
        }
    }
}
