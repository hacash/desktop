//! Hascan V1 over a user-selected Next HTTP source. The node is trusted for
//! consensus. Hascan checks projection, continuity and checkpoint anchors.
#[path = "service_ranking.rs"]
mod ranking;
use hascannext::{
    BlockBatch, BlockHash, BlockSource, Checkpoint, IndexPolicy, Indexer, ScanMode, SourceError,
    Store,
};
use serde_json::Value;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};
type Result<T> = std::result::Result<T, String>;
pub enum HistoryProfile {
    Light,
    Full,
}
pub struct ServiceConfig {
    url: String,
    path: PathBuf,
    profile: HistoryProfile,
    pub light_blocks: u64,
}
impl ServiceConfig {
    pub fn new(url: String, path: PathBuf, profile: HistoryProfile) -> Self {
        Self {
            url,
            path,
            profile,
            light_blocks: 1000,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Default)]
pub enum ScanPhase {
    #[default]
    Starting,
    Probing,
    Verifying,
    Indexing,
    Ranking,
    CaughtUp,
    Paused,
    Error,
}
#[derive(Clone, PartialEq)]
pub struct Point {
    pub height: u64,
    pub hash: String,
}
impl From<Checkpoint> for Point {
    fn from(c: Checkpoint) -> Self {
        Self {
            height: c.height,
            hash: hex::encode(c.hash),
        }
    }
}
#[derive(Default, Clone)]
pub struct Snapshot {
    pub phase: ScanPhase,
    pub error: Option<String>,
    pub target: Option<Point>,
    pub checkpoint: Option<Point>,
    pub ranking: Option<Point>,
    pub ranking_error: Option<String>,
    pub first_height: Option<u64>,
}
#[derive(Default)]
struct Control {
    stop: AtomicBool,
    pause: AtomicBool,
    state: Mutex<Snapshot>,
}
struct Source {
    pending: std::cell::RefCell<std::collections::VecDeque<BlockBatch>>,
    rpc: crate::next_read::Client,
    tip: Checkpoint,
}
fn read_error(e: impl std::fmt::Display) -> SourceError {
    SourceError::Read(e.to_string())
}
impl Source {
    fn bytes(&self, path: &str) -> std::result::Result<Vec<u8>, SourceError> {
        self.rpc.bytes(path).map_err(read_error)
    }
    fn json(&self, path: &str) -> std::result::Result<Value, SourceError> {
        self.rpc.json(path).map_err(read_error)
    }
    fn anchor(&self, h: u64) -> std::result::Result<BlockHash, SourceError> {
        let v = self.json(&format!("/block?height={h}"))?;
        let mut hash = [0; 32];
        hex::decode_to_slice(v["hash"].as_str().unwrap_or_default(), &mut hash)
            .map_err(read_error)?;
        if v["height"] != h || (h == 0 && hash != crate::next_read::GENESIS_HASH) {
            return Err(SourceError::AnchorMismatch(h));
        }
        Ok(hash)
    }
    fn probe(&mut self) -> std::result::Result<(), SourceError> {
        self.pending.get_mut().clear();
        let height = self.rpc.stable_height().map_err(read_error)?;
        self.tip = Checkpoint {
            height,
            hash: self.anchor(height)?,
        };
        Ok(())
    }
}
impl BlockSource for Source {
    fn projection(&self) -> Option<hascannext::Projection> {
        Some(hascannext_projection::PROJECTION)
    }
    fn stable_tip(&self) -> std::result::Result<Checkpoint, SourceError> {
        Ok(self.tip)
    }
    fn hash_at(&self, h: u64) -> std::result::Result<Option<BlockHash>, SourceError> {
        (h <= self.tip.height).then(|| self.anchor(h)).transpose()
    }
    fn block_at(&self, h: u64) -> std::result::Result<Option<BlockBatch>, SourceError> {
        if h > self.tip.height {
            return Ok(None);
        }
        let mut queue = self.pending.borrow_mut();
        if queue.front().is_none_or(|b| b.height != h) {
            let end = self.tip.height.min(h.saturating_add(127));
            let raw=self.bytes(&format!(
                "/block/data?cursor={h}&end_height={end}&limit=128&size=4194304&confirm=true&encoding=raw"
            ))?;
            *queue = hascannext_projection::project_range(&raw, h, end)?;
        }
        Ok(queue.pop_front())
    }
}
pub struct MainnetService {
    url: String,
    control: Arc<Control>,
    worker: Option<thread::JoinHandle<Result<()>>>,
}
impl MainnetService {
    pub fn start(cfg: ServiceConfig, runtime: runtime::Runtime) -> Result<Self> {
        let mut store = Store::open(&cfg.path).map_err(|e| e.to_string())?;
        let router =
            hascannext::server::router(&cfg.path, 3, runtime.clone()).map_err(|e| e.to_string())?;
        let listener = runtime
            .block_on(runtime.bind((std::net::Ipv4Addr::LOCALHOST, 0).into()))
            .map_err(|e| e.to_string())?;
        let url = format!(
            "http://{}",
            listener.local_addr().map_err(|e| e.to_string())?
        );
        let control = Arc::new(Control::default());
        let c = control.clone();
        let worker = thread::spawn(move || {
            let (stop, rx) = futures::channel::oneshot::channel();
            let server = runtime.spawn(hascannext::server::serve_loopback(
                listener,
                router,
                async {
                    let _ = rx.await;
                },
            ));
            let mut source = Source {
                pending: Default::default(),
                rpc: crate::next_read::Client::new(cfg.url),
                tip: Checkpoint {
                    height: 0,
                    hash: [0; 32],
                },
            };
            let policy = IndexPolicy {
                scan: match cfg.profile {
                    HistoryProfile::Light => ScanMode::Recent(cfg.light_blocks),
                    HistoryProfile::Full => ScanMode::All,
                },
                ..Default::default()
            };
            while !c.stop.load(SeqCst) && !server.is_finished() {
                if c.pause.load(SeqCst) {
                    c.state.lock().unwrap().phase = ScanPhase::Paused;
                } else {
                    let mut scan = || -> Result<()> {
                        if c.state.lock().unwrap().target.is_none() {
                            c.state.lock().unwrap().phase = ScanPhase::Probing;
                        }
                        source.probe().map_err(|e| e.to_string())?;
                        let mut indexer = Indexer::new(&source, &mut store, policy.clone());
                        {
                            let mut state = c.state.lock().unwrap();
                            state.phase = ScanPhase::Verifying;
                            state.target = Some(source.tip.into());
                        }
                        let plan = indexer.plan().map_err(|e| e.to_string())?;
                        let report = indexer
                            .run_controlled(|report| {
                                let mut s = c.state.lock().unwrap();
                                s.phase = ScanPhase::Indexing;
                                s.error = None;
                                s.first_height = Some(plan.first_height);
                                s.checkpoint = report.checkpoint.map(Into::into);
                                !c.pause.load(SeqCst) && !c.stop.load(SeqCst)
                            })
                            .map_err(|e| e.to_string())?;
                        let rank_error = if !c.pause.load(SeqCst) && !c.stop.load(SeqCst) {
                            ranking::publish(&mut store, &source, &c).err()
                        } else {
                            None
                        };
                        let mut s = c.state.lock().unwrap();
                        s.error = None;
                        s.ranking_error = rank_error;
                        s.checkpoint = report.checkpoint.map(Into::into);
                        s.phase = if c.pause.load(SeqCst) {
                            ScanPhase::Paused
                        } else {
                            ScanPhase::CaughtUp
                        };
                        Ok(())
                    };
                    if let Err(e) = scan() {
                        let mut s = c.state.lock().unwrap();
                        s.error = Some(e);
                        s.phase = ScanPhase::Error;
                    }
                }
                thread::park_timeout(Duration::from_secs(4));
            }
            let _ = stop.send(());
            runtime
                .block_on(server)
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        });
        Ok(Self {
            url,
            control,
            worker: Some(worker),
        })
    }
    pub fn query_url(&self) -> String {
        self.url.clone()
    }
    pub fn snapshot(&self) -> Snapshot {
        self.control.state.lock().unwrap().clone()
    }
    pub fn pause(&self) {
        self.control.pause.store(true, SeqCst);
        self.worker.as_ref().unwrap().thread().unpark()
    }
    pub fn resume(&self) {
        self.control.pause.store(false, SeqCst);
        self.worker.as_ref().unwrap().thread().unpark()
    }
    pub fn shutdown(mut self) -> Result<()> {
        self.join()
    }
    fn join(&mut self) -> Result<()> {
        self.control.stop.store(true, SeqCst);
        if let Some(w) = self.worker.take() {
            w.thread().unpark();
            w.join().map_err(|_| "index thread failed")??;
        }
        Ok(())
    }
}
impl Drop for MainnetService {
    fn drop(&mut self) {
        let _ = self.join();
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "embedded-node")]
    use super::*;
    #[cfg(feature = "embedded-node")]
    fn wait(s: &MainnetService, want: ScanPhase) {
        let start = std::time::Instant::now();
        loop {
            let snap = s.snapshot();
            assert!(snap.error.is_none(), "{:?}", snap.error);
            if snap.phase == want {
                return;
            }
            assert!(start.elapsed().as_secs() < 20);
            thread::sleep(Duration::from_millis(25))
        }
    }
    #[test]
    fn rejects_truncated_or_out_of_range_blocks() {
        let mut data = hex::decode(
            include_str!("mainnet-1-10.hex")
                .lines()
                .take(2)
                .collect::<String>(),
        )
        .unwrap();
        assert_eq!(
            hascannext_projection::project_range(&data, 1, 2)
                .unwrap()
                .len(),
            2
        );
        assert!(hascannext_projection::project_range(&data, 1, 1).is_err());
        assert!(hascannext_projection::project_range(&data, 2, 3).is_err());
        data.pop();
        assert!(hascannext_projection::project_range(&data, 1, 2).is_err());
    }
    #[test]
    #[cfg(feature = "embedded-node")]
    fn next_v1_profiles_pause_resume_and_external_checkpoint() {
        let mut cfg = fullnode::FullnodeSettings::memory();
        cfg.p2p.enable = false;
        cfg.server.enable = true;
        cfg.server.listen_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let url = format!("http://127.0.0.1:{}", cfg.server.listen_port);
        let host = fullnode::FullnodeConfig::new(cfg)
            .unwrap()
            .open(fullnode::tokio_host::app(&Default::default()).unwrap())
            .unwrap();
        // Public historical mainnet block bodies from replay-data/blk-snap.
        let writer = host.node();
        let node = host.start().unwrap();
        for block in include_str!("mainnet-1-10.hex").lines() {
            writer
                .node
                .submit_block(
                    sys::Bytes::from_vec(hex::decode(block).unwrap()),
                    1800000000,
                )
                .unwrap();
        }
        drop(writer);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        use crate::explorer::backend::ExplorerRuntime;
        for backend in [ExplorerRuntime::Tokio, ExplorerRuntime::Async] {
            let host = backend.host(|| rt.handle().clone()).unwrap();
            for profile in [HistoryProfile::Light, HistoryProfile::Full] {
                let dir = tempfile::tempdir().unwrap();
                let light = matches!(profile, HistoryProfile::Light);
                let config = || {
                    let mut cfg = ServiceConfig::new(
                        url.clone(),
                        dir.path().join("index.sqlite"),
                        if light {
                            HistoryProfile::Light
                        } else {
                            HistoryProfile::Full
                        },
                    );
                    cfg.light_blocks = 2;
                    cfg
                };
                let service = MainnetService::start(config(), host.runtime().clone()).unwrap();
                wait(&service, ScanPhase::CaughtUp);
                let target = service.snapshot().target.unwrap();
                assert!(target.height > 2);
                assert_eq!(
                    service.snapshot().first_height,
                    Some(if light { target.height - 1 } else { 1 })
                );
                assert!(service.snapshot().checkpoint.as_ref() == Some(&target));
                let snapshot = service.snapshot();
                assert!(
                    snapshot.ranking_error.is_none(),
                    "{:?}",
                    snapshot.ranking_error
                );
                assert!(snapshot.ranking.as_ref() == Some(&target));
                service.pause();
                wait(&service, ScanPhase::Paused);
                rt.block_on(async {
                    let api = explorernext::ExplorerApi::new(
                        explorernext::ApiConfig {
                            fullnode_url: url.clone(),
                            next_genesis: Some(crate::next_read::genesis_hex().into()),
                            hascan_url: service.query_url(),
                            ..Default::default()
                        },
                        host.clone(),
                    )
                    .unwrap();
                    let status = api.hascan_status().await.unwrap();
                    assert_eq!(status["version"], 1);
                    assert_eq!(status["checkpoint"]["height"], target.height);
                    assert_eq!(status["checkpoint"]["hash"], target.hash);
                    for coin in ["HAC", "BTC", "HACD"] {
                        let ranks = api
                            .hascan("ranking/top100", serde_json::json!({"coin":coin}))
                            .await
                            .unwrap();
                        assert_eq!(ranks["ranking_hash"], target.hash, "{ranks}");
                        assert_eq!(ranks["ranking_height"], target.height);
                        assert_eq!(ranks["ranking_scope"], "indexed_accounts");
                        if coin == "HAC" {
                            let row = &ranks["list"][0];
                            assert!(row[1].as_f64().unwrap() > 0.);
                            let balance = api
                            .fullnode(
                                "balance",
                                serde_json::json!({"address":row[0],"confirm":true,"unit":"mei"}),
                            )
                            .await
                            .unwrap();
                            assert_eq!(balance["height"], target.height);
                            assert_eq!(balance["hash"], target.hash);
                            assert_eq!(
                                balance["list"][0]["hacash"]
                                    .as_str()
                                    .unwrap()
                                    .parse::<f64>()
                                    .unwrap(),
                                row[1].as_f64().unwrap()
                            );
                        }
                    }
                    let monitor = crate::explorer::ExternalMonitor::connect(api)
                        .await
                        .ok()
                        .unwrap();
                    assert_eq!(monitor.snapshot().identity.as_str(), "verified");
                    monitor.disconnect().await;
                });
                service.resume();
                wait(&service, ScanPhase::CaughtUp);
                service.shutdown().unwrap();
                let reopened = MainnetService::start(config(), host.runtime().clone()).unwrap();
                wait(&reopened, ScanPhase::CaughtUp);
                assert!(reopened.snapshot().checkpoint.as_ref() == Some(&target));
                assert!(reopened.snapshot().ranking.as_ref() == Some(&target));
                reopened.shutdown().unwrap();
            }
        }
        node.shutdown_handle().request_stop();
        node.wait().unwrap();
    }
}
