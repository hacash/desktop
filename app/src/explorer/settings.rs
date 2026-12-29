use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::Url;

use crate::locale::Message;

pub(super) const DEFAULT_NODE: &str = "http://127.0.0.1:8082";
pub(super) const DEFAULT_LIGHT_BLOCKS: u64 = 2016;
const SETTINGS_LIMIT: u64 = 64 * 1024;
const SCHEMA_VERSION: u8 = 1;
const MAINNET_URL: Message = Message::new(
    "主网节点须使用不含账号、查询参数或片段的 HTTP 或 HTTPS 地址。",
    "Enter an HTTP or HTTPS mainnet node URL without credentials, query parameters, or a fragment.",
);
const CONTRACT_URL: Message = Message::new(
    "备用合约节点须使用不含账号、查询参数或片段的 HTTP 或 HTTPS 地址。",
    "Enter an HTTP or HTTPS backup contract node URL without credentials, query parameters, or a fragment.",
);
const EXTERNAL_URL: Message = Message::new(
    "外部 Hascan v1 须使用不含账号、查询参数或片段的 HTTP 或 HTTPS 地址。",
    "Enter an HTTP or HTTPS external Hascan v1 URL without credentials, query parameters, or a fragment.",
);

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ExplorerMode {
    #[default]
    None,
    Light,
    Full,
    External,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ExplorerSettings {
    pub mode: ExplorerMode,
    pub runtime: super::backend::ExplorerRuntime,
    pub fullnode_url: String,
    pub contract_node_url: Option<String>,
    pub external_hascan_url: Option<String>,
    pub light_blocks: u64,
    pub cache_enabled: bool,
}

impl Default for ExplorerSettings {
    fn default() -> Self {
        Self {
            mode: ExplorerMode::None,
            runtime: Default::default(),
            fullnode_url: DEFAULT_NODE.to_owned(),
            contract_node_url: None,
            external_hascan_url: None,
            light_blocks: DEFAULT_LIGHT_BLOCKS,
            cache_enabled: false,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SavedSettings {
    version: u8,
    settings: ExplorerSettings,
}

impl ExplorerSettings {
    pub(super) fn normalize(mut self) -> Result<Self, Message> {
        if !(1..=100_000).contains(&self.light_blocks) {
            return Err(Message::new(
                "轻量模式的区块摘要保留数量须介于 1 和 100000。",
                "Light mode must retain between 1 and 100,000 block summaries.",
            ));
        }
        let fullnode = base_url(&self.fullnode_url, MAINNET_URL)?;
        self.fullnode_url = normalized_url(fullnode);
        self.contract_node_url = optional_url(self.contract_node_url, CONTRACT_URL)?;
        self.external_hascan_url = optional_url(self.external_hascan_url, EXTERNAL_URL)?;
        if self.mode == ExplorerMode::External && self.external_hascan_url.is_none() {
            return Err(Message::new(
                "请选择外部服务地址。",
                "Enter the external service URL.",
            ));
        }
        Ok(self)
    }

    pub(super) fn local_dir(&self, root: &Path) -> Option<PathBuf> {
        let (profile, digest) = match self.mode {
            ExplorerMode::Light => (
                "light",
                Sha256::digest(format!("{}\0{}", self.fullnode_url, self.light_blocks)),
            ),
            ExplorerMode::Full => ("full", Sha256::digest(self.fullnode_url.as_bytes())),
            ExplorerMode::None | ExplorerMode::External => return None,
        };
        let identity: String = digest[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Some(
            root.join("index")
                .join("mainnet-v1")
                .join(profile)
                .join(identity),
        )
    }

    pub(super) fn load(root: &Path) -> Result<Self, Message> {
        let file = match File::open(root.join("settings.json")) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => {
                return Err(Message::detail(
                    "读取浏览器配置失败",
                    "Could not read Explorer settings",
                    error,
                ))
            }
        };
        let mut bytes = Vec::new();
        file.take(SETTINGS_LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                Message::detail(
                    "读取浏览器配置失败",
                    "Could not read Explorer settings",
                    error,
                )
            })?;
        if bytes.len() as u64 > SETTINGS_LIMIT {
            return Err(Message::new(
                "浏览器配置文件过大。",
                "The Explorer settings file is too large.",
            ));
        }
        let saved: SavedSettings = serde_json::from_slice(&bytes).map_err(|error| {
            Message::detail("浏览器配置格式无效", "Invalid Explorer settings", error)
        })?;
        if saved.version != SCHEMA_VERSION {
            return Err(Message::new(
                "浏览器配置版本不受支持。",
                "This Explorer settings version is unsupported.",
            ));
        }
        saved.settings.normalize()
    }

    pub(super) fn save(&self, root: &Path) -> Result<(), Message> {
        let contents = serde_json::to_vec_pretty(&SavedSettings {
            version: SCHEMA_VERSION,
            settings: self.clone(),
        })
        .map_err(|error| {
            Message::detail(
                "编码浏览器配置失败",
                "Could not encode Explorer settings",
                error,
            )
        })?;
        crate::preferences::write(root, "settings.json", &contents).map_err(|error| {
            Message::detail(
                "保存浏览器配置失败",
                "Could not save Explorer settings",
                error,
            )
        })
    }
}

fn optional_url(value: Option<String>, invalid: Message) -> Result<Option<String>, Message> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| base_url(value, invalid).map(normalized_url))
        .transpose()
}

fn base_url(value: &str, invalid: Message) -> Result<Url, Message> {
    if value.len() > 2048 {
        return Err(invalid);
    }
    let url = Url::parse(value.trim()).map_err(|_| invalid.clone())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || url.port() == Some(0)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid);
    }
    Ok(url)
}

fn normalized_url(url: Url) -> String {
    url.as_str().trim_end_matches('/').to_owned()
}

/// Held until the worker and its query listener have exited. Keep the lock
/// file after unlocking so a concurrent opener cannot lock a different inode.
pub(super) struct IndexLease {
    _lock: File,
}

impl IndexLease {
    pub(super) fn acquire(dir: &Path) -> Result<Self, Message> {
        fs::create_dir_all(dir).map_err(|error| {
            Message::detail(
                "创建索引目录失败",
                "Could not create the index directory",
                error,
            )
        })?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join(".desktop-index.lock"))
            .map_err(|error| {
                Message::detail("打开索引锁失败", "Could not open the index lock", error)
            })?;
        lock.try_lock().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => Message::new(
                "该索引目录已由另一个 Desktop 进程使用。",
                "Another Desktop process is using this index directory.",
            ),
            std::fs::TryLockError::Error(error) => {
                Message::detail("取得索引锁失败", "Could not acquire the index lock", error)
            }
        })?;
        Ok(Self { _lock: lock })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn new() -> Self {
            let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("hacash-settings-{}-{sequence}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn settings_persist_and_invalid_input_cannot_change_saved_configuration() {
        let root = TestRoot::new();
        let fallback = ExplorerSettings::load(&root.0).unwrap();
        assert_eq!(fallback.mode, ExplorerMode::None);
        assert_eq!(fallback.fullnode_url, DEFAULT_NODE);
        assert!(!fallback.cache_enabled);
        let settings = ExplorerSettings {
            mode: ExplorerMode::External,
            fullnode_url: " https://node.example/api/ ".into(),
            external_hascan_url: Some("https://index.example/legacy-prefix/".into()),
            ..fallback
        }
        .normalize()
        .unwrap();
        settings.save(&root.0).unwrap();
        let invalid = ExplorerSettings {
            fullnode_url: "http://user:secret@localhost".into(),
            ..settings.clone()
        };
        assert!(invalid.normalize().is_err());
        assert_eq!(ExplorerSettings::load(&root.0).unwrap(), settings);
        assert_eq!(settings.fullnode_url, "https://node.example/api");
        assert_eq!(
            settings.external_hascan_url.as_deref(),
            Some("https://index.example/legacy-prefix")
        );
    }

    #[test]
    fn old_settings_default_to_tokio_and_runtime_preserves_index_identity() {
        use super::super::backend::ExplorerRuntime;
        let root = TestRoot::new();
        fs::write(
            root.0.join("settings.json"),
            r#"{"version":1,"settings":{"mode":"light"}}"#,
        )
        .unwrap();
        let mut settings = ExplorerSettings::load(&root.0).unwrap();
        assert_eq!(settings.runtime, ExplorerRuntime::Tokio);
        let path = settings.local_dir(&root.0);
        settings.runtime = ExplorerRuntime::Async;
        settings.save(&root.0).unwrap();
        assert_eq!(ExplorerSettings::load(&root.0).unwrap(), settings);
        assert_eq!(settings.local_dir(&root.0), path);
        assert!(serde_json::from_str::<ExplorerSettings>(r#"{"runtime":"unknown"}"#).is_err());
    }

    #[test]
    fn index_directories_isolate_modes_endpoints_and_light_retention() {
        let root = TestRoot::new();
        let light = ExplorerSettings {
            mode: ExplorerMode::Light,
            ..ExplorerSettings::default()
        };
        let alternate_window = ExplorerSettings {
            light_blocks: 7,
            ..light.clone()
        };
        let alternate_node = ExplorerSettings {
            fullnode_url: "https://node.example".into(),
            ..light.clone()
        };
        let full = ExplorerSettings {
            mode: ExplorerMode::Full,
            ..light.clone()
        };
        assert_ne!(
            light.local_dir(&root.0),
            alternate_window.local_dir(&root.0)
        );
        assert_ne!(light.local_dir(&root.0), alternate_node.local_dir(&root.0));
        assert_ne!(light.local_dir(&root.0), full.local_dir(&root.0));
        let cache = ExplorerSettings {
            cache_enabled: true,
            ..light.clone()
        };
        assert_eq!(light.local_dir(&root.0), cache.local_dir(&root.0));
        assert!(ExplorerSettings::default().local_dir(&root.0).is_none());
    }

    #[test]
    fn index_lease_is_exclusive_until_released() {
        let root = TestRoot::new();
        let lease = IndexLease::acquire(&root.0).unwrap();
        assert!(IndexLease::acquire(&root.0).is_err());
        drop(lease);
        assert!(IndexLease::acquire(&root.0).is_ok());
    }
}
