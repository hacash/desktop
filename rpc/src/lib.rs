//! Read-only queries to a trusted Hacash Next node. Identity checks do not validate consensus.
#![forbid(unsafe_code)]
pub use hacash_params::{GENESIS_HASH, MAINNET_CHAIN_ID};
use serde_json::Value;

pub fn genesis_hex() -> &'static str {
    static HEX: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| hex::encode(GENESIS_HASH));
    &HEX
}

pub struct Client {
    url: String,
    client: ureq::Agent,
    v2: bool,
}
fn read_error(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl Client {
    pub fn new(url: String) -> Self {
        let client = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .timeout_global(Some(Duration::from_secs(8)))
                .max_redirects(0)
                .proxy(None)
                .build(),
        );
        Self {
            url,
            client,
            v2: false,
        }
    }
    /// Check chain and genesis before publishing the stable height to the caller.
    pub fn stable_height(&mut self) -> Result<u64, String> {
        let status = self.json("/status")?;
        let height = stable_height(&status)?;
        self.v2 = supports_v2(&status);
        let genesis = self.json("/block?height=0")?;
        check_genesis(&genesis)?;
        Ok(height)
    }
    pub fn bytes(&self, path: &str) -> Result<Vec<u8>, String> {
        get(|| self.read_once(path))
    }
    fn read_once(&self, path: &str) -> Result<Vec<u8>, String> {
        let mut response = self
            .client
            .get(endpoint(&self.url, path, self.v2))
            .call()
            .map_err(read_error)?;
        let status = response.status().as_u16();
        if !matches!(status, 200 | 503) {
            return Err(read_error("node HTTP response"));
        }
        let bytes = response
            .body_mut()
            .with_config()
            .limit(8 * 1024 * 1024)
            .read_to_vec()
            .map_err(read_error)?;
        if status == 503 {
            let v: Value = serde_json::from_slice(&bytes).map_err(read_error)?;
            if !transient(&v) {
                return Err(read_error("unexpected Next response"));
            }
        }
        Ok(bytes)
    }
    pub fn json(&self, path: &str) -> Result<Value, String> {
        let v: Value = serde_json::from_slice(&self.bytes(path)?).map_err(read_error)?;
        if v["ret"] != 0 {
            return Err(read_error("Next query refused"));
        }
        Ok(v)
    }
}

fn check_genesis(block: &Value) -> Result<(), String> {
    if block["height"] == 0
        && block["hash"]
            .as_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(genesis_hex()))
    {
        Ok(())
    } else {
        Err("wrong genesis".into())
    }
}

#[test]
fn check_mainnet_anchor() {
    use serde_json::json;
    assert!(check_genesis(&json!({"height":0,"hash":genesis_hex().to_uppercase()})).is_ok());
    assert!(check_genesis(&json!({"height":1,"hash":genesis_hex()})).is_err());
    assert!(check_genesis(&json!({"height":0,"hash":"00".repeat(32)})).is_err());
    assert!(check_genesis(&json!({"height":0})).is_err());
}

fn stable_height(status: &Value) -> Result<u64, String> {
    if status["chain_id"] != MAINNET_CHAIN_ID {
        return Err("wrong chain".into());
    }
    status["stable_height"]
        .as_u64()
        .filter(|&h| Some(h) <= status["height"].as_u64())
        .ok_or_else(|| read_error("missing stable height"))
}

#[test]
fn validate_status_before_reading_blocks() {
    use serde_json::json;
    assert_eq!(
        stable_height(&json!({"chain_id":0,"height":4,"stable_height":3})),
        Ok(3)
    );
    for v in [
        json!({"chain_id":1,"height":4,"stable_height":3}),
        json!({"chain_id":0,"height":4,"stable_height":5}),
        json!({"chain_id":0,"stable_height":0}),
    ] {
        assert!(stable_height(&v).is_err());
    }
}

// A Next GET can race stable publication. Retry only the explicit transient
// response and leave malformed data, transport failures and all POSTs alone.
use std::time::{Duration, Instant};

pub fn supports_v2(status: &serde_json::Value) -> bool {
    status["ret"] == 0
        && status["api_versions"]
            .as_array()
            .is_some_and(|versions| versions.iter().any(|v| v == 2))
}

pub fn endpoint(base: &str, path: &str, v2: bool) -> String {
    let base = base.trim_end_matches('/');
    let prefix = if v2 && path != "/status" && !base.ends_with("/v2") {
        "/v2"
    } else {
        ""
    };
    format!("{base}{prefix}{path}")
}

pub fn transient(value: &serde_json::Value) -> bool {
    value["ret"] == 2 && value["retry"] == true
}

#[test]
fn choose_version_for_wallet_and_indexer() {
    use serde_json::json;
    let base = "http://127.0.0.1:8082";
    assert!(!supports_v2(&json!({"ret":0})));
    assert!(!supports_v2(&json!({"ret":1,"api_versions":[2]})));
    assert!(supports_v2(&json!({"ret":0,"api_versions":[1,2]})));
    for path in [
        "/block?height=0",
        "/block/data?encoding=raw",
        "/balance?confirm=true",
    ] {
        assert_eq!(endpoint(base, path, false), format!("{base}{path}"));
        assert_eq!(endpoint(base, path, true), format!("{base}/v2{path}"));
        assert_eq!(
            endpoint(&format!("{base}/v2/"), path, true),
            format!("{base}/v2{path}")
        );
    }
    assert_eq!(endpoint(base, "/status", true), format!("{base}/status"));
}

pub fn get<E>(mut read: impl FnMut() -> Result<Vec<u8>, E>) -> Result<Vec<u8>, E> {
    let start = Instant::now();
    let mut bytes = read()?;
    for ms in [40, 80, 160, 320, 480, 640] {
        let delay = Duration::from_millis(ms);
        // Raw block responses share this path. Never parse a block range as JSON.
        if bytes.len() > 1024 || start.elapsed() + delay > Duration::from_secs(2) {
            break;
        }
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            break;
        };
        if !transient(&v) {
            break;
        }
        std::thread::sleep(delay);
        bytes = read()?;
    }
    Ok(bytes)
}

#[test]
fn retry_is_opt_in_and_only_for_publication() {
    let ok = br#"{"ret":0}"#;
    let mut replies = [br#"{"ret":2,"retry":true}"#.to_vec(), ok.to_vec()].into_iter();
    assert_eq!(get(|| replies.next().ok_or(())).unwrap(), ok);
    for raw in [
        b"binary".as_slice(),
        br#"{"ret":2}"#,
        br#"{"ret":1,"retry":true}"#,
    ] {
        let mut once = Some(raw.to_vec());
        assert_eq!(get(|| once.take().ok_or(())).unwrap(), raw);
    }
}
