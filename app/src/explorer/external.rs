use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use explorernext::{ExplorerApi, IndexAccess};
use runtime::JoinHandle;
use serde_json::{json, Value};

use crate::locale::Message;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Identity {
    #[default]
    Unverified,
    Verified,
}

impl Identity {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Verified => "verified",
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct ExternalSnapshot {
    pub first_height: Option<u64>,
    pub checkpoint_height: Option<u64>,
    pub checkpoint_hash: Option<String>,
    pub coverage_state: Option<String>,
    pub identity: Identity,
    pub message: Option<Message>,
    pub error: Option<Message>,
}

enum ProbeError {
    Unavailable(Message),
    ChainMismatch,
}

impl ProbeError {
    fn message(self) -> Message {
        match self {
            Self::Unavailable(message) => message,
            Self::ChainMismatch => Message::new("外部索引检查点与主网节点哈希不同，已断开索引。", "The external index checkpoint hash differs from the mainnet node. Index queries are blocked."),
        }
    }
}

pub(super) struct ExternalMonitor {
    snapshot: Arc<Mutex<ExternalSnapshot>>,
    pub access: Arc<IndexAccess>,
    task: JoinHandle<()>,
}

impl ExternalMonitor {
    pub async fn connect(api: ExplorerApi) -> Result<Self, Message> {
        let initial = probe(&api).await.map_err(ProbeError::message)?;
        let snapshot = Arc::new(Mutex::new(initial));
        let access = Arc::new(IndexAccess::default());
        access.set_available(true);
        let updates = Arc::clone(&snapshot);
        let gate = Arc::clone(&access);
        let runtime = api.host().runtime().clone();
        let task = runtime.clone().spawn(async move {
            let mut mismatched = false;
            loop {
                runtime.sleep(Duration::from_secs(5)).await;
                let next = match probe(&api).await {
                    Ok(next) if !mismatched || next.identity == Identity::Verified => {
                        mismatched = false;
                        next
                    }
                    Ok(_) | Err(ProbeError::ChainMismatch) => {
                        mismatched = true;
                        ExternalSnapshot {
                            error: Some(ProbeError::ChainMismatch.message()),
                            ..ExternalSnapshot::default()
                        }
                    }
                    Err(error) => ExternalSnapshot {
                        error: Some(error.message()),
                        ..ExternalSnapshot::default()
                    },
                };
                gate.set_available(next.error.is_none());
                *updates.lock().expect("external snapshot") = next;
            }
        });
        Ok(Self {
            snapshot,
            access,
            task,
        })
    }

    pub fn snapshot(&self) -> ExternalSnapshot {
        self.snapshot.lock().expect("external snapshot").clone()
    }

    pub async fn disconnect(mut self) {
        self.task.abort();
        self.access.set_available(false);
        let _ = (&mut self.task).await;
    }
}

impl Drop for ExternalMonitor {
    fn drop(&mut self) {
        self.task.abort();
        self.access.set_available(false);
    }
}

async fn probe(api: &ExplorerApi) -> Result<ExternalSnapshot, ProbeError> {
    let status = api.hascan_status().await.map_err(|error| {
        ProbeError::Unavailable(Message::detail(
            "无法读取外部 Hascan v1 状态",
            "Could not read external Hascan v1 status",
            error,
        ))
    })?;
    let (mut result, checkpoint) = parse_status(&status)?;
    let Some((height, hash)) = checkpoint else {
        return Ok(result);
    };
    match api.fullnode("block/intro", json!({"height":height})).await {
        Ok(block)
            if block["ret"].as_i64() == Some(0) && block["height"].as_u64() == Some(height) =>
        {
            if let Some(node_hash) = hash_value(&block["hash"]) {
                if !node_hash.eq_ignore_ascii_case(hash) {
                    return Err(ProbeError::ChainMismatch);
                }
                result.identity = Identity::Verified;
                result.message = None;
            }
        }
        _ => {}
    }
    Ok(result)
}

type ParsedStatus<'a> = (ExternalSnapshot, Option<(u64, &'a str)>);

fn parse_status(status: &Value) -> Result<ParsedStatus<'_>, ProbeError> {
    let invalid = || {
        ProbeError::Unavailable(Message::new(
            "外部服务未返回有效的 Hascan v1 状态。",
            "The external service did not return valid Hascan v1 status.",
        ))
    };
    if status["ret"].as_i64() != Some(0) || status["version"].as_u64() != Some(1) {
        return Err(invalid());
    }
    let coverage = &status["coverage"];
    let cover = coverage["state"].as_str().ok_or_else(invalid)?;
    let first_height = coverage["first_indexed_height"].as_u64();
    let (checkpoint, message) = match status.get("checkpoint").ok_or_else(invalid)? {
        Value::Null if cover == "unavailable" => (
            None,
            Message::new(
                "外部服务尚未发布稳定索引检查点。",
                "The external service has not reported a stable index checkpoint.",
            ),
        ),
        value if value.is_object() => {
            let height = value["height"]
                .as_u64()
                .filter(|height| *height > 0)
                .ok_or_else(invalid)?;
            let hash = hash_value(&value["hash"]).ok_or_else(invalid)?;
            if coverage["indexed_through_height"]
                .as_u64()
                .is_some_and(|last| last != height)
                || first_height.is_some_and(|first| first == 0 || first > height)
            {
                return Err(invalid());
            }
            (
                Some((height, hash)),
                Message::new(
                    "暂时无法用配置的主网节点核对外部索引检查点。",
                    "The configured node could not verify the external index checkpoint.",
                ),
            )
        }
        _ => return Err(invalid()),
    };
    Ok((
        ExternalSnapshot {
            checkpoint_height: checkpoint.map(|(height, _)| height),
            checkpoint_hash: checkpoint.map(|(_, hash)| hash.to_ascii_lowercase()),
            first_height,
            coverage_state: Some(cover.into()),
            message: Some(message),
            ..ExternalSnapshot::default()
        },
        checkpoint,
    ))
}

fn hash_value(value: &Value) -> Option<&str> {
    let hash = value.as_str()?;
    let hash = hash
        .strip_prefix("0x")
        .or_else(|| hash.strip_prefix("0X"))
        .unwrap_or(hash);
    (hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_v1_checkpoint_with_consistent_coverage() {
        let hash = "7".repeat(64);
        let mut status = json!({
            "ret": 0, "version": 1,
            "checkpoint": {"height": 12, "hash": hash},
            "coverage": {"state":"partial","first_indexed_height":4,"indexed_through_height":12}
        });
        let (snapshot, point) = parse_status(&status).ok().unwrap();
        assert_eq!(point, Some((12, hash.as_str())));
        assert_eq!(snapshot.checkpoint_hash.as_deref(), Some(hash.as_str()));
        assert_eq!(snapshot.first_height, Some(4));
        status["coverage"]["indexed_through_height"] = json!(11);
        assert!(parse_status(&status).is_err());
        status["checkpoint"]["hash"] = json!("not a hash");
        status["coverage"]["indexed_through_height"] = json!(12);
        assert!(parse_status(&status).is_err());
        assert!(parse_status(&json!({"ret":0,"version":2})).is_err());
    }

    #[test]
    fn distinguishes_empty_index_from_a_missing_checkpoint_field() {
        let mut status = json!({"ret":0,"version":1,"coverage":{"state":"unavailable"}});
        assert!(parse_status(&status).is_err());
        status["checkpoint"] = Value::Null;
        let (snapshot, point) = parse_status(&status).ok().unwrap();
        assert_eq!(snapshot.coverage_state.as_deref(), Some("unavailable"));
        assert!(point.is_none());
    }
}
