//! Candidate payment transport. Restrict all signed bytes (including
//! preflight) to the explicitly selected local Next endpoint.
use super::{floor_fee_zhu, profile, submit::*, HttpSource};
use base::types::TxSign;
use serde_json::Value;
#[path = "next_response.rs"]
mod response;
use response::Admission;

type Answer<T> = Result<T, TxNodeError>;
fn invalid() -> TxNodeError {
    TxNodeError::InvalidResponse("next".into())
}
impl HttpSource {
    pub(super) fn can_pay(&self) -> bool {
        self.next && profile::mainnet_enabled() && self.url == "http://127.0.0.1:8082"
    }
}
pub(super) struct Gateway(pub(super) HttpSource);
impl Gateway {
    fn get(&self, path: &str) -> Answer<Value> {
        self.0
            .get(path)
            .map_err(|_| TxNodeError::Unavailable("node".into()))
    }
    fn post(&self, path: &str, signed: &[u8]) -> Answer<Value> {
        if !self.0.can_pay() || !self.snapshot()?.synced {
            return Err(invalid());
        }
        let review = crate::wallet::tx::review::review_for_history(
            &profile::ChainProfile::mainnet(),
            signed,
        )
        .map_err(|_| invalid())?;
        if !review.complete() {
            return Err(invalid());
        }
        let mut response = self
            .0
            .agent
            .post(self.0.endpoint(path))
            .header("Content-Type", "application/octet-stream")
            .send(signed)
            .map_err(|_| TxNodeError::Unavailable("post".into()))?;
        let status = response.status().as_u16();
        if !matches!(status, 200 | 202 | 400 | 409 | 503) {
            return Err(invalid());
        }
        let bytes = response
            .body_mut()
            .with_config()
            .limit(65536)
            .read_to_vec()
            .map_err(|_| invalid())?;
        let v: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if !matches!(
            (status, v["ret"].as_u64()),
            (200, _) | (202 | 503, Some(2)) | (400 | 409, Some(1))
        ) {
            return Err(invalid());
        }
        if path == "/submit/transaction" && response::unidentified(&v) {
            return Ok(v);
        }
        if v["id"] != hex::encode(review.id())
            || (path == "/submit/transaction" && v["hash"] != hex::encode(review.hash()))
        {
            return Err(invalid());
        }
        Ok(v)
    }
    fn resolve(&self, id: &str, expected_hash: Option<&str>) -> Answer<LookupReport> {
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let before = self.snapshot()?;
        let v = self.get(&format!("/transaction?id={id}&include=body"))?;
        let result = if response::not_seen(&v) {
            LookupReport::NotSeen {
                checked_height: Some(before.tip_height),
            }
        } else {
            if v["ret"] != 0 || v["id"] != id || expected_hash.is_some_and(|h| v["hash"] != h) {
                return Err(invalid());
            }
            let bytes =
                hex::decode(v["body"].as_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
            let tx = sdk::decode_transaction(&bytes, sdk::mainnet_address_policy().context())
                .map_err(|_| invalid())?;
            if hex::encode(tx.id().as_array()) != id
                || v["hash"] != hex::encode(tx.hash().as_array())
            {
                return Err(invalid());
            }
            if v["pending"] == true {
                LookupReport::InPool
            } else {
                let height = v["block"]["height"].as_u64().ok_or_else(invalid)?;
                let hash = v["block"]["hash"].as_str().ok_or_else(invalid)?;
                if hash.len() != 64
                    || !hash.bytes().all(|b| b.is_ascii_hexdigit())
                    || v["pending"] != false
                    || before.tip_height.checked_sub(height)
                        != Some(v["confirmations"].as_u64().ok_or_else(invalid)?)
                {
                    return Err(invalid());
                }
                let block = self.get(&format!("/block?height={height}&include=tx_ids"))?;
                if block["ret"] != 0
                    || block["height"] != height
                    || block["hash"] != hash
                    || !block["tx_ids"]
                        .as_array()
                        .is_some_and(|txs| txs.iter().any(|t| t == id))
                {
                    return Err(invalid());
                }
                LookupReport::Confirmed {
                    height,
                    block_hash: hash.into(),
                    head_height: before.tip_height,
                    stable: v["stable"].as_bool().ok_or_else(invalid)?,
                }
            }
        };
        if !same_chain_head(&before, &self.snapshot()?) {
            return Err(invalid());
        }
        Ok(result)
    }
}
impl TxGateway for Gateway {
    fn source_id(&self) -> &str {
        &self.0.source_id
    }
    fn snapshot(&self) -> Answer<SourceSnapshot> {
        let s = self.0.snapshot().map_err(|_| invalid())?;
        if !s.chain_identity_verified
            || s.genesis_hash != crate::next_read::genesis_hex()
            || s.chain_id != crate::next_read::MAINNET_CHAIN_ID.to_string()
        {
            return Err(invalid());
        }
        Ok(SourceSnapshot {
            source_id: s.source_id,
            generation: s.generation,
            chain_id: crate::next_read::MAINNET_CHAIN_ID,
            genesis_hash: crate::next_read::GENESIS_HASH,
            tip_height: s.tip_height.ok_or_else(invalid)?,
            tip_hash: s.tip_hash.ok_or_else(invalid)?,
            tip_time: s.tip_time.ok_or_else(invalid)?,
            synced: s.synced,
        })
    }
    fn balance(&self, address: &str) -> Answer<BalanceReport> {
        let addr = field::Address::from_readable(address, sdk::mainnet_address_policy().context())
            .map_err(|_| invalid())?;
        if addr.to_readable() != address {
            return Err(invalid());
        }
        let row = self.0.clone().balance(address, super::unix_now(), true);
        let state = match row.state {
            "value" => BalanceState::Value,
            "zero" => BalanceState::Zero,
            _ => return Err(invalid()),
        };
        Ok(BalanceReport {
            address: row.address,
            amount_zhu: row.amount_zhu.parse().map_err(|_| invalid())?,
            state,
            height: row.height,
        })
    }
    fn fee_quote(&self, size: usize) -> Answer<FeeQuote> {
        if !(1..=4096).contains(&size) {
            return Err(invalid());
        }
        let head = self.snapshot()?;
        let v = self.get(&format!("/fee?consumption={size}&tx_type=2&unit=fin"))?;
        if v["ret"] != 0
            || v["purity_unit"] != protocol::FEE_PRICING_UNIT
            || v.get("head_hash")
                .is_some_and(|hash| hash != &head.tip_hash)
            || v.get("head_height").is_some_and(|h| h != head.tip_height)
        {
            return Err(invalid());
        }
        let purity = |key: &str| {
            v[key]
                .as_str()
                .and_then(|v| v.parse::<u64>().ok())
                .and_then(|p| floor_fee_zhu(p, size))
                .ok_or_else(invalid)
        };
        let floor = purity("minimum")?;
        let estimate = purity("quote_purity")?;
        if estimate < floor {
            return Err(invalid());
        }
        Ok(FeeQuote {
            floor_zhu: Some(floor),
            suggested_zhu: Some(estimate.max(1)),
            unit: "zhu".into(),
            applicable_height: Some(head.tip_height),
        })
    }
    fn preflight(&self, signed: &[u8]) -> Answer<PreflightReport> {
        let before = self.snapshot()?;
        let v = self.post("/transaction/preflight", signed)?;
        if v["head_hash"] != before.tip_hash || v["head_height"] != before.tip_height {
            return Err(invalid());
        }
        let outcome = match (v["ret"].as_i64(), v["status"].as_str()) {
            (Some(0), Some("applied")) => PreflightOutcome::Accepted,
            (Some(1), Some("rejected")) => PreflightOutcome::Rejected {
                classification: "rejected".into(),
            },
            _ => return Err(invalid()),
        };
        Ok(PreflightReport {
            local_only: false,
            outcome,
            base_height: Some(before.tip_height),
        })
    }
    fn submit(&self, signed: &[u8]) -> Answer<SubmitOutcome> {
        let v = self.post("/submit/transaction", signed)?;
        Ok(match response::admission(&v) {
            Admission::Stored(queued) => SubmitOutcome::Accepted {
                relay: Some(if queued { "queued" } else { "local" }.into()),
            },
            Admission::Duplicate => SubmitOutcome::KnownDuplicate,
            Admission::Rejected => SubmitOutcome::Rejected {
                reason: "pool".into(),
            },
            Admission::Forwarded => SubmitOutcome::Forwarded,
            Admission::Busy => SubmitOutcome::Busy,
            Admission::Unknown => SubmitOutcome::Unknown,
        })
    }
    fn lookup(&self, id: &str) -> Answer<LookupReport> {
        self.resolve(id, None)
    }
    fn lookup_by_id_and_hash(&self, id: &str, expected_hash: &str) -> Answer<LookupReport> {
        self.resolve(id, Some(expected_hash))
    }
}

#[cfg(all(test, feature = "embedded-node"))]
mod tests {
    use super::*;
    #[test]
    fn next_wallet_reads_real_genesis_and_fees_without_write_access() {
        let mut cfg = fullnode::FullnodeSettings::memory();
        cfg.p2p.enable = false;
        cfg.server.enable = true;
        cfg.server.listen_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let url = format!("http://127.0.0.1:{}", cfg.server.listen_port);
        let node = fullnode::FullnodeConfig::new(cfg)
            .unwrap()
            .open(fullnode::tokio_host::app(&Default::default()).unwrap())
            .unwrap()
            .start()
            .unwrap();
        let mut remote = HttpSource::new("1".into(), &url, true).unwrap();
        let address = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
        assert!(!remote.can_pay());
        let status = remote.snapshot().unwrap();
        assert!(status.chain_identity_verified);
        assert!(remote.endpoint("/latest").ends_with("/v2/latest"));
        assert!(!status.synced);
        assert!(remote.balance(address, 0, false).height.is_none());
        let row = remote.balance(address, 1, true);
        assert_eq!(row.height, Some(0));
        let assets = row.holdings.unwrap();
        assert_eq!(assets.satoshi, "0");
        assert!(assets.assets.is_empty());
        let gw = Gateway(remote);
        let id = "ff".repeat(32);
        let reply = gw
            .get(&format!("/transaction?id={id}&include=body"))
            .unwrap();
        assert_eq!(reply["ret"], 1);
        assert_eq!(reply["err"], "transaction not found");
        assert_eq!(reply["code"], "transaction_not_found");
        // An unsynced node cannot establish absence, even with a valid negative response.
        assert!(!gw.snapshot().unwrap().synced);
        assert!(gw.lookup(&id).is_err());
        let fee = gw.fee_quote(200).unwrap();
        assert!(fee.suggested_zhu >= fee.floor_zhu);
        assert!(gw.submit(&[]).is_err());
        node.shutdown_handle().request_stop();
        node.wait().unwrap();
    }
}
