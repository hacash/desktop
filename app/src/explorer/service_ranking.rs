//! A ranking is published atomically only after every batch refers to the
//! same stable block as the index. The previous publication survives errors.
use super::{Control, Result, ScanPhase, Source};
use hascannext::{Checkpoint, Store};
use serde_json::Value;
use std::sync::atomic::Ordering::SeqCst;

fn add_rows(
    top: &mut hascannext_projection::BalanceRanking,
    anchor: Checkpoint,
    addresses: &[String],
    reply: &Value,
) -> Result<()> {
    if reply["ret"] != 0
        || reply["stable"] != true
        || reply["height"] != anchor.height
        || reply["hash"] != hex::encode(anchor.hash)
    {
        return Err("Next /balance: stable height or hash differs from the index".into());
    }
    let rows = reply["list"]
        .as_array()
        .filter(|rows| rows.len() == addresses.len())
        .ok_or("Incomplete balance batch")?;
    for (row, address) in rows.iter().zip(addresses) {
        if row["address"] != *address {
            return Err("Unexpected ranking address".into());
        }
        let hac = row["hacash"]
            .as_str()
            .and_then(|wire| field::Amount::from(wire).ok())
            .filter(|v| !v.is_negative())
            .ok_or("Invalid HAC balance")?;
        let sat = row["satoshi"]
            .as_str()
            .and_then(|x| x.parse::<u64>().ok())
            .ok_or("Invalid SAT balance")?;
        let hacd = row["diamond_count"]
            .as_u64()
            .ok_or("Invalid HACD balance")?;
        top.push_balance(address, &hac, sat, hacd)
            .map_err(|e| e.msg)?;
    }
    Ok(())
}

pub(super) fn publish(store: &mut Store, source: &Source, control: &Control) -> Result<()> {
    let Some(anchor) = store.checkpoint().map_err(|e| e.to_string())? else {
        return Ok(());
    };
    let previous = store.ranking_checkpoint().map_err(|e| e.to_string())?;
    let current =
        previous == Some(anchor) && store.has_precise_rankings().map_err(|e| e.to_string())?;
    {
        let mut state = control.state.lock().unwrap();
        state.ranking = previous.map(Into::into);
        state.ranking_error = None;
        if current || anchor != source.tip {
            return Ok(());
        }
        state.phase = ScanPhase::Ranking;
    }
    let stopped = || control.pause.load(SeqCst) || control.stop.load(SeqCst);
    let mut top = hascannext_projection::BalanceRanking::default();
    let mut after = None;
    while !stopped() {
        // Stay below typical request line limits even for 38-character addresses.
        let batch = store
            .account_addresses_after(after.as_deref(), 100)
            .map_err(|e| e.to_string())?;
        if batch.is_empty() {
            if !stopped() {
                let (entries, fractions) = top.finish();
                store
                    .replace_rankings_precise(&anchor, &anchor, &entries, &fractions)
                    .map_err(|e| e.to_string())?;
                control.state.lock().unwrap().ranking = Some(anchor.into());
            }
            return Ok(());
        }
        let response = source
            .json(&format!(
                "/balance?confirm=true&unit=fin&address={}",
                batch.join(",")
            ))
            .map_err(|_| "Next stable balance request failed")?;
        add_rows(&mut top, anchor, &batch, &response)?;
        after = batch.into_iter().last();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn balance_batches_require_matching_anchor_identity_and_atomic_units() {
        let anchor = Checkpoint {
            height: 6,
            hash: [3; 32],
        };
        let row =
            json!({"address":"a","hacash":"1:240","satoshi":"9007199254740993","diamond_count":7});
        let reply =
            json!({"ret":0,"height":6,"stable":true,"hash":hex::encode(anchor.hash),"list":[row]});
        let read = |reply: &Value| {
            let mut top = hascannext_projection::BalanceRanking::default();
            add_rows(&mut top, anchor, &["a".into()], reply).map(|()| top.finish())
        };
        let (entries, _) = read(&reply).unwrap();
        let mut tiny = reply.clone();
        tiny["list"][0]["hacash"] = json!("1:237");
        let (rows, tails) = read(&tiny).unwrap();
        assert_eq!(rows[0].atomic, 0);
        assert_eq!(tails["a"], "001");
        assert_eq!(
            entries.iter().map(|r| r.atomic).collect::<Vec<_>>(),
            [1, 9007199254740993, 7]
        );
        for (field, value) in [
            ("height", json!(7)),
            ("stable", json!(false)),
            ("hash", json!("wrong")),
            ("list", json!([])),
            ("ret", json!(1)),
        ] {
            let mut bad = reply.clone();
            bad[field] = value;
            assert!(read(&bad).is_err());
        }
        for key in ["address", "hacash", "satoshi", "diamond_count"] {
            let mut bad = reply.clone();
            bad["list"][0][key] = Value::Null;
            assert!(read(&bad).is_err());
        }
    }
}
