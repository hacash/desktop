//! Interpret the Next wire result after the gateway has checked transaction identifiers.
use serde_json::Value;

pub(super) fn not_seen(v: &Value) -> bool {
    v["ret"] == 1
        && (v["code"] == "transaction_not_found"
            || (v.get("code").is_none() && v["err"] == "transaction not found"))
}

pub(super) fn unidentified(v: &Value) -> bool {
    v["ret"] == 2 && v.get("hash").is_none() && v.get("id").is_none()
}

#[derive(Debug, PartialEq)]
pub(super) enum Admission {
    Stored(bool),
    Duplicate,
    Rejected,
    Forwarded,
    Busy,
    Unknown,
}

pub(super) fn admission(v: &Value) -> Admission {
    let matches_pool = |accepted: bool| v.get("pool_accepted").is_none_or(|p| p == accepted);
    match (
        v["ret"].as_u64(),
        v["status"].as_str(),
        v["relay_queued"].as_bool(),
    ) {
        (Some(0), Some("stored" | "replaced"), Some(q)) if matches_pool(true) => {
            Admission::Stored(q)
        }
        (Some(0), Some("duplicate"), _) if matches_pool(true) => Admission::Duplicate,
        (Some(0), Some("capacity" | "underpriced_replacement"), Some(true))
            if matches_pool(false) =>
        {
            Admission::Forwarded
        }
        (Some(1), Some("capacity" | "underpriced_replacement" | "rejected"), Some(false))
            if matches_pool(false) =>
        {
            Admission::Rejected
        }
        (Some(2), None, _) if v["retry"] == true => Admission::Busy,
        _ => Admission::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn classify_next_and_legacy() {
        assert!(not_seen(
            &json!({"ret":1,"code":"transaction_not_found","err":"changed"})
        ));
        assert!(not_seen(&json!({"ret":1,"err":"transaction not found"})));
        assert!(!not_seen(
            &json!({"ret":1,"code":"other","err":"transaction not found"})
        ));
        for status in ["capacity", "underpriced_replacement"] {
            assert_eq!(
                admission(&json!({"ret":0,"status":status,"relay_queued":true})),
                Admission::Forwarded
            );
            assert_eq!(
                admission(&json!({"ret":1,"status":status,"relay_queued":false})),
                Admission::Rejected
            );
        }
        for status in ["stored", "replaced"] {
            assert_eq!(
                admission(&json!({"ret":0,"status":status,"relay_queued":false})),
                Admission::Stored(false)
            );
        }
        assert_eq!(
            admission(&json!({"ret":0,"status":"duplicate"})),
            Admission::Duplicate
        );
        assert_eq!(
            admission(
                &json!({"ret":1,"status":"rejected","relay_queued":false,"pool_accepted":false})
            ),
            Admission::Rejected
        );
        let timeout = json!({"ret":2,"status":"unknown","retry":false});
        assert!(unidentified(&timeout));
        assert!(!unidentified(&json!({"ret":2,"hash":"wrong"})));
        assert_eq!(admission(&timeout), Admission::Unknown);
        assert_eq!(admission(&json!({"ret":2,"retry":true})), Admission::Busy);
        assert_eq!(
            admission(
                &json!({"ret":0,"status":"stored","pool_accepted":false,"relay_queued":true})
            ),
            Admission::Unknown
        );
    }
}
