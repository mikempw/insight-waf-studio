//! Command-local listener checks must distinguish a missing AFM policy from
//! one that was already present in the pre-change or network inventory.
use bigip_offline::verify_with_flow;
use serde_json::Value;

const BASE:&str="ltm node /Common/worker { address 192.0.2.81 }
ltm pool /Common/web { members { /Common/worker:8080 { address 192.0.2.81 } } monitor /Common/http }
ltm virtual /Common/front { destination /Common/198.51.100.98:80 ip-protocol tcp pool /Common/web profiles { /Common/tcp { } /Common/http { } } fw-enforced-policy /Common/edge }
";
const POLICY:&str="security firewall policy /Common/edge { rules { clients { action accept ip-protocol tcp source { addresses { 192.0.2.8 } } } otherwise { action drop ip-protocol tcp } } }\n";
const PROBE: &str =
    r#"{"source":"192.0.2.9","destination":"198.51.100.98","port":80,"protocol":"tcp"}"#;

fn run(mode: &str, network: bool, inverse: &str) -> Value {
    let cmd = format!("modify ltm virtual /Common/front fw-{mode}-policy ");
    let base = format!(
        "{}{}",
        if network { "" } else { POLICY },
        BASE.replace("enforced", mode)
    );
    let rollback = inverse
        .lines()
        .map(|target| format!("{cmd}{target}\n"))
        .collect::<String>();
    verify_with_flow(
        "transaction",
        &base,
        &format!("{cmd}none"),
        if network { POLICY } else { "" },
        "17.5.1.6",
        0,
        Some(&rollback),
        true,
        Some(PROBE),
    )
}
fn lines(r: &Value, code: &str) -> Vec<u64> {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["source"] == "rollback" && f["code"] == code)
        .map(|f| f["line"].as_u64().unwrap())
        .collect()
}

#[test]
fn present_policy_is_reviewed_without_a_contradictory_missing_reference() {
    for mode in ["enforced", "staged"] {
        for network in [false, true] {
            let r = run(mode, network, "/Common/edge");
            assert_eq!(r["manual_rollback"]["matches_baseline"], true, "{r}");
            assert_eq!(r["flow"]["rollback"]["matches_modeled_path"], true);
            let restored = &r["flow"]["rollback"]["trace"];
            assert_eq!(restored["firewall"][mode]["action"], "drop");
            assert_eq!(
                restored["outcome"],
                if mode == "enforced" {
                    "AFM_DROP"
                } else {
                    "POOL"
                }
            );
            assert_eq!(lines(&r, "AFM_ATTACHMENT_REVIEW"), [1]);
            assert!(lines(&r, "AFM_POLICY_REFERENCE").is_empty());
            assert!(!r["manual_rollback"]["coverage"]
                .to_string()
                .contains("AFM_POLICY_REFERENCE"));
            assert_eq!(r["rollback_gate"]["verified"], false);
            assert_ne!(r["status"], "PASS");
        }
    }
}

#[test]
fn true_missing_and_transiently_missing_attachments_still_warn() {
    for mode in ["enforced", "staged"] {
        for missing in ["/Common/missing", "/Tenant/edge"] {
            let r = run(mode, false, missing);
            assert_eq!(lines(&r, "AFM_POLICY_REFERENCE"), [1]);
            assert!(lines(&r, "AFM_ATTACHMENT_REVIEW").is_empty());
            assert_eq!(r["manual_rollback"]["matches_baseline"], false);
            let corrected = run(mode, false, &format!("{missing}\n/Common/edge"));
            assert_eq!(
                lines(&corrected, "AFM_POLICY_REFERENCE"),
                [1],
                "{corrected}"
            );
            assert_eq!(lines(&corrected, "AFM_ATTACHMENT_REVIEW"), [2]);
            assert_eq!(corrected["manual_rollback"]["matches_baseline"], true);
            assert_eq!(corrected["rollback_gate"]["verified"], false);
        }
    }
}
