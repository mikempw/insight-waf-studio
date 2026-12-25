// Synthetic customer edits, separate from paired appliance outcomes.
use bigip_offline::{verify_config, verify_with_flow};
use serde_json::{json, Value};

const BASE: &str = "sys global-settings { hostname demo.example.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const VERSION: &str = "17.5.1.6";
const SERVICE:&str="ltm node /Common/indigo { address 192.0.2.111 }
ltm node /Common/green { address 192.0.2.112 }
ltm pool /Common/mixed { members { /Common/indigo:8443 { address 192.0.2.111 } /Common/green:8443 { address 192.0.2.112 } } monitor /Common/https load-balancing-mode round-robin }
ltm virtual /Common/outside { destination /Common/198.51.100.212:443 ip-protocol tcp pool /Common/mixed profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }
";

fn masked() -> String {
    SERVICE.replace(
        "tcp pool",
        "tcp rate-limit 100 rate-limit-mode object-source-destination rate-limit-src-mask 33 pool",
    )
}
fn threshold() -> String {
    SERVICE.replace("monitor", "min-active-members 3 monitor")
}
fn held(r: &Value) {
    assert_ne!(r["status"], "PASS", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], false);
}

#[test]
fn reversible_create_retains_both_impact_and_request_holds() {
    for (proposal, code) in [
        (masked(), "RATE_MASK_SCOPE"),
        (
            masked().replace("src-mask 33", "dst-mask 65535"),
            "RATE_MASK_SCOPE",
        ),
        (threshold(), "POOL_PRIORITY_CAPACITY"),
    ] {
        let r = verify_config("merge", BASE, &proposal, "", VERSION, 0, None, true);
        assert_eq!(r["status"], "PASS", "{r}");
        assert_eq!(r["rollback_gate"]["verified"], true);
        assert_eq!(r["generated_rollback"]["matches_baseline"], true);
        assert_eq!(r["native_verified"], false);
        assert_eq!(r["change_report"]["decision"], "BLOCK");
        assert!(r["change_report"]["factors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == code && f["points"] == 80));
        let undo = r["generated_rollback"]["script"].as_str().unwrap();
        let mut steps = undo.lines().collect::<Vec<_>>();
        assert_eq!(steps.len(), 4);
        assert_eq!(steps[0], "delete ltm virtual /Common/outside");
        assert_eq!(steps[1], "delete ltm pool /Common/mixed");
        steps.swap(0, 1);
        held(&verify_config(
            "merge",
            BASE,
            &proposal,
            "",
            VERSION,
            0,
            Some(&steps.join("\n")),
            true,
        ));
        let q = json!({"source":"192.0.2.10","destination":"198.51.100.212","port":443,"protocol":"tcp"});
        let result = verify_with_flow(
            "merge",
            BASE,
            &proposal,
            "",
            VERSION,
            0,
            None,
            true,
            Some(&q.to_string()),
        );
        assert_eq!(result["configuration_status"], "PASS");
        assert_eq!(result["status"], "REVIEW", "{result}");
        assert_eq!(result["flow"]["review"], true);
        assert_eq!(result["rollback_gate"]["verified"], false);
        let trace = &result["flow"]["after"];
        if code == "RATE_MASK_SCOPE" {
            assert!(trace["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w.as_str().unwrap().contains("IPv4 address width")));
        } else {
            assert_eq!(trace["priority"]["threshold_met"], false);
        }
    }
}

#[test]
fn nonmatching_graph_and_unmeasured_values_stay_held() {
    for proposal in [
        masked().replace("mask 33", "mask 34"),
        masked().replace("limit 100", "limit 0"),
        masked().replace("rate-limit-mode object-source-destination ", ""),
        masked().replace("mask 33", "mask 33 rate-limit-dst-mask 33"),
        masked().replace("clientssl", "unmodeled"),
        threshold().replace("members 3", "members 4"),
        threshold().replace(
            "192.0.2.111 } /Common",
            "192.0.2.111 session user-disabled } /Common",
        ),
        threshold().replace("443 ip-protocol", "444 ip-protocol"),
    ] {
        held(&verify_config(
            "merge", BASE, &proposal, "", VERSION, 0, None, true,
        ));
    }
    for proposal in [masked(), threshold()] {
        for (base, release) in [
            (
                "sys global-settings { hostname customer.example.invalid }",
                VERSION,
            ),
            (BASE, "17.1.0"),
            (
                &format!("{BASE}ltm node /Common/other {{ address 192.0.2.115 }}"),
                VERSION,
            ),
        ] {
            held(&verify_config(
                "merge", base, &proposal, "", release, 0, None, true,
            ));
        }
        let commands = proposal
            .lines()
            .map(|l| {
                format!(
                    "create {}",
                    l.strip_suffix(" }").unwrap().replacen(" { ", " ", 1)
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        held(&verify_config(
            "transaction",
            BASE,
            &commands,
            "",
            VERSION,
            0,
            None,
            true,
        ));
    }
}
