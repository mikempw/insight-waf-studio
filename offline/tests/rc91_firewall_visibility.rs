//! Static attachment guidance never establishes AFM inventory or enforcement.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname afm.lab.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const RULES: &str = "security firewall rule-list /Common/clients { rules { inbound { action accept ip-protocol tcp } } }\n";
const POLICY: &str =
    "security firewall policy /Common/guard { rules { network { rule-list /Common/clients } } }\n";
const VIP: &str = "ltm virtual /Common/web { destination /Common/198.51.100.98:80 ip-protocol tcp fw-enforced-policy /Common/guard profiles { /Common/tcp { } /Common/http { } } }\n";
const ENFORCED: &str = "AFM_ENFORCEMENT_UNVERIFIED";
const STAGED: &str = "AFM_STAGE_ONLY";
const BOTH: &str = "AFM_BOTH_MODES";
const DETACHED: &str = "AFM_NO_LISTENER";
const RELEASE: &str = "17.5.1.6";

fn report(base: &str, input: &str) -> Value {
    verify_config("merge", base, input, "", RELEASE, 0, None, true)
}

fn visibility(tx: &Value, expected: Option<&str>) {
    assert_eq!(tx["native_verified"], false);
    let factors: Vec<_> = tx["change_report"]["factors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| [ENFORCED, STAGED, BOTH, DETACHED].contains(&f["code"].as_str().unwrap()))
        .map(|f| {
            assert_eq!(f["points"], 30);
            assert!(f["reason"].as_str().unwrap().contains("AFM inventory"));
            f["code"].as_str().unwrap()
        })
        .collect();
    assert_eq!(factors, expected.as_slice(), "{}", tx["changes"]);
}

#[test]
fn all_attachment_modes_keep_the_original_inventory_held() {
    let staged = VIP.replace("fw-enforced", "fw-staged");
    let other = staged.replace("/web ", "/api ").replace(".98:", ".99:");
    let trial = "security firewall policy /Common/trial { rules { probe { action drop ip-protocol tcp } } }\n";
    let both = VIP.replace(" profiles", " fw-staged-policy /Common/trial profiles");
    for base in [BASE.to_owned(), BASE.replace("asm", "apm")] {
        for (text, code) in [
            (RULES.to_owned(), DETACHED),
            (format!("{RULES}{POLICY}"), DETACHED),
            (format!("{RULES}{POLICY}{VIP}"), ENFORCED),
            (format!("{RULES}{POLICY}{staged}"), STAGED),
            (format!("{RULES}{POLICY}{VIP}{other}"), BOTH),
            (format!("{RULES}{POLICY}{trial}{both}"), BOTH),
            (
                format!("{RULES}{POLICY}{}", VIP.replace("/Common/guard", "none")),
                DETACHED,
            ),
        ] {
            let tx = report(&base, &text);
            visibility(&tx, Some(code));
            assert_eq!(tx["status"], "REVIEW");
            assert_eq!(tx["change_report"]["decision"], "BLOCK");
            assert_eq!(tx["rollback_gate"]["verified"], false);
        }
    }
}

#[test]
fn changes_follow_typed_rule_list_edges_including_existing_policies() {
    let base = format!("{BASE}{RULES}{POLICY}{VIP}");
    let staged = VIP.replace("fw-enforced", "fw-staged");
    visibility(
        &report(&base, &RULES.replace("accept", "drop")),
        Some(ENFORCED),
    );
    // A merge retains the old enforced policy unless explicitly cleared.
    visibility(&report(&base, &staged), Some(BOTH));
    let replace = staged.replace(" profiles", " fw-enforced-policy none profiles");
    visibility(&report(&base, &replace), Some(STAGED));
    visibility(
        &report(&base, &RULES.replace("/Common/clients", "/Tenant/clients")),
        Some(DETACHED),
    );
    visibility(
        &report(&base, &POLICY.replace("/Common/guard", "/Tenant/guard")),
        Some(DETACHED),
    );
    visibility(&report(&base, &format!("{RULES}{POLICY}{VIP}")), None);
    visibility(
        &report(&base, "ltm node /Common/app { address 192.0.2.8 }"),
        None,
    );
    visibility(
        &report(&base, &VIP.replace("fw-enforced-policy /Common/guard ", "")),
        None,
    );
    visibility(&report(BASE, &VIP.replace("/Common/guard", "guard")), None);
    visibility(
        &report(
            BASE,
            &VIP.replace(" profiles", " fw-enforced-policy /Common/other profiles"),
        ),
        None,
    );
    let change = format!("{RULES}{POLICY}{VIP}");
    visibility(
        &verify_config("merge", BASE, &change, "", "17.5.1.5", 0, None, true),
        None,
    );
}

#[test]
fn supplemental_nominal_afm_keeps_only_the_prior_attachment_hazard() {
    let service="ltm node /Common/host { address 192.0.2.81 }
ltm pool /Common/origin { members { /Common/host:8080 { address 192.0.2.81 } } monitor /Common/http }
security firewall policy /Common/filter { rules { clients { action accept ip-protocol tcp source { addresses { 192.0.2.8 } } } otherwise { action drop ip-protocol tcp } } }
ltm virtual /Common/vip { destination /Common/198.51.100.98:80 ip-protocol tcp pool /Common/origin fw-enforced-policy /Common/filter profiles { /Common/tcp { } /Common/http { } } }
";
    for base in [BASE.to_owned(), BASE.replace("asm", "apm")] {
        let inventory = format!("{base}sys provision afm {{ level nominal }}\n");
        let simple = report(&inventory, service);
        visibility(&simple, None);
        assert_eq!(simple["status"], "PASS");
        assert_eq!(simple["rollback_gate"]["verified"], true);
        assert_eq!(simple["change_report"]["decision"], "REVIEW");
        assert_eq!(simple["change_report"]["score"], 35);
        let reversed = service.replace(
            "addresses { 192.0.2.8 }",
            "addresses { 192.0.2.8 } ports { 50000 } } destination { ports { 81-79 }",
        );
        let tx = report(&inventory, &reversed);
        visibility(&tx, None);
        assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
        assert_eq!(tx["rollback_gate"]["verified"], true);
        assert_eq!(tx["change_report"]["decision"], "BLOCK");
        let prior = tx["change_report"]["factors"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["code"].as_str().unwrap().starts_with("AFM_"))
            .collect::<Vec<_>>();
        assert_eq!(prior.len(), 1);
        assert_eq!(prior[0]["code"], "AFM_ATTACHMENT_REVIEW");
        assert_eq!(prior[0]["points"], 80);
        visibility(
            &report(
                &inventory.replace("afm { level nominal", "afm { level none"),
                service,
            ),
            Some(ENFORCED),
        );
    }
}
