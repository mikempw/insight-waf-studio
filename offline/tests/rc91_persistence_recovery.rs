//! Renamed controls for the persistence forms observed on both modeled inventories.
use bigip_offline::{verify_config, verify_with_flow};

const BASE: &str = "sys global-settings { hostname customer.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const VER: &str = "17.5.1.6";
const SERVICE:&str="ltm node /Common/blue { address 192.0.2.5 }
ltm node /Common/green { address 192.0.2.6 }
ltm pool /Common/shop { members { /Common/blue:8080 { address 192.0.2.5 } /Common/green:8080 { address 192.0.2.6 } } monitor /Common/http load-balancing-mode round-robin }
ltm virtual /Common/front { destination /Common/198.51.100.2:80 ip-protocol tcp pool /Common/shop profiles { /Common/tcp { } /Common/http { } } persist { /Common/session { default yes } } source-address-translation { type automap } }
";
fn service(profile: &str) -> String {
    format!("ltm persistence {profile}\n{SERVICE}")
}
const SOURCE: &str =
    "source-addr /Common/session { defaults-from /Common/source_addr mask none timeout 180 }";
const COOKIE: &str =
    "cookie /Common/session { defaults-from /Common/cookie method rewrite cookie-name none }";
#[test]
fn inverse_does_not_imply_affinity() {
    for (profile, code, trace) in [
        (SOURCE, "PERSIST_MASK_SCOPE", "source_group"),
        (COOKIE, "COOKIE_NAME", "cookie_persistence"),
    ] {
        let text = service(profile);
        for base in [BASE.to_string(), BASE.replace("asm", "apm")] {
            let q = r#"{"source":"203.0.113.4","destination":"198.51.100.2","protocol":"tcp","port":80,"hostname":"shop.example.invalid","uri":"/"}"#;
            let tx = verify_with_flow("merge", &base, &text, "", VER, 0, None, true, Some(q));
            assert_eq!(tx["status"], "PASS", "{tx}");
            assert_eq!(tx["change_report"]["decision"], "BLOCK");
            assert_eq!(tx["change_report"]["factors"][0]["code"], code);
            assert_eq!(tx["flow"]["after"][trace]["status"], "UNRESOLVED");
            assert_eq!(tx["flow"]["after"][trace]["traffic_verified"], false);
            let undo = tx["generated_rollback"]["script"].as_str().unwrap();
            let check =
                |script| verify_config("merge", &base, &text, "", VER, 0, Some(script), true);
            let restored = check(undo);
            assert_eq!(restored["manual_rollback"]["matches_baseline"], true);
            assert_eq!(restored["change_report"]["decision"], "BLOCK");
            let mut steps: Vec<_> = undo.lines().collect();
            let p = steps
                .iter()
                .position(|s| s.starts_with("delete ltm persistence "))
                .unwrap();
            steps.swap(0, p);
            assert_ne!(check(&steps.join("\n"))["rollback_gate"]["verified"], true);
        }
    }
}
#[test]
fn no_scope_transfer_to_other_graphs_or_unmeasured_values() {
    let text = service(SOURCE);
    let populated = BASE.to_owned() + "ltm node /Common/other { address 192.0.2.50 }\n";
    for (base, ver, change) in [
        (BASE, "17.5.1.5", text.clone()),
        (&populated, VER, text.clone()),
        (BASE, VER, text.replace("none", "ffff:ffff:ffff::")),
        (
            BASE,
            VER,
            text.replace("none", "0.0.0.0").replace("180", "indefinite"),
        ),
        (BASE, VER, text.replace("180", "360")),
        (BASE, VER, text.replace("default yes", "default no")),
        (BASE, VER, text.replace("round-robin", "ratio-member")),
        (BASE, VER, text.replace("8080", "7070")),
        (BASE, VER, service(COOKIE).replace("rewrite", "hash")),
        (BASE, VER, service(COOKIE).replace("rewrite", "passive")),
        (
            BASE,
            VER,
            service(COOKIE).replace(
                "rewrite cookie-name none",
                "hash cookie-name Shop hash-length 0008",
            ),
        ),
    ] {
        let tx = verify_config("merge", base, &change, "", ver, 0, None, true);
        assert_ne!(tx["rollback_gate"]["verified"], true, "{change}");
        assert_ne!(tx["status"], "PASS");
    }
}
