//! Short names remain qualified-name warnings even when a separate, fully
//! qualified synthetic replay succeeds.
use studio_validation::predict;
const BASE:&str="sys global-settings { hostname example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const CHECK: &str =
    "ltm monitor http /Common/check { defaults-from /Common/http interval 5 timeout 16 }\n";
const POOL:&str="ltm node /Common/alpha { address 192.0.2.33 }\nltm pool /Common/api { members { /Common/alpha:80 { address 192.0.2.33 } } monitor check and tcp }\n";

#[test]
fn qualified_replay_is_only_advice() {
    for module in ["asm", "apm"] {
        for (defs, expr) in [
            (CHECK, "check and tcp"),
            (CHECK, "/Common/check and check"),
            ("", "http and tcp"),
        ] {
            let change = format!("{defs}{}", POOL.replace("check and tcp", expr));
            let tx = predict(&BASE.replace("asm", module), &change).unwrap();
            assert_eq!(tx["strict"], "REVIEW", "{tx}");
            assert_eq!(tx["result"]["prediction"], "ACCEPTANCE_POSSIBLE", "{tx}");
            assert_eq!(tx["result"]["code"], "MONITOR_SHORT");
            for flag in ["nativeVerified", "deploymentEnabled", "eligible"] {
                assert_eq!(tx[flag], false);
            }
        }
    }
}
#[test]
fn missing_paths_partitions_malformed_spelling_and_other_reviews_stay_held() {
    for (defs, pool) in [
        ("", POOL.to_owned()),
        (
            CHECK,
            "ltm pool /Common/api { monitor check and tcp }\n".to_owned(),
        ),
        (CHECK, POOL.replace("/Common/api", "/Tenant/api")),
        (CHECK, POOL.replace("check and tcp", "check and absent")),
        (
            CHECK,
            POOL.replace("check and tcp", "check and /Common/absent"),
        ),
        (
            CHECK,
            POOL.replace("check and tcp", "min 1 of { check and tcp }"),
        ),
        (
            CHECK,
            POOL.replace("check and tcp", "check and tcp unsupported thing"),
        ),
        (
            CHECK,
            POOL.replace("check and tcp", "check and tcp and mystery"),
        ),
        (
            CHECK,
            POOL.replace("check and tcp", "/Common/check or /Common/tcp"),
        ),
    ] {
        let tx = predict(BASE, &format!("{defs}{pool}")).unwrap();
        assert_ne!(tx["result"]["code"], "MONITOR_SHORT", "{tx}");
        assert_ne!(tx["result"]["prediction"], "ACCEPTANCE_POSSIBLE", "{tx}");
        assert_ne!(tx["strict"], "PASS");
    }
}
