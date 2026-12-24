use bigip_offline::verify_config;
const LAB:&str="sys global-settings { hostname rehearsal.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
#[test]
fn isolated_declarations_only() {
    for (name, body, bad) in [
        (
            "auth partition sales",
            "description qa",
            "description qa route-domain 4",
        ),
        (
            "cm device-group /Common/team",
            "type sync-only",
            "type sync-failover",
        ),
        (
            "sys application service /Common/store",
            "template none",
            "template /Common/template",
        ),
    ] {
        let change = format!("{name} {{ {body} }}\n");
        let run = |base: &str, input: &str, release: &str, undo: Option<&str>| {
            verify_config("merge", base, input, "", release, 0, undo, true)
        };
        let r = run(LAB, &change, "17.5.1.6", None);
        assert_eq!(r["status"], "PASS", "{r}");
        assert_eq!(
            r["generated_rollback"]["script"],
            format!("delete {name}\n")
        );
        assert_eq!(r["generated_rollback"]["matches_baseline"], true);
        assert_eq!(r["native_verified"], false);
        for other in [
            run(LAB, &change.replace(body, bad), "17.5.1.6", None),
            run(LAB, &change, "17.5.1.5", None),
            run(&format!("{LAB}{change}"), &change, "17.5.1.6", None),
            run(
                LAB,
                &change,
                "17.5.1.6",
                Some("delete auth partition Common"),
            ),
            run(
                &format!("{LAB}cm device /Common/node {{ }}\n"),
                &change,
                "17.5.1.6",
                None,
            ),
            run(&LAB.replace("nominal", "none"), &change, "17.5.1.6", None),
        ] {
            assert_ne!(other["status"], "PASS", "{other}");
            assert_ne!(other["rollback_gate"]["verified"], true);
        }
    }
}
