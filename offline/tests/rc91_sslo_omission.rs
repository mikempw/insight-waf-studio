//! A suggested omission is tied to an exact file. It cannot authorize
//! provisioning, certify the original proposal or modify the inventory.
use bigip_offline::verify_config;
use ring::digest::{digest, SHA256};
use serde_json::{json, Value};

const TARGET: &str = "17.5.1.6";
const HEADER: &str = "#TMSH-VERSION: 17.5.1.6\n";
const CONFLICT: &str = "#TMSH-VERSION: 17.5.1.5\n";
const LAB: &str = "sys global-settings { hostname lab.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const SSLO: &str = "sys provision sslo { level nominal }";
const A: &str = "ltm node /Common/qa_a { address 192.0.2.81 }";
const B: &str = "ltm node /Common/qa_b { address 192.0.2.82 }";
const UNDO: &str = "delete ltm node /Common/qa_a\n";
const PARTITION: &str = "auth partition qa_partition { description qa }\n";
const GROUP: &str = "cm device-group /Common/qa_group { type sync-only }\n";
const DOS: &str = "security dos profile /Common/qa_dos { description qa }\n";
const FILTER: &str = "apm url-filter /Common/qa_filter { description qa }\n";
const CATEGORY: &str = "sys url-db url-category /Common/qa_category { display-name qa }\n";

fn hash(text: &str) -> String {
    digest(&SHA256, text.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn check(base: &str, proposal: &str) -> Value {
    verify_config("merge", base, proposal, "", TARGET, 0, None, true)
}

fn absent(r: Value, label: &str) {
    assert!(
        r.get("sslo_omission").is_none(),
        "{label:?}: {}",
        r["sslo_omission"]
    );
}

fn detached_held(r: Value, label: &str) {
    assert!(
        matches!(r["status"].as_str(), Some("REVIEW" | "FAIL" | "ERROR")),
        "{label}: {}",
        r["status"]
    );
    assert_ne!(r["rollback_gate"]["verified"], true, "{label}");
    assert_ne!(
        r["change_report"]["decision"], "READY_FOR_REVIEW",
        "{label}"
    );
    absent(r, label);
}

#[test]
fn detached_create_only_replay_preserves_dos_and_url_hazards() {
    for (module, proposal, undo, hazards) in [
        (
            "asm",
            format!("{PARTITION}{DOS}{GROUP}"),
            "delete auth partition qa_partition\ndelete cm device-group /Common/qa_group\ndelete security dos profile /Common/qa_dos\n",
            &["DOS_COMBINED_DELETE"][..],
        ),
        (
            "apm",
            format!("{FILTER}{CATEGORY}{GROUP}"),
            "delete apm url-filter /Common/qa_filter\ndelete cm device-group /Common/qa_group\ndelete sys url-db url-category /Common/qa_category\n",
            &["URL_FILTER_UNTESTED", "URL_CATEGORY_UNTESTED"][..],
        ),
    ] {
        let base = format!("{}{SSLO}\n", LAB.replace("asm",module));
        suggested(&base, &format!("{SSLO}\n{proposal}"), 1, 1, &proposal);
        for supplied in [None, Some(undo)] {
            let r = verify_config("merge",&base,&proposal,"",TARGET,0,supplied,true);
            assert_eq!(r["status"], "PASS", "{}", r["findings"]);
            assert_eq!(r["rollback_gate"]["verified"], true);
            assert_eq!(r["generated_rollback"]["script"], undo);
            assert_eq!(r["generated_rollback"]["native_verified"], false);
            assert_eq!(r["generated_rollback"]["matches_baseline"], true);
            if supplied.is_some() {
                assert_eq!(r["manual_rollback"]["matches_baseline"], true);
                assert_eq!(r["manual_rollback"]["residual_objects"],json!([]));
            }
            assert_eq!(r["change_report"]["decision"],"BLOCK");
            let factors=r["change_report"]["factors"].as_array().unwrap();
            for hazard in hazards {
                assert!(factors.iter().any(|f| f["code"]==*hazard && f["points"]==80),"{factors:?}");
            }
            absent(r,&proposal);
        }
        for removed in undo.lines() {
            let short = undo.replace(&format!("{removed}\n"),"");
            let wrong = undo.replace(removed,&format!("{removed}_other"));
            for bad in [&short,&wrong] {
                detached_held(verify_config("merge",&base,&proposal,"",TARGET,0,Some(bad),true),bad);
            }
        }
    }
}

#[test]
fn standalone_dos_keeps_its_service_block_outside_the_detached_inventory() {
    let base = format!("{LAB}{SSLO}\n");
    let undo = "delete security dos profile /Common/qa_dos\n";
    for other in [
        base.replace("sslo { level nominal", "sslo { level none"),
        base.replace("sslo { level nominal", "sslo { level nominal extra value"),
        base.replace(
            "hostname lab.example.invalid",
            "hostname lab.example.invalid extra value",
        ),
    ] {
        for supplied in [None, Some(undo)] {
            let r = verify_config("merge", &other, DOS, "", TARGET, 0, supplied, true);
            assert_eq!(r["status"], "PASS", "{other}: {}", r["findings"]);
            assert_eq!(r["rollback_gate"]["verified"], true);
            assert_eq!(r["generated_rollback"]["script"], undo);
            assert_eq!(r["change_report"]["decision"], "BLOCK", "{other}");
            assert!(r["change_report"]["factors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "DOS_COMBINED_DELETE" && f["points"] == 80));
            absent(r, &other);
        }
    }
}

#[test]
fn detached_inventory_cannot_infer_modules_accept_neighbors_or_change_provisioning() {
    for module in ["asm", "apm"] {
        let lab = LAB.replace("asm", module);
        let base = format!("{lab}{SSLO}\n");
        // Partition + group requires the detached inventory check for either profile.
        let pair = format!("{PARTITION}{GROUP}");
        for other in [
            base.replace("lab.example.invalid", "other.example.invalid"),
            base.replace(
                "hostname lab.example.invalid",
                "hostname lab.example.invalid extra value",
            ),
            base.replace("sslo { level nominal", "sslo { level none"),
            base.replace("sslo { level nominal", "sslo { level nominal extra value"),
            base.replace("sslo { level nominal", "sslo { level { nominal }"),
            base.replace("sslo { level nominal", "sslo { level nominal level nominal"),
            base.replace("ltm { level nominal", "ltm { level none"),
            base.replace(
                &format!("{module} {{ level nominal"),
                &format!("{module} {{ level none"),
            ),
            base.replace(&format!("sys provision {module}"), "sys provision gtm"),
            format!("{base}sys provision gtm {{ level nominal }}\n"),
            format!("{base}{A}\n"),
            format!("{base}{SSLO}\n"),
        ] {
            detached_held(check(&other, &pair), &other);
        }
        for unsupported in [
            format!("{PARTITION}{}", GROUP.replace("sync-only", "sync-failover")),
            format!("{PARTITION}{}", GROUP.replace("qa_group", "qa_partition")),
            format!("{pair}{}", GROUP.replace("qa_group", "qa_second")),
            format!("{pair}{CATEGORY}sys application service /Common/qa_app {{ template none }}\n"),
            format!("sys provision sslo {{ level none }}\n{pair}"),
            format!("{pair}{}", if module == "asm" { FILTER } else { DOS }),
        ] {
            detached_held(check(&base, &unsupported), &unsupported);
        }
        detached_held(
            verify_config("merge", &base, &pair, "", "17.5.1.5", 0, None, true),
            "adjacent release",
        );
    }
    let apm = format!("{}{SSLO}\n", LAB.replace("asm", "apm"));
    for other in [
        FILTER.replace("qa_filter", "other_filter"),
        FILTER.replace("description qa", "description other"),
        format!("{FILTER}asm policy /Common/qa_guard {{ }}\n"),
    ] {
        detached_held(check(&apm, &other), &other);
    }
}

fn suggested(base: &str, proposal: &str, line: u64, end: u64, residual: &str) {
    let r = check(base, proposal);
    assert_eq!(
        r["sslo_omission"],
        json!({"line":line,"end_line":end,"proposal_sha256":hash(residual)}),
        "{proposal:?}: {}",
        r["findings"]
    );
    assert_eq!(r["status"], "REVIEW");
    assert_eq!(r["forward_status"], "REVIEW");
    assert_eq!(r["change_report"]["decision"], "BLOCK");
    assert_eq!(r["change_report"]["sha256"]["proposal"], hash(proposal));
    assert_eq!(r["rollback_gate"]["status"], "BLOCKED");
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert_eq!(r["generated_rollback"]["status"], "NOT_RUN");
    assert_eq!(r["native_verified"], false);
    assert_ne!(r["applied"], true);
    assert!(r["changes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["object"] == "sys provision sslo" && c["action"] == "unchanged"));

    // Only a distinct check of the exact remainder may verify its inverse.
    let fresh = check(base, residual);
    assert_eq!(fresh["status"], "PASS", "{}", fresh["findings"]);
    assert_eq!(fresh["rollback_gate"]["verified"], true);
    assert_eq!(fresh["generated_rollback"]["matches_baseline"], true);
    assert_eq!(
        fresh["change_report"]["sha256"]["proposal"],
        r["sslo_omission"]["proposal_sha256"]
    );
    absent(fresh, residual);
}

#[test]
fn one_based_whole_stanza_span_and_exact_remainder_including_line_endings() {
    for module in ["asm", "apm"] {
        let base = format!(
            "{HEADER}{}{SSLO}\nltm node /Common/existing {{ address 192.0.2.90 }}\n",
            LAB.replace("asm", module)
        );
        for eol in ["\n", "\r\n"] {
            let block = format!("sys provision sslo {{{eol}    level nominal{eol}}}");
            for tail in ["", eol] {
                suggested(
                    &base,
                    &format!("{SSLO}{eol}{A}{tail}"),
                    1,
                    1,
                    &format!("{A}{tail}"),
                );
                suggested(
                    &base,
                    &format!("{A}{eol}{block}{tail}"),
                    2,
                    4,
                    &format!("{A}{eol}"),
                );
                let before = format!("# preserve this comment{eol}{A}{eol}{eol}");
                let after = format!("# keep this line too{eol}{B}{tail}");
                suggested(
                    &base,
                    &format!("{before}{block}{eol}{after}"),
                    4,
                    6,
                    &format!("{before}{after}"),
                );
            }
        }
    }
}

#[test]
fn matching_names_in_comments_and_mixed_line_endings_do_not_change_the_span() {
    let base = format!("{LAB}sys provision sslo {{\n level nominal\n}}\n");
    let before = format!("{HEADER}# {SSLO}\r\n{A}\n");
    let after = format!("\r\n{B}  \r\n");
    suggested(
        &base,
        &format!("{before}{SSLO}\r\n{after}"),
        4,
        4,
        &format!("{before}{after}"),
    );
}

#[test]
fn never_remove_shared_lines_comments_or_malformed_stanzas() {
    let base = format!("{LAB}{SSLO}\n");
    for text in [
        format!("{SSLO} {A}\n"),
        format!("{A} {SSLO}\n"),
        format!("{SSLO} # preserve this annotation\n{A}\n"),
        format!("sys provision sslo {{ # annotation\n level nominal\n}}\n{A}\n"),
        format!("sys provision sslo {{\n # annotation\n level nominal\n}}\n{A}\n"),
        format!("sys provision sslo {{\n level nominal\n}} {B}\n{A}\n"),
        format!("{SSLO}\n{SSLO}\n{A}\n"),
        format!("sys provision sslo {{ level nominal level nominal }}\n{A}\n"),
        format!("sys provision sslo {{ level {{ nominal }} }}\n{A}\n"),
        format!("sys provision sslo {{ level nominal\n{A}\n"),
        format!("sys provision sslo {{ level none }}\n{A}\n"),
        format!("sys provision sslo {{ }}\n{A}\n"),
        format!("sys provision /Common/sslo {{ level nominal }}\n{A}\n"),
        format!("# {SSLO}\n{A}\n"),
    ] {
        absent(check(&base, &text), &text);
    }
}

#[test]
fn require_explicit_matching_nominal_readback_and_only_fresh_creates() {
    let proposal = format!("{SSLO}\n{A}\n");
    for other in [
        "",
        "sys provision sslo { }",
        "sys provision sslo { level none }",
        "sys provision sslo { level dedicated }",
        "sys provision sslo { level nominal extra enabled }",
        "sys provision sslo { level nominal level nominal }",
        "sys provision sslo { level { nominal } }",
        "sys provision sslo { level nominal",
        &format!("{SSLO}\n{SSLO}"),
    ] {
        absent(check(&format!("{LAB}{other}\n"), &proposal), other);
    }
    let base = format!("{LAB}{SSLO}\n{B}\n");
    for text in [
        SSLO.to_string(),
        format!("{SSLO}\n# no fresh objects\n"),
        format!("{SSLO}\n{B}\n"),
        format!("{SSLO}\n{B}\n{A}\n"),
        format!("{SSLO}\n{}\n{A}\n", B.replace(".82", ".83")),
        format!("{SSLO}\nsys provision asm {{ level nominal }}\n{A}\n"),
        format!("{SSLO}\nsys provision afm {{ level nominal }}\n{A}\n"),
        format!("{SSLO}\nsys provision ltm {{ level none }}\n{A}\n"),
    ] {
        absent(check(&base, &text), &text);
    }
}

#[test]
fn strict_file_merge_must_be_unambiguous_and_have_no_network_or_manual_undo() {
    let base = format!("{LAB}{SSLO}\n");
    let proposal = format!("{SSLO}\n{A}\n");
    for (mode, network, version, undo, strict) in [
        ("merge", "", TARGET, None, false),
        ("compare", "", TARGET, None, true),
        ("transaction", "", TARGET, None, true),
        ("merge", "", TARGET, Some(UNDO), true),
        ("merge", "", TARGET, Some(""), true),
        (
            "merge",
            "net vlan /Common/qa_in { tag 101 }\n",
            TARGET,
            None,
            true,
        ),
        ("merge", "", "", None, true),
        ("merge", "", "17.5.1.5", None, true),
        ("merge", "", "17.5.1.7", None, true),
        ("merge", "", "17.5.1.06", None, true),
    ] {
        absent(
            verify_config(mode, &base, &proposal, network, version, 0, undo, strict),
            &format!("{mode} {network:?} {version} {undo:?} {strict}"),
        );
    }
    for headers in [
        CONFLICT.to_string(),
        format!("{HEADER}{CONFLICT}"),
        format!("{CONFLICT}{HEADER}"),
    ] {
        absent(check(&format!("{headers}{base}"), &proposal), &headers);
        absent(check(&base, &format!("{headers}{proposal}")), &headers);
    }
}
