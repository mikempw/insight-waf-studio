//! A whole staged transaction, an independently supplied manual rollback,
//! and an uncommitted prefix have different safety implications.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str =
    "sys global-settings { hostname lab.example.invalid }\nsys provision ltm { level nominal }\n";

fn verify(cmd: &str, undo: Option<&str>) -> Value {
    verify_config("transaction", BASE, cmd, "", "17.5.1.6", 0, undo, true)
}

struct Service {
    commands: String,
    deletes: [String; 6],
}

fn service(side: &str) -> Service {
    let tls = format!("ltm profile {side}-ssl /Common/edge_");
    let node = "ltm node /Common/web";
    let pool = "ltm pool /Common/origin";
    let vip = "ltm virtual /Common/site";
    let commands=format!(
         "create {node} address 192.0.2.37\n\
          create {pool} members add {{ /Common/web:8080 }} monitor /Common/tcp\n\
          create {tls}base defaults-from /Common/{side}ssl sni-default true\n\
          create {tls}shop defaults-from /Common/edge_base server-name shop.example.invalid\n\
          create {tls}news defaults-from /Common/edge_base server-name news.example.invalid sni-default false\n\
          create {vip} destination /Common/198.51.100.239:443 ip-protocol tcp pool /Common/origin profiles add {{ /Common/tcp {{ context all }} /Common/edge_shop {{ context {side}side }} /Common/edge_news {{ context {side}side }} }}\n"
    );
    let deletes = [
        format!("delete {vip}"),
        format!("delete {tls}news"),
        format!("delete {tls}shop"),
        format!("delete {tls}base"),
        format!("delete {pool}"),
        format!("delete {node}"),
    ];
    Service { commands, deletes }
}

#[test]
fn independent_rollback_requires_exact_removal_and_correct_order() {
    for side in ["client", "server"] {
        let Service { commands, deletes } = service(side);
        let manual = deletes.join("\n");
        for undo in [None, Some(manual.as_str())] {
            let r = verify(&commands, undo);
            assert_eq!(r["status"], "PASS", "{r}");
            assert_eq!(r["rollback_gate"]["verified"], true);
            assert_eq!(r["native_verified"], false);
            assert_eq!(r["generated_rollback"]["matches_baseline"], true);
            if undo.is_some() {
                assert_eq!(r["manual_rollback"]["matches_baseline"], true);
            }
        }
        let mut wrong = deletes.clone();
        wrong.swap(0, 3);
        let bad = verify(&commands, Some(&wrong.join("\n")));
        assert_eq!(bad["status"], "FAIL");
        assert_eq!(bad["manual_rollback"]["matches_baseline"], false);
        assert_eq!(bad["rollback_gate"]["verified"], false);
        for omitted in 0..deletes.len() {
            let mut lines = deletes.to_vec();
            lines.remove(omitted);
            let bad = verify(&commands, Some(&lines.join("\n")));
            assert_eq!(bad["manual_rollback"]["matches_baseline"], false);
            assert_eq!(bad["rollback_gate"]["verified"], false);
        }
    }
}

#[test]
fn a_standalone_parent_still_requires_a_supplied_inverse() {
    for side in ["client", "server"] {
        let Service { commands, deletes } = service(side);
        let mut partial = deletes.to_vec();
        let parent = partial.remove(3);
        let change = format!("{commands}{}\n", partial.join("\n"));
        let held = verify(&change, None);
        assert_eq!(held["forward_status"], "PASS", "{held}");
        assert_eq!(held["generated_rollback"]["status"], "UNAVAILABLE");
        assert_eq!(held["rollback_gate"]["verified"], false);
        let exact = verify(&change, Some(&parent));
        assert_eq!(
            exact["manual_rollback"]["matches_baseline"], true,
            "{exact}"
        );
        assert_eq!(exact["rollback_gate"]["verified"], true);
        assert_eq!(exact["native_verified"], false);
        let bad = verify(&change, Some(&deletes[1]));
        assert_eq!(bad["rollback_gate"]["verified"], false);
    }
}

#[test]
fn child_left_without_parent_or_attachment_left_without_profile_is_not_recovered() {
    for side in ["client", "server"] {
        let Service { commands, deletes } = service(side);
        let mut partial = deletes.to_vec();
        let child = partial.remove(2);
        for extra in [partial.join("\n"), deletes[1].clone(), deletes[3].clone()] {
            let change = format!("{commands}{extra}\n");
            let bad = verify(&change, Some(&child));
            assert_eq!(bad["forward_status"], "FAIL", "{bad}");
            assert_eq!(bad["rollback_gate"]["verified"], false);
        }
    }
}

#[test]
fn explicit_submission_is_distinct_from_standalone_steps() {
    // Both lab VEs accepted the net graph when the parent-first sequence
    // was submitted as one transaction. A separate inverse is checked at
    // each step and must not delete an object still in use.
    for side in ["client", "server"] {
        let Service { commands, deletes } = service(side);
        let generated = verify(&commands, None);
        let expected = [0, 4, 1, 2, 5, 3].map(|i| deletes[i].clone()).join("\n");
        assert_eq!(
            generated["generated_rollback"]["script"],
            format!("{expected}\n")
        );
        let parent_first = [3, 0, 1, 2, 4, 5].map(|i| deletes[i].clone()).join("\n");
        for script in [expected, deletes.join("\n"), parent_first.clone()] {
            let staged = verify(&format!("{commands}{script}\n"), None);
            assert_eq!(staged["status"], "PASS", "{staged}");
            assert_eq!(staged["generated_rollback"]["status"], "NO_CHANGES");
            assert_eq!(staged["rollback_gate"]["verified"], false);
        }
        let transaction =
            format!("create cli transaction\n{parent_first}\nsubmit cli transaction\n");
        let atomic = verify(&commands, Some(&transaction));
        assert_eq!(atomic["manual_rollback"]["matches_baseline"], true);
        assert_eq!(atomic["native_verified"], false);
        let standalone = verify(&commands, Some(&parent_first));
        assert_eq!(standalone["rollback_gate"]["verified"], false);
    }
}

#[test]
fn an_atomic_tmsh_required_default_with_named_children_remains_distinct_from_merge() {
    for side in ["client", "server"] {
        let Service { commands, .. } = service(side);
        let batch = commands
            .replace("sni-default true", "sni-default true sni-require true")
            .replace("sni-default false", "sni-default false sni-require false");
        let r = verify(&batch, None);
        assert_eq!(r["status"], "PASS", "{r}");
        assert_eq!(r["generated_rollback"]["matches_baseline"], true);
        let duplicate = verify(
            &commands.replace("news.example.invalid", "shop.example.invalid"),
            None,
        );
        assert_eq!(
            duplicate["forward_status"],
            if side == "client" { "FAIL" } else { "REVIEW" }
        );
        assert_eq!(duplicate["rollback_gate"]["verified"], false);
    }
}
