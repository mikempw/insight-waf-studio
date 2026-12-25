//! Declarative SSL profile validation and local recovery only. These tests do
//! not evaluate handshake selection, certificate trust, or traffic.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str =
    "sys global-settings { hostname lab.example.invalid }\nsys provision ltm { level nominal }\n";
const RELEASE: &str = "17.5.1.6";

fn profile(side: &str, name: &str, parent: &str, options: &str) -> String {
    format!(
        "ltm profile {side}-ssl /Common/{name} {{ defaults-from /Common/{parent} {options} }}\n"
    )
}

fn virtual_server(items: &str) -> String {
    format!("ltm virtual /Common/store {{ destination /Common/198.51.100.97:7443 ip-protocol tcp profiles {{ /Common/tcp {{ }} /Common/http {{ }} {items} }} }}\n")
}

fn service(side: &str, first: &str, second: &str) -> String {
    let root = format!("{side}ssl");
    let vip = virtual_server(&format!(
        "/Common/first {{ context {side}side }} /Common/second {{ context {side}side }}"
    ));
    format!(
        "{}{}{vip}",
        profile(side, "first", &root, first),
        profile(side, "second", &root, second)
    )
}

fn merge(base: &str, proposal: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, proposal, "", RELEASE, 0, undo, true)
}

fn pass(r: &Value) {
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["native_verified"], false);
}

fn held(r: &Value, code: &str) {
    assert_ne!(r["status"], "PASS", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert!(
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == code),
        "{code} not found in {r}"
    );
}

#[test]
fn side_specific_names_can_repeat_across_the_tls_bridge() {
    let mut profiles = String::new();
    let mut list = String::new();
    for side in ["client", "server"] {
        let root = format!("{side}ssl");
        for (name, default) in [("store", false), ("news", true)] {
            profiles += &profile(
                side,
                &format!("{side}_{name}"),
                &root,
                &format!("server-name {name}.example.invalid sni-default {default}"),
            );
            list += &format!("/Common/{side}_{name} {{ context {side}side }} ");
        }
    }
    let proposal = virtual_server(&list) + &profiles;
    let r = merge(BASE, &proposal, None);
    pass(&r);
    assert_eq!(r["generated_rollback"]["command_count"], 5);
    let undo = r["generated_rollback"]["script"].as_str().unwrap();
    assert!(undo.starts_with("delete ltm virtual /Common/store\n"));
    pass(&merge(BASE, &proposal, Some(undo)));
    for line in undo.lines() {
        let missing = undo.replace(&format!("{line}\n"), "");
        let failed = merge(BASE, &proposal, Some(&missing));
        assert_eq!(failed["rollback_gate"]["verified"], false);
        assert_eq!(failed["manual_rollback"]["matches_baseline"], false);
    }
}

#[test]
fn inherited_flags_and_overrides_follow_typed_parents_in_reverse_order() {
    for side in ["client", "server"] {
        let root = format!("{side}ssl");
        let listener = virtual_server(&format!(
            "/Common/aa_parent {{ context {side}side }} /Common/zz_child {{ context {side}side }}"
        ));
        let proposal = profile(
            side,
            "aa_parent",
            &root,
            "server-name store.example.invalid sni-default true",
        ) + &profile(
            side,
            "zz_child",
            "aa_parent",
            "server-name news.example.invalid sni-default false",
        ) + &listener;
        let r = merge(BASE, &proposal, None);
        pass(&r);
        let undo = r["generated_rollback"]["script"].as_str().unwrap();
        let lines: Vec<_> = undo.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[1].ends_with("/Common/zz_child"));
        assert!(lines[2].ends_with("/Common/aa_parent"));
        let wrong = [lines[0], lines[2], lines[1]].join("\n");
        let bad = merge(BASE, &proposal, Some(&wrong));
        assert_eq!(bad["manual_rollback"]["matches_baseline"], false);
        assert_eq!(bad["rollback_gate"]["verified"], false);
        let duplicate = proposal.replace(" sni-default false", "");
        held(&merge(BASE, &duplicate, None), "SNI_MULTIPLE_DEFAULTS");
        let missing = proposal.replace(
            "defaults-from /Common/aa_parent",
            "defaults-from /Common/absent",
        );
        held(&merge(BASE, &missing, None), "SSL_INHERITANCE");
    }
}

#[test]
fn no_recreation_or_detached_profile_only_recovery() {
    let profile = profile(
        "server",
        "named",
        "serverssl",
        "server-name origin.example.invalid",
    );
    let detached = merge(BASE, &profile, None);
    held(&detached, "ROLLBACK_REQUIRED");
    let listener = virtual_server("/Common/named { context serverside }");
    let proposal = format!("{profile}{listener}");
    pass(&merge(BASE, &proposal, None));
    let old = format!("{BASE}{profile}");
    let r = merge(&old, &listener, None);
    pass(&r);
    assert_eq!(
        r["generated_rollback"]["script"],
        "delete ltm virtual /Common/store\n"
    );
    let changed = proposal.replace("origin.", "alternative.");
    let edit = merge(&old, &changed, None);
    held(&edit, "ROLLBACK_REQUIRED");
    let unsupported = verify_config("merge", BASE, &proposal, "", "17.0.0", 0, None, true);
    assert_eq!(unsupported["rollback_gate"]["verified"], false);
}

#[test]
fn detached_named_default_needs_an_attached_new_sibling_on_the_same_side() {
    let primary = profile(
        "client",
        "first",
        "clientssl",
        "server-name east.example.invalid sni-default true",
    );
    let listener = virtual_server("/Common/first { context clientside }");
    let sibling = profile(
        "client",
        "backup",
        "clientssl",
        "server-name west.example.invalid sni-default true",
    );
    let proposal = format!("{primary}{sibling}{listener}");
    let r = merge(BASE, &proposal, None);
    pass(&r);
    assert_eq!(r["generated_rollback"]["command_count"], 3);
    let other = sibling
        .replace("client-ssl", "server-ssl")
        .replace("clientssl", "serverssl");
    held(
        &merge(BASE, &format!("{primary}{other}{listener}"), None),
        "ROLLBACK_REQUIRED",
    );
}

#[test]
fn an_unbound_required_default_is_not_a_second_listener_policy() {
    for side in ["client", "server"] {
        let required = profile(
            side,
            "require",
            &format!("{side}ssl"),
            "server-name site.example.invalid sni-default true sni-require true",
        );
        let bare = virtual_server("");
        let unused = merge(BASE, &format!("{required}{bare}"), None);
        held(&unused, "SNI_DETACHED");
        assert_eq!(unused["forward_status"], "REVIEW");
        let listener = virtual_server(&format!("/Common/require {{ context {side}side }}"));
        pass(&merge(BASE, &format!("{required}{listener}"), None));
        held(&merge(BASE, &required, None), "ROLLBACK_REQUIRED");
    }
}

#[test]
fn a_required_default_can_be_unnamed_without_a_parent_chain() {
    for side in ["client", "server"] {
        for name in ["", "server-name none", "server-name *.example.invalid"] {
            let ssl = profile(
                side,
                "edge",
                &format!("{side}ssl"),
                &format!("{name} sni-default true sni-require true"),
            );
            let listener = virtual_server(&format!("/Common/edge {{ context {side}side }}"));
            pass(&merge(BASE, &format!("{ssl}{listener}"), None));
        }
    }
}

#[test]
fn indistinct_or_mixed_parent_order_requires_a_recheck() {
    let parent = profile(
        "client",
        "parent",
        "clientssl",
        "sni-default true sni-require true",
    );
    let a = profile(
        "client",
        "primary",
        "parent",
        "server-name primary.example.invalid",
    );
    let b = profile(
        "client",
        "other",
        "parent",
        "server-name other.example.invalid sni-default false sni-require false",
    );
    let listener = virtual_server(
        "/Common/primary { context clientside } /Common/other { context clientside }",
    );
    for order in [
        format!("{a}{parent}{b}"),
        format!("{a}{b}{parent}").replace('\n', " "),
    ] {
        let mixed = merge(BASE, &format!("{order}{listener}"), None);
        held(&mixed, "SNI_ORDER_REVIEW");
        assert_eq!(mixed["forward_status"], "REVIEW");
    }
}

#[test]
fn explicit_parent_flags_and_child_overrides_are_checked_on_the_correct_side() {
    for side in ["client", "server"] {
        for name in [
            "",
            "server-name none",
            "server-name root.example.invalid",
            "server-name *.example.invalid",
        ] {
            for require in ["true", "false"] {
                let parent = profile(
                    side,
                    "parent",
                    &format!("{side}ssl"),
                    &format!("{name} sni-default true sni-require {require}"),
                );
                let first = profile(side, "blog", "parent", "server-name blog.example.invalid");
                let second = profile(
                    side,
                    "store",
                    "parent",
                    "server-name store.example.invalid sni-default false sni-require false",
                );
                let listener = virtual_server(&format!(
                    "/Common/blog {{ context {side}side }} /Common/store {{ context {side}side }}"
                ));
                let late = format!("{first}{second}{parent}{listener}");
                let early = format!("{parent}{first}{second}{listener}");
                for (ordered, proposal) in [(true, early), (false, late)] {
                    let r = merge(BASE, &proposal, None);
                    if side == "client" && !ordered {
                        rejection(&r, "SNI_CLIENT_INHERITANCE", "010717e2");
                    } else {
                        pass(&r);
                    }
                }
            }
        }
    }
}

#[test]
fn reused_name_and_unmodeled_server_names_never_prove_a_binding() {
    let listener = virtual_server("/Common/same { context all }");
    let client = profile("client", "same", "clientssl", "");
    let server = profile("server", "same", "serverssl", "");
    rejection(
        &merge(BASE, &format!("{client}{server}{listener}"), None),
        "SSL_PROFILE_IDENTITY",
        "01070293",
    );
    for detached in [
        format!("{client}{server}"),
        profile("server", "clientssl", "serverssl", ""),
        profile("client", "http", "clientssl", ""),
    ] {
        let r = merge(BASE, &detached, None);
        held(&r, "SSL_PROFILE_IDENTITY");
        assert_eq!(r["forward_status"], "REVIEW");
    }
    for bad in [
        "{ unexpected }",
        "weird@host.example.invalid",
        "literal%name",
    ] {
        let malformed = profile("client", "same", "clientssl", &format!("server-name {bad}"));
        held(
            &merge(&format!("{BASE}{malformed}"), &listener, None),
            "SNI_NAME_REVIEW",
        );
        held(
            &merge(BASE, &format!("{malformed}{listener}"), None),
            "SNI_NAME_REVIEW",
        );
    }
}

#[test]
fn rejected_hostname_forms_and_non_default_require_even_without_an_attachment() {
    for side in ["client", "server"] {
        let parent = format!("{side}ssl");
        let listener = virtual_server(&format!("/Common/ours {{ context {side}side }}"));
        for bad in [
            "api*.example.invalid",
            "www.*.invalid",
            "a_b.example.invalid",
            "-bad.example.invalid",
            "one..example.invalid",
            "www.example.invalid.",
        ] {
            let malformed = profile(side, "ours", &parent, &format!("server-name {bad}"));
            rejection(
                &merge(BASE, &malformed, None),
                "SNI_NAME_SYNTAX",
                "0107149f",
            );
            rejection(
                &merge(&format!("{BASE}{malformed}"), &listener, None),
                "SNI_NAME_SYNTAX",
                "0107149f",
            );
        }
        for flags in [
            "sni-require true",
            "sni-require true sni-default false",
            "server-name www.example.invalid sni-require true",
        ] {
            let invalid = profile(side, "ours", &parent, flags);
            rejection(
                &merge(BASE, &invalid, None),
                "SNI_REQUIRE_DEFAULT",
                "0107150a",
            );
            rejection(
                &merge(BASE, &format!("{invalid}{listener}"), None),
                "SNI_REQUIRE_DEFAULT",
                "0107150a",
            );
        }
    }
}

#[test]
fn https_monitor_reference_prevents_premature_server_profile_deletion() {
    let proposal=profile("server","origin","serverssl","server-name store.example.invalid")+
        "ltm monitor https /Common/check { defaults-from /Common/https ssl-profile /Common/origin }\n";
    let profile = "delete ltm profile server-ssl /Common/origin";
    let monitor = "delete ltm monitor https /Common/check";
    let r = merge(BASE, &proposal, Some(&format!("{profile}\n{monitor}\n")));
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert_eq!(r["manual_rollback"]["matches_baseline"], false);
    pass(&merge(
        BASE,
        &proposal,
        Some(&format!("{monitor}\n{profile}\n")),
    ));
}

fn rejection(r: &Value, code: &str, id: &str) {
    held(r, code);
    assert_eq!(r["forward_status"], "FAIL", "{r}");
    let f = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == code)
        .unwrap();
    assert_eq!(f["f5_reference"]["message_id"], id, "{r}");
}

#[test]
fn defaults_and_name_conflicts_cover_both_sides() {
    for side in ["client", "server"] {
        let client = side == "client";
        let first = "server-name store.example.invalid sni-default true";
        let second = "server-name offers.example.invalid sni-default false";
        let proposal = service(side, first, second);
        pass(&merge(BASE, &proposal, None));
        let missing = proposal.replace("sni-default true", "sni-default false");
        let (code, id) = if client {
            ("SNI_MISSING_DEFAULT", "0107149c")
        } else {
            ("SNI_SERVER_MISSING_DEFAULT", "0107180b")
        };
        rejection(&merge(BASE, &missing, None), code, id);
        for name in ["store", "STORE"] {
            let r = merge(BASE, &proposal.replace("offers", name), None);
            if client {
                rejection(&r, "SNI_DUPLICATE_NAME", "0107149e");
            } else {
                held(&r, "SNI_DUPLICATE_NAME");
                assert_eq!(r["forward_status"], "REVIEW");
                assert!(r["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|f| f["code"] != "SNI_DUPLICATE_NAME" || f["f5_reference"].is_null()));
            }
        }
        let anonymous = service(side, "sni-default true", "sni-default false");
        if client {
            rejection(
                &merge(BASE, &anonymous, None),
                "SNI_DUPLICATE_NAME",
                "0107149e",
            );
        } else {
            pass(&merge(BASE, &anonymous, None));
        }
        let implicit = proposal.replace("sni-default true", "sni-default enabled");
        held(&merge(BASE, &implicit, None), "FIELD_VALUE");
        let trailing = proposal.replace("offers.example.invalid", "offers.example.invalid.");
        rejection(&merge(BASE, &trailing, None), "SNI_NAME_SYNTAX", "0107149f");
    }
}

#[test]
fn only_the_attached_default_can_require_sni_on_a_multi_profile_side() {
    for side in ["client", "server"] {
        let name = "server-name store.example.invalid";
        let other = "server-name offers.example.invalid";
        let default = format!("{name} sni-default true sni-require true");
        let require = format!("{other} sni-require true");
        pass(&merge(BASE, &service(side, &default, other), None));
        for first in [
            &default,
            &format!("{name} sni-require true"),
            &name.to_string(),
        ] {
            let invalid = service(side, first, &require);
            rejection(
                &merge(BASE, &invalid, None),
                "SNI_REQUIRE_DEFAULT",
                "0107150a",
            );
        }
        let prior = service(side, &default, other);
        let edit = format!("ltm profile {side}-ssl /Common/second {{ sni-require true }}\n");
        rejection(
            &merge(&format!("{BASE}{prior}"), &edit, None),
            "SNI_REQUIRE_DEFAULT",
            "0107150a",
        );
        let target = verify_config(
            "merge",
            BASE,
            &service(side, &default, &require),
            "",
            "16.1.0",
            0,
            None,
            true,
        );
        assert!(target["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["code"] != "SNI_REQUIRE_DEFAULT"));
    }
}

#[test]
fn undo_existing_listener_first_and_do_not_infer_collection_merge() {
    let prior = format!(
        "{BASE}{}",
        virtual_server("/Common/clientssl { context clientside }")
    );
    let change="create ltm profile client-ssl /Common/alpha defaults-from /Common/clientssl server-name shop.example.invalid sni-default true\n\
                create ltm profile client-ssl /Common/beta defaults-from /Common/clientssl server-name cart.example.invalid sni-default false\n\
                modify ltm virtual /Common/store profiles replace-all-with { /Common/tcp { } /Common/http { } /Common/alpha { context clientside } /Common/beta { context clientside } }\n";
    let r = verify_config("transaction", &prior, change, "", RELEASE, 0, None, true);
    pass(&r);
    let undo = r["generated_rollback"]["script"].as_str().unwrap();
    let lines: Vec<_> = undo.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].starts_with("modify ltm virtual /Common/store profiles replace-all-with"));
    assert!(lines[0].contains("/Common/clientssl { context clientside }"));
    let wrong = [lines[1], lines[0], lines[2]].join("\n");
    let bad = verify_config(
        "transaction",
        &prior,
        change,
        "",
        RELEASE,
        0,
        Some(&wrong),
        true,
    );
    assert_eq!(bad["rollback_gate"]["verified"], false);
    let uncertain = service(
        "client",
        "sni-default true server-name shop.example.invalid",
        "sni-default false server-name cart.example.invalid",
    );
    held(&merge(&prior, &uncertain, None), "COLLECTION_MERGE");
}

#[test]
fn inheritance_changes_recheck_bound_children_without_requiring_a_vip_edit() {
    for side in ["client", "server"] {
        let first = profile(
            side,
            "profile_a",
            &format!("{side}ssl"),
            "server-name blog.example.invalid sni-default true",
        );
        let second = profile(
            side,
            "profile_b",
            "profile_a",
            "sni-default false server-name shop.example.invalid",
        );
        let listener = virtual_server(&format!(
            "/Common/profile_a {{ context {side}side }} /Common/profile_b {{ context {side}side }}"
        ));
        let base = format!("{BASE}{first}{second}{listener}");
        let edit = format!("ltm profile {side}-ssl /Common/profile_a {{ sni-require true }}\n");
        rejection(
            &merge(&base, &edit, None),
            "SNI_REQUIRE_DEFAULT",
            "0107150a",
        );
        let clear = format!("ltm profile {side}-ssl /Common/profile_b {{ sni-require false }}\n");
        let held_edit = merge(&base, &format!("{edit}{clear}"), None);
        assert_eq!(held_edit["forward_status"], "PASS", "{held_edit}");
        held(&held_edit, "ROLLBACK_REQUIRED");
    }
}

#[test]
fn unresolved_chains_or_extra_settings_are_not_new_profile_deletion_candidates() {
    let listener = virtual_server("/Common/front { context clientside }");
    let parent = profile("client", "parent", "front", "sni-default true");
    let front = profile(
        "client",
        "front",
        "parent",
        "server-name store.example.invalid",
    );
    let cycle = merge(BASE, &format!("{front}{parent}{listener}"), None);
    assert_eq!(cycle["rollback_gate"]["verified"], false);
    let unexpected = profile(
        "client",
        "front",
        "clientssl",
        "server-name store.example.invalid sni-default true custom-option enabled",
    );
    let repeated = profile(
        "client",
        "front",
        "clientssl",
        "server-name store.example.invalid sni-default true sni-default true",
    );
    for item in [unexpected, repeated] {
        let r = merge(BASE, &format!("{item}{listener}"), None);
        assert_ne!(r["status"], "PASS");
        assert_eq!(r["rollback_gate"]["verified"], false);
    }
}
