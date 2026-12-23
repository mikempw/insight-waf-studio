use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname lab.example.invalid }\n";
const SETUP: &str = "create net vlan /Common/qa_edge interfaces add { 1.1 { untagged } }\ncreate net self /Common/qa_local address 198.51.100.9/24 vlan /Common/qa_edge allow-service none";
const ROUTE: &str = "create net route /Common/qa_route network 203.0.113.0/24 gw 198.51.100.1";
const RD: &str = "create net route-domain /Common/qa_rd id 82";
const UNDO: &str = "delete net route /Common/qa_route\ndelete net self /Common/qa_local\ndelete net vlan /Common/qa_edge\n";

fn tx(text: &str) -> Value {
    verify_config("transaction", BASE, text, "", "17.5.1.6", 0, None, true)
}

#[test]
fn distinct_route_and_domain_undo() {
    for (commands, undo) in [
        (format!("{SETUP}\n{ROUTE}"), UNDO),
        (RD.to_owned(), "delete net route-domain /Common/qa_rd\n"),
    ] {
        let r = tx(&commands);
        assert_eq!(r["status"], "PASS", "{}", r["findings"]);
        assert_eq!(r["generated_rollback"]["script"], undo);
        assert_eq!(r["generated_rollback"]["matches_baseline"], true);
        assert_eq!(r["native_verified"], false);
        let clean = tx(&format!("{commands}\n{undo}"));
        assert_eq!(clean["status"], "PASS", "{}", clean["findings"]);
        assert_eq!(clean["change_report"]["decision"], "NO_CHANGE");
        assert_eq!(clean["rollback_gate"]["verified"], false);
    }
}
#[test]
fn route_requires_connected_vlan_and_distinct_gateway() {
    for text in [
        ROUTE.to_owned(),
        format!("{SETUP}\n{ROUTE}\ndelete net self /Common/qa_local"),
        format!("{SETUP}\n{ROUTE}\n{}", ROUTE.replace("qa_route", "another")),
        format!(
            "{SETUP}\n{}\n{ROUTE}",
            SETUP
                .lines()
                .last()
                .unwrap()
                .replace("qa_local", "qa_other")
                .replace(".9/", ".10/")
        ),
        format!("{SETUP}\n{ROUTE} interface /Common/qa_edge"),
        format!("{SETUP}\n{ROUTE}\nmodify net route /Common/qa_route gw 198.51.100.5"),
    ] {
        assert_ne!(tx(&text)["status"], "PASS", "{text}");
    }
    for gateway in [
        "198.51.100.0",
        "198.51.100.255",
        "198.51.100.9",
        "203.0.113.7",
        "192.0.2.1",
        "198.51.100.1%3",
        "invalid",
    ] {
        let bad = ROUTE.replace("198.51.100.1", gateway);
        assert_eq!(
            tx(&format!("{SETUP}\n{bad}\n{UNDO}"))["status"],
            "FAIL",
            "{gateway}"
        );
    }
}
#[test]
fn bound_route_and_domain_shapes() {
    for n in [
        "0.0.0.0/0",
        "203.0.113.1/24",
        "203.0.113.0/024",
        "203.0.113.0/33",
        "ff00::/8",
        "203.0.113.0%3/24",
    ] {
        assert_eq!(
            tx(&format!("{SETUP}\n{}", ROUTE.replace("203.0.113.0/24", n)))["status"],
            "FAIL"
        );
    }
    for t in [
        RD.replace("82", "0"),
        RD.replace("82", "082"),
        format!(
            "{RD}\n{}\ndelete net route-domain /Common/other",
            RD.replace("qa_rd", "other")
        ),
        RD.replace("82", "65536"),
        RD.replace("qa_rd", "0"),
        format!("{RD}\n{}", RD.replace("qa_rd", "other")),
        format!("{RD} strict enabled"),
    ] {
        assert_ne!(tx(&t)["status"], "PASS", "{t}");
    }
    for t in [RD.to_owned(), format!("{SETUP}\n{ROUTE}")] {
        assert_ne!(
            verify_config("transaction", BASE, &t, "", "17.5.1.5", 0, None, true)["status"],
            "PASS"
        );
    }
}
#[test]
fn preexisting_route_cannot_be_removed_or_edited() {
    let network="net vlan /Common/qa_edge { }\nnet self /Common/qa_local { address 198.51.100.9/24 vlan /Common/qa_edge allow-service none }\n";
    let r = verify_config(
        "transaction",
        BASE,
        ROUTE,
        network,
        "17.5.1.6",
        0,
        None,
        true,
    );
    assert_eq!(r["status"], "PASS", "{}", r["findings"]);
    assert_eq!(
        r["generated_rollback"]["script"],
        "delete net route /Common/qa_route\n"
    );
    let old =
        format!("{network}net route /Common/qa_route {{ network 203.0.113.0/24 gw 198.51.100.1 }}");
    for cmd in [
        "delete net route /Common/qa_route",
        "modify net route /Common/qa_route gw 198.51.100.5",
        "delete net self /Common/qa_local",
    ] {
        assert_ne!(
            verify_config("transaction", BASE, cmd, &old, "17.5.1.6", 0, None, true)["status"],
            "PASS"
        );
    }
}
