//! Test-only recovery oracle for a fixed, initially empty sandbox.
//! Does not execute commands, model policy behavior, or grant deployment approval.
use ring::digest::{digest, SHA256};
use std::{
    collections::BTreeSet,
    io::{self, Read},
};

const PLAN: &str = "31d4c8538ac14f7881cb46aec4a39ff37d4fec460e7ce8b70bbc22c9fad63ec7";
const WAF: &str = "asm policy /Common/qa_waf";
const DRAFT: &str = "ltm policy /Common/Drafts/qa_bind";
const LIVE: &str = "ltm policy /Common/qa_bind";

fn verify(raw: &str, n: usize, undo: &[String]) -> bool {
    let hash: String = digest(&SHA256, raw.as_bytes())
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    if hash != PLAN || n > 12 {
        return false;
    }
    let (steps, _, _): (Vec<String>, Vec<String>, String) = serde_json::from_str(raw).unwrap();
    let mut resources = BTreeSet::new();
    for (i, cmd) in steps.iter().take(n).enumerate() {
        let key = cmd
            .split_whitespace()
            .skip(1)
            .take(3)
            .collect::<Vec<_>>()
            .join(" ");
        match i {
            1 if key == WAF && resources.contains(WAF) => continue,
            3 if key == DRAFT && resources.remove(DRAFT) => {
                resources.insert(LIVE.to_owned());
                continue;
            }
            1 | 3 => return false,
            _ => {}
        }
        if !cmd.starts_with("create ") || !resources.insert(key) {
            return false;
        }
    }
    for line in undo {
        let Some(key) = line.strip_prefix("delete ") else {
            return false;
        };
        let used = match key {
            WAF => resources.contains(DRAFT) || resources.contains(LIVE),
            LIVE | "ltm pool /Common/qa_origin" => resources.contains("ltm virtual /Common/qa_vip"),
            "net vlan /Common/qa_client" => {
                resources.contains("net self /Common/qa_front")
                    || resources.contains("ltm virtual /Common/qa_vip")
            }
            "net vlan /Common/qa_server" => resources.contains("net self /Common/qa_back"),
            k if k.starts_with("ltm node ") => resources.contains("ltm pool /Common/qa_origin"),
            _ => false,
        };
        if used || !resources.remove(key) {
            return false;
        }
    }
    resources.is_empty()
}

fn main() {
    let mut raw = String::new();
    io::stdin().take(65536).read_to_string(&mut raw).unwrap();
    let (plan, table): (String, Vec<Vec<String>>) = serde_json::from_str(&raw).unwrap();
    if table.len() != 13 { std::process::exit(1); }
    for (n, undo) in table.iter().enumerate() {
        if !verify(&plan, n, undo) { std::process::exit(1); }
        for i in 0..undo.len() {
            let mut damaged = undo.clone();
            damaged.remove(i);
            assert!(!verify(&plan, n, &damaged));
        }
    }
    println!("EMPTY_BASELINE_RECOVERY_ONLY");
}
