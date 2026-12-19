// Deterministic synthetic fixtures. Never create a device observation.
use super::*;
fn example(i: usize) -> Value {
    let tag = i + 1;
    let p = format!("/Common/p{tag}");
    let q = format!("/Common/b{tag}");
    let v = format!("/Common/v{tag}");
    let node = format!("/Common/n{tag}");
    let addr = format!("198.18.{}.{}", i / 250 % 256, i % 250 + 1);
    let target = ["17.5.1.6", "17.1.3", "16.1.5", "15.1.10"][i / 10 % 4];
    let base=format!("#TMSH-VERSION: {target}\nltm node {node} {{ address {addr} connection-limit 10 }}\nltm pool {p} {{ monitor /Common/http members {{ {node}:80 {{ address {addr} }} }} }}\nltm pool {q} {{ monitor /Common/tcp }}\nltm virtual {v} {{ destination /Common/{addr}:80 ip-protocol tcp pool {p} }}\nltm virtual /Common/other{tag} {{ destination /Common/{addr}:81 ip-protocol tcp pool {q} }}\n");
    let (mode,change,expected,category)=match i%10{
 0=>("merge",format!("ltm pool {p} {{ monitor /Common/tcp }}"),"PASS","monitor"),
 1=>("merge",format!("ltm virtual {v} {{ destination /Common/{addr}:81 }}"),"FAIL","listener-conflict"),
 2=>("transaction",format!("modify ltm virtual {v} pool {q}\nmodify ltm pool {p} monitor /Common/tcp"),"PASS","pool-switch"),
 3=>("transaction",format!("modify ltm virtual {v} pool /Common/missing{tag}"),"FAIL","missing-pool"),
 4=>("merge",format!("ltm node {node} {{ connection-limit {} }}",50+i),"PASS","limit"),
 5=>("transaction",format!("delete ltm pool {p}"),"FAIL","used-pool"),
 6=>("transaction",format!("create ltm pool /Common/green{tag} monitor /Common/http\nmodify ltm virtual {v} pool /Common/green{tag}"),"PASS","create-and-attach"),
 7=>("transaction",format!("create ltm pool {p} monitor /Common/tcp"),"FAIL","duplicate"),
 8=>("transaction",format!("modify ltm node {node} connection-limit {}\nmodify ltm pool {q} monitor /Common/http",100+i),"PASS","multi-edit"),
 _=>("transaction",format!("modify ltm pool {q} monitor /Common/http\ndelete ltm pool /Common/absent{tag}"),"FAIL","interrupted")
 };
    json!({"operation":"verify","base":base,"mode":mode,"change":change,"target":target,"expected":expected,"category":category})
}
pub fn execute(count: &str, rest: &[String]) -> Result<Value, Value> {
    let bad = || {
        error(
            "synthetic",
            0,
            "Use synthetic COUNT [--case INDEX]. Choose 1 to 10000 and a 1-based index.",
        )
    };
    let count = count
        .parse::<usize>()
        .ok()
        .filter(|v| (1..=10000).contains(v))
        .ok_or_else(bad)?;
    if let [flag, index] = rest {
        if flag != "--case" {
            return Err(bad());
        }
        let i = index
            .parse::<usize>()
            .ok()
            .filter(|v| (1..=count).contains(v))
            .ok_or_else(bad)?;
        let mut job = example(i - 1);
        for k in ["category", "expected"] {
            job.as_object_mut().unwrap().remove(k);
        }
        return Ok(job);
    }
    if !rest.is_empty() {
        return Err(bad());
    }
    let mut misses = vec![];
    let mut verified = 0;
    let mut rejected = 0;
    let mut events = 0;
    let mut groups = std::collections::BTreeMap::new();
    let mut recovered = 0;
    for i in 0..count {
        let mut q = example(i);
        let group = q["category"].take();
        let expected = q["expected"].take();
        q.as_object_mut().unwrap().remove("category");
        q.as_object_mut().unwrap().remove("expected");
        let r = bigip_offline::dispatch(&q, 1800000000);
        let ok = if expected == "PASS" {
            let pass = r["status"] == "PASS"
                && r["rollback_gate"]["verified"] == true
                && r["generated_rollback"]["matches_baseline"] == true;
            verified += usize::from(pass);
            pass
        } else {
            let fail = r["status"] == "FAIL" && r["change_report"]["decision"] == "BLOCK";
            rejected += usize::from(fail);
            fail
        };
        let mut good = ok;
        if q["mode"] == "transaction" && q["change"].as_str().unwrap().contains('\n') {
            q["operation"] = json!("recovery");
            q["execution"] = json!("sequential");
            q["fail_before"] = json!(2);
            q.as_object_mut().unwrap().remove("mode");
            let rec = bigip_offline::dispatch(&q, 1800000000);
            events += 1;
            let clean = rec["decision"] == "BLOCK"
                && rec["accepted"] == 1
                && rec["recovery"]["matches_baseline"] == true
                && rec["recovery"]["command_count"] == 1;
            good &= clean;
            recovered += usize::from(clean);
        }
        let row = groups
            .entry(group.as_str().unwrap().to_string())
            .or_insert([0, 0]);
        row[0] += 1;
        row[1] += i32::from(good);
        if !good && misses.len() < 20 {
            misses.push(json!({"case":i+1,"expected":expected,"observed":r["status"],"rollback":r["rollback_gate"]["status"]}))
        }
    }
    Ok(
        json!({"operation":"synthetic","status":if misses.is_empty(){"PASS"}else{"FAIL"},"source":"fixture","count":count,"verified_rollbacks":verified,"expected_rejections_blocked":rejected,"injected_interruptions":events,"recovered":recovered,"by_family_total_and_matched":groups,"first_mismatches":misses,"sent":0,"native_verified":false,"native_agreement":null}),
    )
}
