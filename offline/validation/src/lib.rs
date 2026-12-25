//! Native forward predictions. Never issue a device verdict or a recovery receipt.
use serde_json::{json, Value};
mod administration;
mod compatibility;
mod deferred;
mod dual;
mod edge;
mod firewall;
mod firewall_ports;
mod gateways;
mod iroutes;
mod methods;
mod negative;
mod paired;
mod persistence;
mod positive;
mod routing;
mod selection;
mod snat;
mod sni;
mod sites;
mod access;
mod waf;
pub const MAX: usize = 32 * 1024 * 1024;
pub const VERSION: &str = "17.5.1.6";

pub fn predict(base: &str, change: &str) -> Option<Value> {
    if [base, change]
        .iter()
        .any(|s| s.len() > MAX || s.trim().is_empty() || s.contains('\0'))
    {
        return None;
    }
    let tx = bigip_offline::verify_config("merge", base, change, "", VERSION, 0, None, true);
    if tx["mode"] != "merge"
        || tx["strict"] != true
        || tx["target_version"] != VERSION
        || tx["native_verified"] != false
        || tx["status"] != tx["forward_status"]
    {
        return None;
    }
    let report = &tx["change_report"];
    if report["status"] != tx["status"]
        || report["sha256"]["baseline"].as_str()?.len() != 64
        || report["sha256"]["proposal"].as_str()?.len() != 64
    {
        return None;
    }
    let findings = tx["findings"].as_array()?;
    let codes: Vec<_> = findings
        .iter()
        .map(|f| f["code"].as_str())
        .collect::<Option<_>>()?;
    let reviewed=match tx["status"].as_str()? {
        "FAIL"=>json!({"prediction":"REJECTION_RISK","code":"STRICT_FAILURE","action":"Resolve the blocking findings and verify the complete change again."}),
        "PASS" if tx["rollback_gate"]["verified"]==true && findings.is_empty()=>
          compatibility::risk(change).or_else(||gateways::classify(&tx,base,change,&codes))
          .unwrap_or_else(||json!({"prediction":"MODELED_PASS","code":"STRICT_PASS","action":"Check deployment dependencies and service behavior separately."})),
        "REVIEW" if tx["rollback_gate"]["verified"]==false =>compatibility::risk(change)
          .or_else(||compatibility::setting(base,change,&codes))
          .or_else(||compatibility::listener(base,change,&codes))
          .or_else(||compatibility::property(base,change))
          .or_else(||deferred::classify(base,change))
          .or_else(||sni::classify(&tx,base,change,&codes))
          .or_else(||access::classify(&tx,base,change,&codes))
          .or_else(||edge::classify(&tx,base,change,&codes))
          .or_else(||sites::classify(&tx,base,change,&codes))
          .or_else(||persistence::classify(&tx,base,change,&codes))
          .or_else(||dual::classify(&tx,base,change,&codes))
          .or_else(||firewall::classify(&tx,base,change,&codes))
          .or_else(||firewall_ports::classify(&tx,base,change,&codes))
          .or_else(||gateways::classify(&tx,base,change,&codes))
          .or_else(||waf::classify(&tx,base,change,&codes))
          .or_else(||iroutes::classify(&tx,base,change,&codes))
          .or_else(||methods::classify(&tx,base,change,&codes))
          .or_else(||routing::classify(&tx,base,change,&codes))
          .or_else(||administration::classify(&tx,base,change,&codes))
          .or_else(||negative::classify(&tx,change))
          .or_else(||selection::classify(&tx,base,change,&codes))
          .or_else(||positive::monitor_alias(&tx,base,change,&codes))
          .or_else(||positive::monitor_cadence(&tx,base,change,&codes))
          .or_else(||positive::classify(&tx,change))
          .or_else(||paired::classify(&tx,base,change)).unwrap_or_else(||json!({"prediction":"UNKNOWN","code":"INCOMPLETE_COVERAGE","action":"Check unsupported properties and the complete baseline in a sandbox."})),
        _=>return None
    };
    Some(
        json!({"schema":"studio/merge-prediction-v1","version":VERSION,"build":"0.0.25",
        "strict":tx["status"],"findings":codes,"baseline":report["sha256"]["baseline"],
        "proposal":report["sha256"]["proposal"],"result":reviewed,
        "nativeVerified":false,"deploymentEnabled":false,"eligible":false}),
    )
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::*;
    use std::cell::RefCell;
    thread_local! {static IO:RefCell<Vec<u8>>=const{RefCell::new(Vec::new())};}
    #[no_mangle]
    pub extern "C" fn input_buffer(len: usize) -> *mut u8 {
        if len == 0 || len > 2 * MAX {
            return std::ptr::null_mut();
        }
        IO.with(|cell| {
            let mut buf = cell.borrow_mut();
            buf.clear();
            buf.resize(len, 0);
            buf.as_mut_ptr()
        })
    }
    #[no_mangle]
    pub extern "C" fn predict_merge(split: usize) -> usize {
        IO.with(|cell| {
            let mut buf = cell.borrow_mut();
            let result = std::str::from_utf8(&buf)
                .ok()
                .and_then(|s| s.split_at_checked(split))
                .and_then(|(base, change)| predict(base, change));
            *buf = serde_json::to_vec(&result).unwrap_or_default();
            buf.len()
        })
    }
    #[no_mangle]
    pub extern "C" fn output_buffer() -> *const u8 {
        IO.with(|cell| cell.borrow().as_ptr())
    }
}
