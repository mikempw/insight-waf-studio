//! Native review-only entry point for systems without the Unix lab CLI.
use bigip_offline::{job, LIMIT};
use std::{env, io::{self, Read}, process::ExitCode, time::{SystemTime, UNIX_EPOCH}};

fn main() -> ExitCode {
    if !env::args().skip(1).eq(["review", "-"]) {
        return ExitCode::from(3);
    }
    let mut input = String::new();
    if io::stdin().take(LIMIT as u64 + 1).read_to_string(&mut input).is_err() {
        return ExitCode::from(3);
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let result = job(&input, now);
    println!("{result}");
    ExitCode::from(match result["status"].as_str() {
        Some("PASS") => 0,
        Some("FAIL") => 1,
        Some("REVIEW") => 2,
        _ => 3,
    })
}
