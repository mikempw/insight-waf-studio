//! Normalize only the scoped recursive LTM listing shape observed on the VE.
//! Keep the original input for profile and report fingerprints.
use crate::checks::absolute;
use std::borrow::Cow;

pub(crate) fn scoped(input: &str) -> Cow<'_, str> {
    let mut output = String::with_capacity(input.len());
    let mut kind = "";
    let mut members = false;
    for line in input.lines() {
        let parts: Vec<_> = line.split_ascii_whitespace().take(5).collect();
        if line.is_empty() {
            output.push('\n');
            continue;
        }
        if kind.is_empty() {
            let ["ltm", object @ ("pool" | "node" | "virtual"), name, "{"] = parts.as_slice() else {
                return Cow::Borrowed(input);
            };
            if !name.starts_with("Common/") || !absolute(&format!("/{name}")) {
                return Cow::Borrowed(input);
            }
            kind = object;
            output.push_str(&format!("ltm {kind} /{name} {{\n"));
            continue;
        }
        if line == "}" {
            kind = "";
            members = false;
        } else if !line.starts_with("    ") {
            return Cow::Borrowed(input);
        } else if kind == "pool" && line == "    members {" {
            members = true;
        } else if line == "    }" {
            members = false;
        } else if let [name, "{"] = parts.as_slice() {
            if members && line.starts_with("        Common/") && absolute(&format!("/{name}")) {
                let id = match name.strip_suffix(":pcsync-https") {
                    Some(host) => format!("{host}:8443"),
                    None => name.to_string(),
                };
                output.push_str(&format!("        /{id} {{\n"));
                continue;
            }
        } else if let [field, value] = parts.as_slice() {
            if matches!((kind, *field), ("pool", "monitor") | ("virtual", "pool" | "destination"))
                && line.starts_with(&format!("    {field} Common/"))
                && absolute(&format!("/{value}"))
            {
                output.push_str(&format!("    {field} /{value}\n"));
                continue;
            }
        }
        output.push_str(line);
        output.push('\n');
    }
    if kind.is_empty() { Cow::Owned(output) } else { Cow::Borrowed(input) }
}

#[test]
fn scoped_priority_matches_the_numeric_edit_without_replacing_monitor_state() {
    let base = "ltm node Common/a {
    address 198.18.78.5
}
ltm pool Common/p {
    members {
        Common/a:pcsync-https {
            address 198.18.78.5
            priority-group 5
            session monitor-enabled
            state up
        }
    }
    monitor Common/http
}
";
    let change = "modify ltm pool /Common/p members modify { /Common/a:8443 { priority-group 15 } }";
    let verify = |text: &str, target| crate::verify_config("transaction", text, change, "", target, 0, None, true);
    let result = verify(base, "17.5.1.6");
    assert_eq!(result["rollback_gate"]["verified"], true, "{result}");
    assert_eq!(result["generated_rollback"]["script"], format!("{}\n", change.replace("15", "5")));
    for result in [verify(base, "17.1.0"), verify(&base.replace("pcsync-https", "unknown"), "17.5.1.6"),
        verify(&base.replace("Common/", "Other/"), "17.5.1.6")] {
        assert_ne!(result["rollback_gate"]["verified"], true);
    }
}
