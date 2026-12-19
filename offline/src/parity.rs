// Compare forward merge validation only. Rollback and risk are independent
// local decisions. A nonzero transport result is not a native rejection.
use super::*;
use lab::get;
#[derive(Default)]
struct Totals {
    agree_pass: usize,
    agree_reject: usize,
    false_pass: usize,
    false_reject: usize,
    review: usize,
    excluded: usize,
    code_match: usize,
}
fn pct(a: usize, b: usize) -> Option<f64> {
    (b > 0).then(|| ((a as f64 * 10000.0 / b as f64).round()) / 100.0)
}
impl Totals {
    fn add(&mut self, tag: &str, matched: bool) {
        match tag {
            "AGREE_PASS" => self.agree_pass += 1,
            "AGREE_REJECT" => self.agree_reject += 1,
            "FALSE_PASS" => self.false_pass += 1,
            "FALSE_REJECT" => self.false_reject += 1,
            "REVIEW" => self.review += 1,
            _ => self.excluded += 1,
        }
        if matched && tag == "AGREE_REJECT" {
            self.code_match += 1
        }
    }
    fn value(&self) -> Value {
        let n = self.agree_pass + self.agree_reject + self.false_pass + self.false_reject;
        json!({"decisive":n,"reviews":self.review,"excluded":self.excluded,"agree_pass":self.agree_pass,"agree_reject":self.agree_reject,"false_pass":self.false_pass,"false_reject":self.false_reject,"matching_rejection_codes":self.code_match,
    "false_reject_percent_of_decided_native_passes":pct(self.false_reject,self.agree_pass+self.false_reject),"agreement_percent":pct(self.agree_pass+self.agree_reject,n),"decision_coverage_percent":pct(n,n+self.review),"false_pass_percent_of_decided_native_rejections":pct(self.false_pass,self.false_pass+self.agree_reject)})
    }
}
pub(super) fn run(q: &Value, now: u64) -> Value {
    let Some(cases) = q["cases"]
        .as_array()
        .filter(|x| (1..=200).contains(&x.len()))
    else {
        return error("cases", 0, "Provide 1 to 200 paired cases.");
    };
    let mut ids = Set::new();
    let mut unique = Set::new();
    let mut totals = [Totals::default(), Totals::default()];
    let mut by_mode = Map::<(&str, &str, &str), Totals>::new();
    let mut by_release = Map::<(&str, &str), Totals>::new();
    let mut rows = vec![];
    let mut fail = false;
    let mut review = false;
    for c in cases {
        let id = get(c, "id");
        let mode = match c.get("mode") {
            None => "merge",
            Some(v) if v == "merge" => "merge",
            Some(v) if v == "transaction" => "transaction",
            _ => return error("mode", 0, "Expected a merge or transaction."),
        };
        let obs = &c["observation"];
        let release = get(c, "target");
        let origin = get(obs, "source");
        if id.is_empty()
            || id.len() > 96
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            || !ids.insert(id)
            || !matches!(origin, "fixture" | "device")
            || extended::version(release).is_none()
            || c.as_object().is_none_or(|x| {
                x.keys().any(|k| {
                    !matches!(
                        k.as_str(),
                        "id" | "mode"
                            | "base"
                            | "change"
                            | "network"
                            | "target"
                            | "observation"
                            | "alignment_confirmed"
                    )
                })
            })
            || !c["base"].is_string()
            || !c["change"].is_string()
            || c.get("network").is_some_and(|v| !v.is_string())
        {
            return error("cases",0,"Use unique short case IDs, original input texts, numeric targets and device or fixture observations.");
        }
        let device = origin == "device";
        let r = analyze(
            mode,
            get(c, "base"),
            get(c, "change"),
            get(c, "network"),
            release,
            now,
        );
        let h = &r["change_report"]["sha256"];
        let raw = get(obs, "status");
        let code = get(obs, "observed_message_id");
        let offline = get(&r, "forward_status");
        let native = match raw {
            "NATIVE_PASS" if code.is_empty() => "PASS",
            "NATIVE_NONZERO" if messages::lookup(code).is_some() => "FAIL",
            _ => "UNKNOWN",
        };
        let matched = !code.is_empty()
            && r["findings"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|f| f["f5_reference"]["message_id"] == code);
        let reason = if !matches!(offline, "PASS" | "FAIL" | "REVIEW") || !h.is_object() {
            "INPUT_ERROR"
        } else if device
            && (c["alignment_confirmed"] != true
                || obs["target_version"] != release
                || (obs.get("mode").is_some() && obs["mode"] != mode)
                || (mode == "transaction" && (obs["mode"] != mode || obs["unchanged"] != true))
                || obs["unchanged"] == false)
        {
            "ALIGNMENT_UNCONFIRMED"
        } else if device
            && (!obs["fingerprints"].is_object()
                || ["baseline", "proposal", "network"]
                    .iter()
                    .any(|k| obs["fingerprints"][*k] != h[*k]))
        {
            "INPUT_MISMATCH"
        } else if native == "UNKNOWN" {
            "INCONCLUSIVE_NATIVE"
        } else if !unique.insert((
            origin,
            mode,
            extended::version(release).unwrap(),
            h["baseline"].clone().to_string(),
            h["proposal"].to_string(),
            h["network"].to_string(),
        )) {
            "DUPLICATE_PAIR"
        } else {
            ""
        };
        let tag = if !reason.is_empty() {
            "EXCLUDED"
        } else {
            match (offline, native) {
                ("PASS", "PASS") => "AGREE_PASS",
                ("FAIL", "FAIL") => "AGREE_REJECT",
                ("PASS", "FAIL") => "FALSE_PASS",
                ("FAIL", "PASS") => "FALSE_REJECT",
                _ => "REVIEW",
            }
        };
        totals[usize::from(device)].add(tag, matched);
        by_mode
            .entry((origin, release, mode))
            .or_default()
            .add(tag, matched);
        by_release
            .entry((origin, release))
            .or_default()
            .add(tag, matched);
        fail |= matches!(tag, "FALSE_PASS" | "FALSE_REJECT");
        review |= matches!(tag, "EXCLUDED" | "REVIEW");
        rows.push(json!({"id":id,"mode":mode,"message_category":messages::lookup(code),"source":origin,"target":release,"prediction":offline,"native":native,"classification":tag,"exclusion":reason,"message_match":matched&&tag=="AGREE_REJECT","rollback_gate":r["rollback_gate"]["status"],"decision":r["change_report"]["decision"]}))
    }
    let device = totals[1].value();
    let status = if fail {
        "FAIL"
    } else if review || device["decisive"] == 0 {
        "REVIEW"
    } else {
        "PASS"
    };
    json!({"operation":"parity","status":status,"device":device,"fixture":totals[0].value(),"by_mode":by_mode.iter().map(|((origin,release,mode),v)|json!({"source":origin,"target":release,"mode":mode,"metrics":v.value()})).collect::<Vec<_>>(),"by_release":by_release.iter().map(|((origin,v),t)|json!({"source":origin,"target":v,"metrics":t.value()})).collect::<Vec<_>>(),"cases":rows,"native_verified":false,
 "scope":"Forward merge and transaction decisions only. Observations are caller supplied. Device metrics require confirmed alignment and matching fingerprints. Fixtures never count as device evidence. Agreement applies only to this sample."})
}
