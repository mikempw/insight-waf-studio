"""Exercise the actual verification dialog and bundled dashboard with networking disabled."""
import os
from pathlib import Path
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright, expect

public = Path(__file__).resolve().parents[1] / "public"
html = (public / "index.html").read_text(encoding="utf8").replace('/app.mjs', '/test.mjs')
bootstrap = """import {verification} from './verification.mjs';
verification({$:id=>document.getElementById(id),work:{state:()=>({})}});
document.getElementById('openVerify').click();"""

def route(request):
    parsed = urlparse(request.request.url)
    if parsed.netloc != "studio.invalid" or request.request.method != "GET":
        return request.abort()
    path = parsed.path
    if path == "/":
        request.fulfill(content_type="text/html", body=html)
    elif path == "/test.mjs":
        request.fulfill(content_type="text/javascript", body=bootstrap)
    elif ("/" not in path[1:] and path.endswith((".mjs", ".js", ".css"))
          and (public / path[1:]).is_file()):
        request.fulfill(content_type="text/css" if path.endswith("css") else "text/javascript",
                        body=(public / path[1:]).read_bytes())
    else:
        request.abort()

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ["BROWSER"])
    page = browser.new_page()
    page.set_default_timeout(4000)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.route("**/*", route)
    page.goto("https://studio.invalid/")
    page.locator("#vBatch").fill("sample draft")
    page.locator("[data-v=vQualification]").click()
    panel = page.locator("#vQualification")
    count = panel.locator(":scope > [role=status]")
    empty = ("0 of 0 cases shown · No matching records in this platform scope. Clear the filters or change the platform. "
             "An empty search gives no appliance verdict.")
    expect(count).to_have_text("25 of 1410 cases shown")
    expect(panel).to_contain_text("993 of 1066")
    panel.get_by_role("button",name="Show VE reviews").click()
    expect(count).to_have_text("25 of 73 cases shown")
    panel.get_by_label("Outcome").select_option("All cases")
    panel.get_by_label("Platform").select_option("All evidence")
    expect(count).to_have_text("25 of 1411 cases shown")
    panel.get_by_label("Platform").select_option("Hardware only")
    expect(count).to_have_text("1 of 1 cases shown")
    panel.get_by_label("Platform").select_option("VE scope")
    expect(count).to_have_text("25 of 1410 cases shown")
    for query, label in [("NTP server list", "VE setting restored"),
                         ("empty analytics global-settings entry", "Recovery requires review"),
                         ("empty sys provision sslo entry", "Recovery requires review")]:
        panel.get_by_label("Search evidence").fill(query)
        expect(count).to_have_text("1 of 1 cases shown")
        panel.locator("[data-qualification-results] > details > summary").first.click()
        expect(panel).to_contain_text(label)
        expect(panel).to_contain_text("Deployment is blocked.")
    panel.get_by_label("Search evidence").fill("")
    panel.locator(":scope > details > summary").filter(has_text="Recorded TMM traffic").click()
    panel.get_by_text("LTM · Standalone and canary recovery", exact=True).click()
    expect(panel.get_by_text("The normal standalone, canary and follower", exact=False)).to_be_visible()
    expect(panel.get_by_text("16 HTTP 503 responses", exact=False)).to_have_count(2)
    panel.locator(":scope > details > summary").filter(has_text="Recorded TMM traffic").click()
    methods = page.evaluate("""async () => {
      const {rows}=(await import('/qualification-data.mjs')).default;
      return ['live','transaction','unchanged','verify-only'].map(method=>rows.filter(row=>(row.platformExercise?.outcome??row.nativeRecovery?.method)===method).length)
        .concat(rows.filter(row=>row.hiddenNamespace).length,3,2);
    }""")
    for label, total in zip(["Live recovery", "Validate and discard", "Already configured", "Verify-merge only", "Readback unavailable", "Restored setting", "Residual configuration"], methods):
        panel.get_by_label("VE recovery").select_option(label)
        expect(count).to_have_text(f"{min(25,total)} of {total} cases shown" if total else empty)
        panel.get_by_label("Outcome").select_option("Verified rollback")
        if label == "Live recovery":
            expect(count).to_have_text("25 of 369 cases shown")
            panel.locator("[data-qualification-results] > details > summary").first.click()
            expect(panel).to_contain_text("The generated inverse also restored the offline baseline")
        else:
            expect(count).to_have_text(empty)
        panel.get_by_label("Outcome").select_option("All cases")
    if methods[4]:
        panel.get_by_label("VE recovery").select_option("Readback unavailable")
        panel.locator("[data-qualification-results] > details > summary").first.click()
        panel.get_by_role("button", name="View provisioned recovery").first.click()
        expect(panel).to_contain_text("This result applies only to that provisioning.")
    panel.get_by_label("VE recovery").select_option("All methods")
    panel.get_by_label("Outcome").select_option("No structural replay")
    expect(count).to_have_text("7 of 7 cases shown")
    expect(panel.get_by_text("Synthetic checkpoint matched", exact=False)).to_have_count(7)
    expect(panel.get_by_text("Restored prior settings.", exact=False)).to_have_count(7)
    panel.get_by_label("Outcome").select_option("Synthetic checkpoint match")
    expect(count).to_have_text("25 of 1066 cases shown")
    panel.get_by_label("Outcome").select_option("All cases")
    actions = panel.get_by_label("Review action")
    for label, total in [("Verified alternative", 47), ("Check object visibility", 17),
                         ("Check settings recovery", 7), ("Test credentials separately", 2)]:
        actions.select_option(label)
        expect(count).to_have_text(f"{min(total,25)} of {total} cases shown")
        if label == "Verified alternative":
            panel.locator("[data-qualification-results] > details > summary").first.click()
            expect(panel).to_contain_text("The original remains under review.")
            panel.get_by_text("View alternative rollback",exact=True).first.click()
            expect(panel.locator("pre").first).to_contain_text("delete ")
            panel.get_by_label("Outcome").select_option("Verified rollback")
            expect(count).to_have_text(empty)
            panel.get_by_label("Outcome").select_option("All cases")
    actions.select_option("All actions")
    panel.get_by_label("Outcome").select_option("Checkpoint under review")
    expect(count).to_have_text("25 of 73 cases shown")
    panel.get_by_label("Platform").select_option("Hardware only")
    expect(count).to_have_text(empty)
    panel.get_by_label("Platform").select_option("All evidence")
    panel.get_by_label("Outcome").select_option("Accepted under review")
    expect(count).to_have_text("25 of 74 cases shown")
    panel.get_by_role("button", name="Show more").click()
    expect(count).to_have_text("50 of 74 cases shown")
    panel.get_by_role("button", name="Show more").click()
    expect(count).to_have_text("74 of 74 cases shown")
    expect(panel.get_by_text("RC.87 recorded merge check", exact=True)).to_have_count(74)
    expect(panel.get_by_text("RC.88 VE validation", exact=True)).to_have_count(73)
    expect(panel.get_by_text("Alternative service checks", exact=True)).to_have_count(47)
    expect(panel.get_by_text("Different provisioning only.", exact=False)).to_have_count(21)
    expect(panel.get_by_text("Rate enforcement requires live counters.", exact=False)).to_have_count(18)
    expect(panel.get_by_text("The routing model could not establish a WAF decision.", exact=False)).to_have_count(18)
    expect(panel.get_by_text("The original module mix was unavailable.", exact=False)).to_have_count(21)
    expect(panel.get_by_text("Customer credentials were not tested.", exact=False)).to_have_count(3)
    expect(panel.get_by_text("Offline recovery requires this exact original setting", exact=True)).to_have_count(3)
    expect(panel.get_by_text("Already enabled in the recorded lab", exact=True)).to_have_count(2)
    expect(panel.get_by_text("Conditional analytics recovery", exact=True)).to_have_count(1)
    expect(panel.get_by_text("Plan recovery from the original configuration", exact=True)).to_have_count(19)
    expect(panel.get_by_text("RC.88 lab readback for ", exact=False)).to_have_count(19)
    panel.get_by_label("Outcome").select_option("Structural match only")
    expect(count).to_have_text("25 of 66 cases shown")
    panel.get_by_label("Outcome").select_option("No structural replay")
    expect(count).to_have_text("8 of 8 cases shown")
    panel.get_by_label("Outcome").select_option("Accepted under review")
    panel.get_by_label("Workflow").select_option("AFM + LTM")
    expect(count).to_have_text(empty)
    panel.get_by_label("Outcome").select_option("Rejected")
    panel.get_by_role("searchbox").fill("01070712")
    expect(count).to_have_text("8 of 8 cases shown")
    panel.locator("[data-qualification-results] > details > summary").first.click()
    assert "rc30-firewall-retests" in panel.inner_text()
    assert "Correction accepted under matching conditions" in panel.inner_text()
    panel.get_by_role("button",name="View corrected case").first.click()
    assert "ACCEPTED / PASS" in panel.inner_text()
    panel.get_by_label("Workflow").select_option("All workflows")
    panel.get_by_role("searchbox").fill("rc41-link")
    expect(count).to_have_text("2 of 2 cases shown")
    page.locator("[data-v=vConfig]").click()
    expect(page.locator("#vBatch")).to_have_value("sample draft")
    page.locator("#vBatch").fill("create apm profile access /Common/qa_ap access-policy /Common/qa_policy\ndelete apm profile access /Common/qa_ap")
    page.locator("#vRun").click()
    expect(page.locator("#vState")).to_have_text("Separate rollback required")
    expect(page.locator("#vInputError")).to_contain_text("01070295")
    expect(page.locator("#vSaveUndo")).to_be_disabled()
    # Reproduce the live VE rejection and its correction with the shipping worker.
    page.locator("#vFile").set_input_files(dict(name="empty.conf", mimeType="text/plain",
        buffer=b"sys global-settings { hostname lab.example.invalid }\n"))
    expect(page.locator("#vBaseline")).to_contain_text("empty.conf")
    batch = ("create ltm node /Common/rc45_node address 192.0.2.81\n"
             "create ltm node /Common/rc45_duplicate address 192.0.2.81")
    page.locator("#vBatch").fill(batch)
    page.locator("#vRun").click()
    expect(page.locator("#vState")).to_have_text("Change blocked")
    expect(page.locator("#vReview")).to_contain_text("Reuse the existing node")
    expect(page.locator("#vSaveUndo")).to_be_disabled()
    page.locator("[data-v=vConfig]").click()
    page.locator("#vBatch").fill(batch[:-1] + "2")
    page.locator("#vRun").click()
    # The modeled correction restores the baseline. An unrecorded batch
    # must still report an unknown MCPD verdict.
    expect(page.locator("#vState")).to_have_text("Review needed")
    expect(page.locator("#vReview")).to_contain_text("MCPD result unknown")
    expect(page.locator("#vReview")).to_contain_text("The generated reverse batch restored the modeled configuration")
    expect(page.locator("#vSaveUndo")).to_be_enabled()
    expect(page.locator("#vScript")).to_contain_text("delete ltm node /Common/rc45_duplicate")
    results = page.evaluate(r"""async () => {
      const worker=new Worker('/offline-worker.js');
      const base='sys ntp { servers { old.example.invalid } }\n';
      const change='sys ntp { servers { time.example.invalid } }\n';
      const retained='ltm node /Common/retained_rc44 { address 192.0.2.241 }';
      const run=(before,after)=>new Promise((resolve,reject)=>{
        worker.onmessage=e=>resolve(e.data);
        worker.onerror=reject;
        worker.postMessage({mode:13,strict:true,base:base+retained,change,
          network:before+retained,target:after+retained});
      });
      try {
        return [await run(base,change),await run(change,change),await run(base,base)];
      } finally { worker.terminate() }
    }""")
    assert [r["reason"] for r in results] == ["MATCH", "BASELINE_DRIFT", "POST_CHANGE_DRIFT"]
    assert [r["status"] for r in results] == ["REVIEW", "FAIL", "FAIL"]
    assert all(not r["native_verified"] and not r["rollback_gate"]["verified"] for r in results)
    # Synthetic records exercise both display branches even in partial evidence builds.
    page.locator("[data-v=vQualification]").click()
    page.evaluate("""async () => {
      const {dashboard}=await import('/qualification.mjs');
      const data=(await import('/qualification-data.mjs')).default;
      const held=data.rows.find(r=>r.structural===true);
      const live={...held,nativeRecovery:{method:'live',objects:2}};
      dashboard(document.getElementById('vQualification'),{...data,rows:[
        live,{...held,nativeRecovery:{method:'transaction',objects:1}},
        {...held,nativeRecovery:{method:'live',objects:0}},
        {...live,sources:[['VCMP','fixture','hardware']]},
        {...live,verdict:'PASS',rollback:1},
        {...live,status:'MCPD_REJECTED'}
      ]});
    }""")
    for label, outcome in [("Live recovery", "read back 2 objects, removed them and confirmed the baseline matched"),
                           ("Validate and discard", "1 object together in one transaction")]:
        panel.get_by_label("VE recovery").select_option(label)
        expect(count).to_have_text("1 of 1 cases shown")
        panel.locator("[data-qualification-results] > details > summary").first.click()
        expect(panel).to_contain_text(outcome)
        expect(panel).to_contain_text("Strict offline rollback still requires review. Deployment remains blocked.")
    expect(panel).to_contain_text("Live restoration remains untested.")
    assert not errors, errors
    browser.close()
    print("Qualification navigation, filtering and draft preservation passed")
