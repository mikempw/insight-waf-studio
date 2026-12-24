"""Local-only Chrome walkthrough. Uses real bundled WebAssembly and synthetic BIG-IP inputs."""
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright, expect

PUBLIC = Path(__file__).resolve().parents[1] / "public"
INSTALLED = os.getenv("STUDIO_WIZARD_LOCAL") == "1"
BASE = "http://localhost:8080/" if INSTALLED else "http://127.0.0.1:8018/"
if os.getenv("STUDIO_OFFLINE_TEST") == "1":
    INSTALLED = True
    BASE = "http://127.0.0.1:8081/"
ORIGINAL = b"""#TMSH-VERSION: 17.5.1.6
sys global-settings { hostname lab.example.invalid }
ltm node /Common/app { address 192.0.2.11 connection-limit 20 }
ltm pool /Common/blue {
    members { /Common/app:8080 { address 192.0.2.11 } }
    monitor /Common/tcp
}
ltm pool /Common/green {
    members { /Common/app:8081 { address 192.0.2.11 } }
    monitor /Common/tcp
}
ltm virtual /Common/store {
    destination /Common/198.51.100.10:443
    ip-protocol tcp
    pool /Common/blue
    profiles { /Common/tcp { } }
}
"""
TASKS = [
    ("Publish an application", {"Application name":"shop","Virtual server IPv4":"192.0.2.10","Backend IPv4":"192.0.2.20"}),
    ("Set up a network", {"VLAN name":"web","VLAN tag":"110","Self IPv4 and prefix":"192.0.2.10/24"}),
    ("Switch a virtual server pool", {"Existing virtual server":"store","New default pool":"green"}),
    ("Change a health monitor", {"Existing pool":"blue","Monitor name":"http"}),
    ("Limit node connections", {"Existing node":"app","Connection limit":"50"}),
]


INVALID = b"""#TMSH-VERSION: 17.5.1.6
ltm node /Common/shop-node { address 192.0.2.20 }
net vlan /Common/web { tag 110 }
"""
UNDO = [
    ["delete ltm virtual /Common/shop-vs","delete ltm pool /Common/shop-pool","delete ltm node /Common/shop-node"],
    ["delete net self /Common/web-self","delete net vlan /Common/web"],
    ["modify ltm virtual /Common/store pool /Common/blue"],
    ["modify ltm pool /Common/blue monitor /Common/tcp"],
    ["modify ltm node /Common/app connection-limit 20"],
]


def walkthrough(p, width):
    flow = p.locator("#changeFlow")
    def button(label):
        return flow.get_by_role("button", name=label, exact=True)
    def click(label):
        button(label).click()
    def file(name, body):
        p.set_input_files("#planFile", {"name":name,"mimeType":"text/plain","buffer":body})
    def fits():
        assert flow.evaluate("d=>d.scrollWidth<=d.clientWidth"), (task,width)
    task="practice"
    p.click("#configure")
    click("Try a sample change")
    expect(flow).to_contain_text("Practice only")
    click("Review change")
    expect(flow).to_contain_text("sample-bigip.conf")
    click("Verify offline")
    expect(flow).to_contain_text("connection-limit 20")
    click("Approval")
    expect(button("Export for signed review")).to_have_count(0)
    click("Approve simulation")
    expect(button("Execute changes")).to_be_disabled()
    fits()
    click("Finish")
    p.click("#configure")
    expect(flow).to_contain_text("Simulation complete")
    click("Clear plan")
    p.click("#openVerify")
    p.fill("#vBatch","modify ltm node /Common/example-node connection-limit 50")
    p.click("#vRun")
    expect(p.locator("#vState")).to_have_text("Offline rules passed")
    expect(p.locator("#vSaveUndo")).to_be_disabled()
    p.click('[data-v="vConfig"]')
    p.click("#vClear")
    p.click("#verifyClose")
    for i,(task, values) in enumerate(TASKS):
        print(width,task)
        p.click("#configure")
        flow.locator(".taskChoices button").filter(has_text=task).click()
        for label, value in values.items():
            flow.get_by_label(label,exact=True).fill(value)
        click("Review change")
        click("Back")
        for label,value in values.items():
            expect(flow.get_by_label(label,exact=True)).to_have_value(value)
        click("Review change")
        click("Verify offline")
        expect(flow.locator("#ruleReport")).to_contain_text("Separate rollback required" if i==1 else "Modeled risk blocks this change" if i in (2,3) else "Offline rules passed")
        if i==1:
            expect(flow.locator("#ruleReport")).to_contain_text("01070061")
            click("Back")
            click("Use automatic tag")
            expect(flow.get_by_label("VLAN tag",exact=True)).to_have_value("auto")
            click("Review change")
            click("Verify offline")
            expect(flow.locator("#ruleReport")).to_contain_text("Offline rules passed")
            expect(flow.locator("#ruleReport")).not_to_contain_text("01070061")
            click("Back")
            flow.get_by_label("VLAN tag",exact=True).fill("110")
            click("Review change")
            expect(flow.locator("#ruleReport")).to_have_count(0)
        expect(flow.get_by_role("button",name="Save rollback commands")).to_have_count(0)
        expect(flow.locator("#planFile")).to_be_hidden()
        file("policy.json",b'{"policy":{"name":"test"}}')
        click("Verify offline")
        expect(p.locator("#flowError")).to_contain_text("no readable BIG-IP objects")
        fits()
        file("wrong.conf",INVALID)
        click("Verify offline")
        expect(flow).to_contain_text("Object already exists" if i<2 else "Object does not exist")
        expect(button("Review rollback")).to_have_count(0)
        expect(button("Approval")).to_have_count(0)
        if i==2:
            file("missing-pool.conf",ORIGINAL.replace(b"pool /Common/green",b"pool /Common/red"))
            click("Verify offline")
            expect(flow).to_contain_text("Cannot resolve ltm pool /Common/green")
            expect(flow).to_contain_text("Check the dependency path")
            expect(button("Review rollback")).to_have_count(0)
            fits()
        file("bigip.conf",ORIGINAL)
        p.click("#flowClose")
        p.click("#configure")
        expect(flow).to_contain_text("bigip.conf")
        fits()
        click("Verify offline")
        expect(flow).to_contain_text("Review the verified rollback")
        fits()
        with p.expect_download() as pending:
            click("Save rollback commands")
        undo = pending.value
        assert undo.suggested_filename=="rollback.tmsh"
        assert undo.path().read_text().strip().splitlines()==UNDO[i]
        with p.expect_download() as pending:
            click("Save verification report")
        tx = json.loads(pending.value.path().read_text())["tx"]
        assert tx["generated_rollback"]["matches_baseline"] and tx["rollback_gate"]["verified"]
        assert not tx["native_verified"]
        click("Back")
        click("Review rollback")
        if i==1:
            assert [x["fields"] for x in tx["changes"] if x["object"]=="net vlan /Common/web"]==[["tag"]]
            expect(flow).to_contain_text("01070061")
            click("Approval")
            expect(button("Export for signed review")).to_have_count(0)
            click("Approve simulation")
            expect(button("Execute changes")).to_be_disabled()
            expect(flow).to_contain_text("No deployment performed")
            # Simulate a replaced file while the status screen is still open.
            downloads = []
            def capture(file): downloads.append(file)
            p.on("download", capture)
            p.evaluate("""() => {
              window.originalReader = File.prototype.arrayBuffer;
              File.prototype.arrayBuffer = async () => new TextEncoder().encode('changed').buffer;
            }""")
            click("Save rollback commands")
            expect(flow).to_contain_text("Download stopped")
            expect(button("Save verification report")).to_have_count(0)
            p.evaluate("File.prototype.arrayBuffer = window.originalReader; void 0")
            p.remove_listener("download", capture)
            assert not downloads
        else:
            expect(button("Approval")).to_have_count(0)
            expect(flow).to_contain_text("Approval blocked")
            expected = {"SINGLE_BACKEND","UNTESTED"}
            if i==2:
                expected.add("POOL_SWITCH")
            factors = {f["code"] for f in tx["change_report"]["factors"]}
            assert expected <= factors
            for factor in expected:
                assert factor in flow.inner_text(), factor
            fits()
            click("Edit change")
            for label,value in values.items():
                expect(flow.get_by_label(label,exact=True)).to_have_value(value)
            click("Review change")
            click("Remove file")
            expect(button("Review rollback")).to_have_count(0)
            expect(button("Verify offline")).to_be_enabled()
        click("Clear plan")


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.getenv("BROWSER",r"C:\Program Files\Google\Chrome\Application\chrome.exe"))
    errors = []
    def route(r):
        url = r.request.url
        asset = (PUBLIC / (urlsplit(url).path.lstrip("/") or "index.html")).resolve()
        if r.request.method!="GET" or not url.startswith(BASE) or not asset.is_relative_to(PUBLIC) or not asset.is_file():
            errors.append("Unexpected request "+url)
            return r.abort()
        if INSTALLED:
            return r.continue_()
        if asset.suffix in (".mjs",".js"):
            return r.fulfill(path=asset,content_type="application/javascript")
        return r.fulfill(path=asset)
    for width in [1280,375]:
        p = browser.new_page(viewport={"width":width,"height":820},service_workers="block")
        p.set_default_timeout(4000)
        p.route("**/*",route)
        p.on("pageerror",lambda e: errors.append(str(e)))
        p.on("dialog",lambda dialog: dialog.accept())
        p.goto(BASE)
        walkthrough(p,width)
        p.close()
    browser.close()
    assert not errors, errors
