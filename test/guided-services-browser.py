"""Run against disposable local Studio on port 8011. No appliance or external requests."""
from playwright.sync_api import sync_playwright, expect
import json
import os

base = "http://127.0.0.1:8011/"
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ["BROWSER"])
    errors = []
    def route(r):
        if r.request.method != "GET" or not r.request.url.startswith(base):
            errors.append("unexpected request")
            return r.abort()
        r.continue_()

    for width in [1280, 375]:
        p = browser.new_page(viewport={"width":width, "height":820})
        p.set_default_timeout(5000)
        p.route("**/*", route)
        p.on("pageerror", lambda e: errors.append(str(e)))
        p.on("dialog", lambda d: d.accept())
        p.goto(base)
        flow = p.locator("#changeFlow")
        def click(label):
            flow.get_by_role("button", name=label, exact=True).click()
        def field(label):
            return flow.get_by_label(label, exact=True)
        def fits():
            assert flow.evaluate("d=>d.scrollWidth<=d.clientWidth")
        p.click("#configure")
        fits()
        flow.locator(".taskChoices button").first.click()
        click("Review change")
        expect(p.locator("#flowError")).to_contain_text("object name")
        field("Application name").fill("shop")
        flow.get_by_role("combobox",name="Client connection").select_option("Client TLS")
        expect(field("Listening port")).to_have_value("443")
        field("Existing client SSL profile").fill("clientssl")
        field("Virtual server IPv4").fill("192.0.2.10")
        field("Backend IPv4").fill("192.0.2.20")
        fits()
        click("Review change")
        expect(flow.locator(".dependencyRow")).to_have_count(3)
        expect(flow).to_contain_text("192.0.2.10:443")
        fits()
        click("Back")
        expect(field("Application name")).to_have_value("shop")
        expect(field("Existing client SSL profile")).to_have_value("clientssl")
        click("Review change")
        click("Customize in advanced mode")
        expect(flow.locator(".planRow")).to_have_count(3)
        click("Continue to dry run")
        click("Choose targets")
        click("Repository")
        click("Review plan")
        plan = json.loads(flow.locator("details pre").text_content())
        assert len(plan["changes"]) == 3 and plan["rollbackRequired"] and not plan["deploymentEnabled"]
        click("Clear plan")
        p.click("#newNetwork")
        field("VLAN name").fill("blue")
        field("VLAN tag").fill("110")
        field("Self IPv4 and prefix").fill("192.0.2.10/24")
        click("Review change")
        expect(flow.locator(".dependencyRow")).to_have_count(2)
        click("Clear plan")
        p.click("#configure")
        flow.locator(".taskChoices button").filter(has_text="Limit node connections").click()
        field("Existing node").fill("app")
        field("Connection limit").fill("50")
        click("Review change")
        expect(flow.get_by_role("button",name="Review rollback")).to_have_count(0)
        click("Verify offline")
        expect(flow.locator("#ruleReport")).to_contain_text("Offline rules passed")
        expect(flow.get_by_role("button",name="Save rollback commands")).to_have_count(0)
        expect(flow.locator("#planFile")).to_be_hidden()
        expect(p.locator("#verifyDialog")).not_to_be_visible()
        expect(flow.locator("details pre").first).to_have_text("modify ltm node /Common/app connection-limit 50")
        p.set_input_files("#planFile",{"name":"bigip.conf","mimeType":"text/plain",
            "buffer":b"#TMSH-VERSION: 17.5.1.6\nltm node /Common/app { address 192.0.2.20 connection-limit 20 }\n"})
        expect(flow).to_contain_text("bigip.conf")
        click("Verify offline")
        expect(flow.locator("#flowHeading")).to_have_text("Review the verified rollback")
        click("Back")
        expect(flow).to_contain_text("bigip.conf")
        click("Review rollback")
        expect(flow).to_contain_text("connection-limit 20")
        click("Approval")
        click("Approve simulation")
        expect(flow.get_by_role("button",name="Execute changes")).to_be_disabled()
        click("Clear plan")
        p.click("#openVerify")
        expect(p.locator("[data-v=vPolicy]")).to_be_visible()
        expect(p.locator("#vBatch")).to_be_editable()
        p.close()
    # An unrelated XML policy cannot block a wizard transaction. Standalone
    # policy checking still reports that XML is outside the JSON verifier.
    p = browser.new_page()
    p.set_default_timeout(5000)
    p.route("**/*", route)
    p.route(base+"app.mjs", lambda r: r.fulfill(content_type="text/javascript", body="""
      import {verification} from './verification.mjs';
      const verifier=verification({$:id=>document.getElementById(id),work:{state:()=>({doc:{xml:{}}})}});
      verifier.stage('modify ltm node /Common/app connection-limit 50','fixture');
      verifier.openPlan();
    """))
    p.goto(base)
    p.set_input_files("#vFile",{"name":"bigip.conf","mimeType":"text/plain",
        "buffer":b"#TMSH-VERSION: 17.5.1.6\nltm node /Common/app { address 192.0.2.20 connection-limit 20 }\n"})
    expect(p.locator("#vBaseline")).to_contain_text("bigip.conf")
    p.click("#vRun")
    expect(p.locator("#vBack")).to_have_text("Verified")
    p.click("#verifyClose")
    p.click("#openVerify")
    p.click("#vRun")
    expect(p.locator("#vItems")).to_contain_text("XML is outside this verifier")
    p.close()
    assert not errors, errors
    print("Guided service, network, advanced handoff, WASM rollback and disabled deployment passed")
    browser.close()
