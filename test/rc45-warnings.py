"""Synthetic verifier evidence in a network-isolated browser. No device calls."""
import os
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

public = Path(__file__).resolve().parents[1] / "public"
bootstrap = """
import {changeWizard} from './change-wizard.mjs';
const $=id=>document.getElementById(id);
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
changeWizard({$,el,work:{state:()=>({})},verifier:{evidence:()=>window.fixture}});
"""
def route(r):
    if r.request.url == "https://studio.invalid/":
        html = (public / "index.html").read_text(encoding="utf8").replace("/app.mjs", "/fixture.mjs")
        r.fulfill(content_type="text/html", body=html)
    elif r.request.url == "https://studio.invalid/fixture.mjs":
        r.fulfill(content_type="text/javascript", body=bootstrap)
    elif r.request.url == "https://studio.invalid/rollback-evidence.mjs":
        r.fulfill(content_type="text/javascript", body=(public / "rollback-evidence.mjs").read_bytes())
    elif r.request.url == "https://studio.invalid/recorded-batches.mjs":
        r.fulfill(content_type="text/javascript", body=(public / "recorded-batches.mjs").read_bytes())
    elif r.request.url in ["https://studio.invalid/"+name for name in ("declaration-review.mjs","merge-examples.mjs","task-evidence.mjs")]:
        r.fulfill(content_type="text/javascript", body=(public / r.request.url.split("/")[-1]).read_bytes())
    elif r.request.url == "https://studio.invalid/change-wizard.mjs":
        r.fulfill(content_type="text/javascript", body=(public / "change-wizard.mjs").read_bytes())
    elif r.request.url == "https://studio.invalid/studio.css":
        r.fulfill(content_type="text/css", body=(public / "studio.css").read_bytes())
    else:
        r.abort()

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ["BROWSER"])
    page = browser.new_page()
    page.set_default_timeout(2500)
    page.route("**/*", route)
    page.goto("https://studio.invalid/")
    flow = page.locator("#changeFlow")
    def button(label):
        return flow.get_by_role("button", name=label, exact=True)
    page.locator("#allModules").click()
    flow.locator(".moduleGrid button").first.click()
    flow.get_by_label("Task").select_option("Node connection limit")
    flow.get_by_label("Node", exact=True).fill("/Common/n")
    flow.get_by_label("Connection limit", exact=True).fill("11")
    for label in ["Add to change plan", "Continue to dry run", "Choose targets", "Repository", "Review plan"]:
        button(label).click()
    tx = dict(status="PASS", staged_count=1, forward_status="PASS", cancelled=False,
              rollback=dict(status="PASS", matches_baseline=True, residual_objects=[]),
              rollback_gate=dict(required=True, source="generated", status="VERIFIED", verified=True),
              generated_rollback=dict(status="PASS", command_count=1, matches_baseline=True, script="modify ltm node /Common/n connection-limit 10"),
              change_report=dict(decision="READY_FOR_REVIEW", sha256=dict(proposal="1"*64, baseline="2"*64, rollback="3"*64)))
    device = dict(state="verified", native="NATIVE_PASS", agreement="BOTH_PASS", unchanged=True,
                  profile="4"*64, fullBaseline="5"*64, expires=page.evaluate("Date.now()+60000"),
                  risk="READY_FOR_REVIEW", reviewRequired=False, validationOnly=True, deploymentApproved=False,
                  version="17.5.1.6", build="0.0.25", rehearsed=True, inverse="3"*64, proposal="1"*64, baseline="2"*64)
    def check(message, report=tx, native=None, ready=False):
        page.evaluate("data=>{window.fixture=data}", dict(tx=report, device=native))
        button("Back").click()
        button("Review plan").click()
        expect(flow.locator("#planFile")).to_be_hidden()
        recovered = report is tx
        expect(button("Review rollback")).to_have_count(int(recovered))
        expect(button("Verify offline")).to_have_count(int(not recovered))
        if recovered:
            button("Review rollback").click()
        expect(flow.locator("#flowContent").get_by_role("status" if ready else "alert")).to_contain_text(message)
        expect(button("Approval")).to_have_count(int(ready))
        expect(button("Execute changes")).to_have_count(0)
        if recovered:
            button("Back").click()
    check("MISSING at line 1", dict(status="FAIL", findings=[dict(level="FAIL", code="MISSING", line=1, message="Unknown node")]))
    check("Rollback is unverified", dict(tx, rollback_gate=dict(verified=False)))
    check("Rollback is unverified", dict(tx, rollback=dict(tx["rollback"], residual_objects=["unexpected"])))
    check("Rollback is unverified", dict(tx, generated_rollback=dict(tx["generated_rollback"], status="FAIL")))
    check("Offline simulation only", ready=True)
    check("MCPD 01070333", native=dict(device, native="NATIVE_NONZERO", state="blocked", messageId="01070333"))
    for key, value in [("baseline", "changed"), ("proposal", "different"), ("unchanged", False),
                       ("expires", 1), ("fullBaseline", None), ("profile", "invalid"), ("reviewRequired", True),
                       ("deploymentApproved", True), ("validationOnly", False), ("risk", "REVIEW"),
                       ("rehearsed", False), ("inverse", "wrong"), ("build", "other"), ("agreement", "DISAGREE"), ("native", "NATIVE_INCONCLUSIVE")]:
        check("Matching MCPD evidence is missing", native=dict(device, **{key:value}))
    check("MCPD validated the forward batch", native=device, ready=True)
    browser.close()
    print("Wizard rejection, rollback, simulation, drift and native evidence warnings passed")
