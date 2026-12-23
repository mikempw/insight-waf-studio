"""Exercise enterprise rehearsal UI against local fixtures, never a live service."""
import os
import time
from pathlib import Path
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright, expect

public = Path(__file__).resolve().parents[1] / "public"
scope = "a" * 64
plan = dict(target="qa-ltm", author="maker", requestId="123", operation="ltm.pool.modify",
            ha="Standalone", version="17.5.1.6", build="0.0.25", probeCount=16)
for i, field in enumerate(["proposal", "inverse", "baseline", "expected", "profile", "postProfile", "servicePlan", "adapter"]):
    plan[field] = str(i+1) * 64

def route(r):
    global decision
    path = urlparse(r.request.url).path
    if path == "/":
        html = (public/"index.html").read_text(encoding="utf8").replace('<html lang="en">','<html lang="en" data-auth="named">')
        r.fulfill(content_type="text/html",body=html)
    elif path.endswith((".mjs",".js",".css")) and (public/path[1:]).is_file():
        r.fulfill(content_type="text/css" if path.endswith(".css") else "text/javascript", body=(public/path[1:]).read_bytes())
    elif path == "/api/session":
        r.fulfill(json=dict(session="mock"))
    elif path == "/api/state":
        r.fulfill(json=dict(identity=actor, demo=False, versions=[], activity=[], devices=[], enabled=False, workEnabled=False))
    elif path == "/api/rehearsal/inbox":
        assert r.request.post_data_json == {}
        r.fulfill(json=dict(deploymentEnabled=False,items=[dict(plan=plan,scope=scope,canReview=True,decision=decision,expires=expires)]))
    elif path in ["/api/rehearsal/approve","/api/rehearsal/reject"]:
        assert r.request.post_data_json == dict(scope=scope)
        decisions.append(path)
        decision="APPROVED" if path.endswith("approve") else "REJECTED"
        r.fulfill(json=dict(scope=scope,decision=decision,expires=expires,deploymentEnabled=False))
    elif path == "/api/logout":
        r.fulfill(json=dict(ok=True))
    else:
        r.abort()

with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ["BROWSER"])
    decisions=[]
    for user,role in [("read","analyst"),("maker","admin"),("peer","operator"),("review","admin")]:
        actor=dict(user=user,role=role,mode="named",audit=role=="admin")
        decision="PENDING"
        expires=int(time.time()*1000)+60000
        page=browser.new_page(viewport=dict(width=390,height=844))
        errors=[]
        page.on("pageerror",lambda e: errors.append(str(e)))
        page.set_default_timeout(4000)
        page.route("**/*",route)
        page.goto("https://fixture.invalid/")
        page.locator("#access").click()
        page.locator("#token").fill("fixture")
        page.locator("#connect").click()
        expect(page.locator("#access")).to_have_text("Sign out")
        opener=page.locator("#openRehearsals")
        if role=="analyst":
            expect(opener).to_be_hidden()
        else:
            opener.click()
            panel=page.locator("#rehearsalInbox")
            expect(panel).to_contain_text("cannot authorize production")
            panel.locator("summary").click()
            expect(panel).to_contain_text("Requested by maker")
            expect(panel.locator("dd")).to_have_count(9)
            approve=panel.get_by_role("button",name="Approve rehearsal")
            if user!="review":
                expect(approve).to_have_count(0)
            else:
                expect(approve).to_be_disabled()
                panel.get_by_role("checkbox").check()
                panel.get_by_role("textbox").fill("b"*64)
                expect(approve).to_be_disabled()
                panel.get_by_role("textbox").fill(scope)
                expect(approve).to_be_enabled()
                assert panel.evaluate("p=>p.scrollWidth<=p.clientWidth")
                approve.click()
                expect(panel).to_contain_text("Rehearsal approved.")
                expect(approve).to_have_count(0)
                decision="PENDING"
                expires=1
                panel.get_by_role("button",name="Refresh").click()
                expect(panel).to_contain_text("EXPIRED")
                panel.locator("summary").click()
                expect(approve).to_be_disabled()
                expires=int(time.time()*1000)+60000
                panel.get_by_role("button",name="Refresh").click()
                expect(panel).to_contain_text("PENDING")
                panel.locator("summary").click()
                panel.get_by_role("button",name="Reject").click()
                expect(panel).to_contain_text("Rehearsal rejected.")
            panel.get_by_role("button",name="Close").click()
        page.locator("#access").click()
        expect(opener).to_be_hidden()
        expect(page.locator("#rehearsalItems")).to_be_empty()
        assert not errors,errors
        page.close()
    assert decisions==["/api/rehearsal/approve","/api/rehearsal/reject"]
    browser.close()
    print("Enterprise rehearsal inbox roles, artifacts, approval, expiry, rejection and sign-out passed")
