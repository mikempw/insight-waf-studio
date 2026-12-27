"""Exercise the public readiness dialog offline against the shipped styles."""
import os
import time
from pathlib import Path
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright, expect

public = Path(__file__).resolve().parents[1] / "public"
page_html = (public / "index.html").read_text(encoding="utf8")
bootstrap = "import {readiness} from '/readiness.mjs';readiness();"

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ["BROWSER"])
    page = browser.new_page()
    failures = []
    page.on("pageerror", lambda error: failures.append(str(error)))
    local = None

    def route(request):
        u = urlparse(request.request.url)
        if u.netloc == "offline.invalid" and u.path == "/local-recovery" and local is not None:
            assert request.request.headers["x-studio-summary"] == "1"
            request.fulfill(json={"summary": dict(local, at=int(time.time()*1000))})
        elif u.netloc == "offline.invalid" and u.path == "/local-recovery/check" and local is not None:
            assert request.request.headers["x-studio-summary"] == "1"
            request.fulfill(json={"check": check})
        elif u.netloc == "offline.invalid" and u.path == "/":
            request.fulfill(content_type="text/html", body=page_html)
        elif u.netloc == "offline.invalid" and u.path == "/app.mjs":
            request.fulfill(content_type="text/javascript", body=bootstrap)
        elif u.netloc == "offline.invalid" and u.path in ["/studio.css", "/applications.css", "/readiness.css", "/readiness.mjs"]:
            mime = "text/css" if u.path.endswith("css") else "text/javascript"
            request.fulfill(content_type=mime, body=(public / u.path[1:]).read_bytes())
        else:
            failures.append(request.request.url)
            request.abort()

    page.route("**/*", route)
    page.goto("https://offline.invalid/")
    for width, height in [(1280, 900), (390, 844), (320, 568), (640, 320)]:
        page.set_viewport_size({"width": width, "height": height})
        opener = page.locator("#openReadiness")
        opener.focus()
        page.keyboard.press("Enter")
        dialog = page.get_by_role("dialog", name="Release readiness")
        expect(dialog).to_be_visible()
        expect(dialog).to_contain_text("Live deployment by operation")
        recovery = dialog.get_by_role("region", name="Committed sandbox recovery")
        expect(recovery).to_contain_text("Live rollback passed on both VEs")
        expect(recovery).to_contain_text("A → B → A")
        expect(recovery).to_contain_text("16 consecutive responses")
        expect(recovery).to_contain_text("one IPv4 HTTP service")
        recent = dialog.get_by_role("region", name="Latest paired MCPD results")
        expect(recent).to_contain_text("3,998 responses matched")
        expect(recent.locator("strong")).to_have_text(["1,973", "19", "7"])
        expect(recent).to_contain_text("accepted all 26 corrections without warnings")
        expect(recent).to_contain_text("1,999 original reviews remain open")
        expect(recent).to_contain_text("did not test live traffic or rollback")
        expect(dialog).to_contain_text("Four paired inventory checks agreed")
        expect(dialog).to_contain_text("It cannot restore device configuration")
        expect(dialog).to_contain_text("40 service and inverse dry runs per VE")
        expect(dialog).to_contain_text("Live rollback remains unverified")
        expect(dialog).to_contain_text("95 merge dry runs")
        expect(dialog).to_contain_text("All 95 results matched the first run")
        expect(dialog).to_contain_text("flagged 73 for review")
        expect(dialog).to_contain_text("88 batches were validated and discarded")
        expect(dialog).to_contain_text("reproduced all 92 outcomes")
        expect(dialog).to_contain_text("APM + LTM accepted six additional batches")
        expect(dialog).to_contain_text("49 cases have a recorded live rollback")
        expect(dialog).to_contain_text("Both historical incidents remain on hold")
        expect(dialog).to_contain_text("ASM + LTM")
        expect(dialog).to_contain_text("APM + LTM")
        expect(dialog).to_contain_text("69 declarations covering 47 warnings")
        expect(dialog).to_contain_text("96 cleanup batches")
        expect(dialog.locator(".rr-totals strong")).to_have_text(["100","214","10"])
        expect(dialog.locator(".rr-evidence li")).to_have_count(6)
        expect(dialog).to_contain_text("discarded the transactions before commit")
        expect(dialog).to_contain_text("19 fixed batches each")
        expect(dialog).to_contain_text("9 combined cleanup batches per VE")
        expect(dialog).to_contain_text("5 of 32")
        expect(dialog).to_contain_text("heartbeat gap was 9.5 seconds")
        close = dialog.get_by_role("button", name="Close")
        expect(dialog.get_by_role("button", name="Check recovery access")).to_have_count(0)
        expect(close).to_be_focused()
        page.keyboard.press("Tab")
        example = dialog.get_by_text("Original command-line example for pool priority", exact=True)
        expect(example).to_be_focused()
        page.keyboard.press("Enter")
        expect(dialog.get_by_text("node scripts/studio-live.mjs review", exact=True)).to_be_visible()
        page.keyboard.press("Enter")
        expect(dialog.get_by_text("node scripts/studio-live.mjs review", exact=True)).to_be_hidden()
        page.keyboard.press("Tab")
        quarantine = dialog.get_by_text("Why do the original incident records remain open?", exact=True)
        expect(quarantine).to_be_focused()
        page.keyboard.press("Enter")
        expect(dialog.get_by_text("The controller stopped after commit.", exact=False)).to_be_visible()
        expect(dialog.get_by_text("The temporary signing identities were lost.", exact=False)).to_be_visible()
        page.keyboard.press("Enter")
        page.keyboard.press("Tab")
        expect(dialog.locator("summary").last).to_be_focused()
        page.keyboard.press("Enter")
        expect(dialog.locator("ol li")).to_have_count(11)
        expect(dialog.locator("ol li").last).to_be_visible()
        assert dialog.evaluate("el => el.scrollWidth <= el.clientWidth"), width
        assert dialog.evaluate("el => el.clientHeight <= window.innerHeight"), height
        page.keyboard.press("Escape")
        expect(opener).to_be_focused()
        opener.click()
        expect(dialog.locator("ol")).to_be_hidden()
        close.click()
        expect(opener).to_be_focused()
    page.evaluate("document.documentElement.dataset.localSummary='yes'")
    for count, expected in [
        (0, "No historical recovery decision is recorded"),
        (1, "One record covers both incidents"),
        (2, "could not be checked")
    ]:
        local = dict(pending=2, quarantined=2, dispositions=count, busy=False)
        opener.click()
        expect(dialog.get_by_role("status").first).to_contain_text(expected)
        if count == 0:
            button = dialog.get_by_role("button", name="Check recovery access")
            result = dialog.get_by_role("status").last
            good = dict(status="HOLD", at=int(time.time()*1000), commandsMatched=True, offlineReplay=True,
                        controllerLockTested=True, lockReleased=True, independentApproval=False,
                        exclusiveWriterProven=False, rollbackVerified=False, deploymentEnabled=False)
            for check, message in [(None, "could not confirm"), (dict(status="BUSY"), "Another operation"),
                                   (dict(good, deploymentEnabled=True), "could not confirm"),
                                   (good, "blocked a second controller session"),
                                   (dict(good, studioPairReservedAndReleased=True), "verified the local trust policy")]:

                button.click()
                expect(result).to_contain_text(message)
                expect(button).to_be_enabled()
            expect(result).to_contain_text("Both holds remain")
            expect(result).to_contain_text("simulated priority change")
            assert dialog.evaluate("el => el.scrollWidth <= el.clientWidth")
        expect(dialog).to_contain_text("Live deployment by operation")
        close.click()
    assert not failures, failures
    browser.close()
print("Readiness passed on desktop, mobile, narrow and landscape viewports")
