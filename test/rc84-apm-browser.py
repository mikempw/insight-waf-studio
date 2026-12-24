"""Desktop and phone APM checks. Serve only the local Studio assets."""
import os
from playwright.sync_api import sync_playwright, expect

url = os.getenv("STUDIO_URL", "http://localhost:8080/")
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ["BROWSER"])
    for width in (1280, 375):
        page = browser.new_page(viewport={"width":width, "height":860})
        page.set_default_timeout(6000)
        errors = []
        page.on("pageerror", lambda err: errors.append(str(err)))
        page.route("**/*", lambda route: route.continue_() if route.request.method == "GET"
                   and route.request.url.startswith(url) else route.abort())
        page.goto(url)
        page.click("#configure")
        page.locator(".taskChoices button").filter(has_text="Browse all modules").click()
        page.locator(".moduleGrid button").filter(has_text="Access Policy Manager").click()
        panel = page.locator("details.planVerify").filter(has_text="Check declaration offline")
        panel.locator("summary").first.click()
        expect(panel).to_contain_text("nominal level in a synthetic lab configuration")
        editor = panel.locator("textarea")
        proposal = editor.input_value()
        check = panel.get_by_role("button", name="Check declaration offline")
        check.click()
        expect(panel).to_contain_text("Offline model passed")
        expect(panel).to_contain_text("MCPD accepted this declaration")
        expect(panel).to_contain_text("Authentication, session behavior")
        panel.get_by_text("View modeled rollback").click()
        script = panel.locator("pre").inner_text()
        assert script.index("delete apm profile access") < script.index("delete apm policy access-policy")
        editor.fill(proposal.replace("/Common/default-log-setting","/Common/missing"))
        expect(panel).not_to_contain_text("Offline model passed")
        check.click()
        expect(panel).to_contain_text("Rollback is unverified")
        expect(panel).to_contain_text("No appliance result is attached")
        expect(panel.locator("pre")).to_have_count(0)
        assert panel.evaluate("d=>d.scrollWidth<=d.clientWidth")
        page.close()
        page = browser.new_page(viewport={"width":width,"height":860})
        page.on("pageerror", lambda err: errors.append(str(err)))
        page.route("**/*", lambda route: route.continue_() if route.request.method == "GET"
                   and route.request.url.startswith(url) else route.abort())
        page.goto(url)
        page.click("#openVerify")
        page.select_option("#vFormat", "merge")
        page.fill("#vMerge",proposal)
        original = b"#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n"
        for enabled in (False, True):
            data = original + (b"sys provision apm { level nominal }\n" if enabled else b"")
            page.set_input_files("#vFile",dict(name="original.conf",mimeType="text/plain",buffer=data))
            expect(page.locator("#vBaseline")).to_contain_text("original.conf")
            page.click("#vRun")
            expect(page.locator("#vItems")).to_contain_text("Access verification scope")
            expect(page.locator("#vSend")).to_be_disabled()
            if not enabled:
                expect(page.locator("#vSaveUndo")).to_be_disabled()
                expect(page.locator("#vItems")).to_contain_text("APM_BASELINE")
                page.click('[data-v="vConfig"]')
            else:
                expect(page.locator("#vSaveUndo")).to_be_enabled()
                expect(page.locator("#vScript")).to_contain_text("delete apm profile access")
        assert not errors, errors
        page.close()
    browser.close()
    print("APM lab, stale edit, missing provisioning and customer baseline checks passed")
