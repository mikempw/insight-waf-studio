"""Run against a disposable Studio demo on port 8011, with no device access."""
from pathlib import Path
import os
from playwright.sync_api import sync_playwright, expect

base = "http://127.0.0.1:8011/"
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ["BROWSER"])
    page = browser.new_page()
    page.set_default_timeout(5000)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    def route(r):
        if r.request.method != "GET" or not r.request.url.startswith(base):
            errors.append("Unexpected external or write request")
            return r.abort()
        r.continue_()
    page.route("**/*", route)
    page.goto(base)
    for width in [1440, 1024, 768, 390, 320]:
        page.set_viewport_size({"width":width, "height":850})
        expect(page.locator("#stepTitle")).to_have_text("BIG-IP workspace")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.click("#openReadiness")
        expect(page.locator("#readinessDialog")).to_contain_text("Production deployment blocked")
        page.keyboard.press("Escape")
        page.click("#allModules")
        expect(page.locator("#flowSteps [aria-current=step]")).to_have_text("1 Modules")
        page.get_by_label("Find a module or task").fill("virtual server")
        expect(page.locator(".moduleGrid button")).to_have_count(2)
        page.locator(".moduleGrid button").filter(has_text="LTM").click()
        expect(page.locator("#flowSteps [aria-current=step]")).to_have_text("2 Configure")
        assert page.locator("#changeFlow").evaluate("d=>d.scrollWidth<=d.clientWidth")
        page.locator("#flowButtons").get_by_text("Back", exact=True).click()
        page.click("#flowClose")
    page.reload()
    page.wait_for_function("document.querySelector('#allModules').onclick!==null")
    page.on("dialog", lambda d: d.accept() if d.message == "Discard the plan in this tab?" else d.dismiss())
    coverage = page.evaluate(Path(__file__).with_name("module-browser.js").read_text(encoding="utf8"))
    assert coverage["held"] and coverage["modeled"] and coverage["handoffs"]
    assert not errors, errors
    print("Workspace and complete module catalog passed", coverage)
    browser.close()
