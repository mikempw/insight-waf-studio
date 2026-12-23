"""Exercise the real declaration worker using only bundled browser assets."""
import os
from pathlib import Path
from playwright.sync_api import expect, sync_playwright

public = Path(__file__).resolve().parents[1] / "public"
origin = "https://studio.invalid/"
bootstrap = """
import {changeWizard} from './change-wizard.mjs';
import {verification} from './verification.mjs';
const $=id=>document.getElementById(id);
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const work={state:()=>({})};
changeWizard({$,el,work,verifier:verification({$,work})});
"""


def route(r):
    if not r.request.url.startswith(origin) or r.request.method != "GET":
        return r.abort()
    asset = r.request.url[len(origin):]
    if not asset:
        return r.fulfill(content_type="text/html", body=(public / "index.html").read_text(
            encoding="utf8").replace("/app.mjs", "/fixture.mjs"))
    if asset == "fixture.mjs":
        return r.fulfill(content_type="text/javascript", body=bootstrap)
    if "/" not in asset and asset.endswith((".js", ".mjs", ".css")) and (public / asset).is_file():
        return r.fulfill(content_type="text/css" if asset.endswith(".css") else "text/javascript",
                         body=(public / asset).read_bytes())
    return r.abort()


def exercise(browser, width, module, task, count):
    page = browser.new_page(viewport={"width": width, "height": 880})
    page.set_default_timeout(5000)
    errors = []
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.route("**/*", route)
    page.goto(origin)
    page.click("#configure")
    page.locator(".taskChoices button").filter(has_text="Browse all modules").click()
    page.locator(".moduleGrid button").filter(has_text=module).click()
    page.locator("#flowContent select").first.select_option(task)
    panel = page.locator("details.planVerify").filter(has_text="Check declaration offline")
    panel.locator("summary").first.click()
    editor = panel.locator("textarea")
    editor.fill("# Unrelated local draft")
    panel.get_by_text("Explore lab warnings").click()
    picker = panel.locator("select")
    expect(picker.locator("option")).to_have_count(count)
    for index in range(count if width > 400 else 1):
        picker.select_option(index=index)
        panel.get_by_text("Load warning example").click()
        original = editor.input_value()
        panel.get_by_text("Check declaration offline").click()
        expect(panel).to_contain_text("Review required")
        expect(panel).to_contain_text("Rollback is unverified")
        expect(editor).to_have_value(original)
        panel.get_by_text("Try verified alternative").click()
        expect(panel).to_contain_text("Alternative passed offline verification")
        assert editor.input_value() != original
        panel.get_by_text("View modeled rollback").click()
        expect(panel.locator("pre")).to_contain_text("delete ltm virtual")
        assert panel.evaluate("d=>d.scrollWidth<=d.clientWidth")
        panel.get_by_text("Restore original declaration").click()
        expect(editor).to_have_value(original)
        expect(panel).not_to_contain_text("Alternative passed")
    editor.fill(original + " ")
    check = panel.get_by_text("Check declaration offline")
    check.click()
    expect(check).to_be_enabled()
    expect(panel).to_contain_text("No appliance result is attached")
    expect(panel.get_by_text("Try verified alternative")).to_have_count(0)
    check.click()
    editor.fill("# Changed during verification")
    expect(check).to_be_enabled()
    expect(panel.get_by_text("Try verified alternative")).to_have_count(0)
    panel.get_by_text("Restore my draft").click()
    expect(editor).to_have_value("# Unrelated local draft")
    assert not errors, errors
    page.close()


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ["BROWSER"])
    for width in (1280, 375):
        for args in [("Local Traffic", "Pool monitor", 2), ("Local Traffic", "Create pool", 9),
                     ("Local Traffic", "Create virtual server", 18), ("Advanced WAF", "Policy attachment", 18)]:
            exercise(browser, width, *args)
    browser.close()
