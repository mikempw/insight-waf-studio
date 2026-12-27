"""Run the real Studio entry point in Chrome without a server or appliance."""
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

PUBLIC = Path(__file__).resolve().parents[1] / "public"
PACKAGED = os.getenv("STUDIO_OFFLINE_TEST") == "1"
ORIGIN = "http://127.0.0.1:8081/" if PACKAGED else "https://studio.invalid/"
MIME = {".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css", ".html": "text/html",
        ".xml": "application/xml", ".json": "application/json", ".wasm": "application/wasm", ".svg": "image/svg+xml"}


def attachment(name, raw):
    return {"name": name, "mimeType": MIME[Path(name).suffix], "buffer": raw}


def compare_policies(page, download, compiled):
    # The guided policy-only flow should never need an appliance listing.
    # Include a policy override and an endpoint override with different IDs.
    before = {
        "name": "qa-checkout", "enforcementMode": "blocking",
        "template": {"name": "POLICY_TEMPLATE_FUNDAMENTAL"},
        "blocking-settings": {"violations": [
            {"name": "VIOL_ATTACK_SIGNATURE", "alarm": True, "block": True},
            {"name": "VIOL_HTTP_PROTOCOL", "alarm": True, "block": True},
        ]},
        "signatures": [{"signatureId": 928, "enabled": True}],
        "urls": [
            {"name": "/checkout", "type": "explicit", "protocol": "https", "performStaging": False,
             "signatureOverrides": [{"signatureId": 6, "enabled": True}]},
            {"name": "/staff", "isAllowed": False},
        ],
    }
    original = (json.dumps({"policy": before}, indent=2) + "\n").encode()
    weakened = {
        **before, "enforcementMode": "transparent",
        "blocking-settings": {"violations": [{"name": "VIOL_ATTACK_SIGNATURE", "alarm": True, "block": False}]},
        "urls": [{"name": "/checkout", "type": "explicit", "protocol": "https", "performStaging": True}],
    }
    del weakened["signatures"]
    # Keep the actual builder's methods. Bind a local JSON profile to the
    # first URL and check that the reverse pass labels the same two documents.
    bound = json.loads(compiled)["policy"]
    assert bound["methods"]
    bound["json-profiles"] = [{"name": "body", "defenseAttributes": {"maximumArrayLength": 20}}]
    bound["urls"][0]["urlContentProfiles"] = [{
        "headerName": "Content-Type", "headerValue": "*json*", "headerOrder": 1,
        "type": "json", "contentProfile": {"name": "body"},
    }]
    for case, source, draft in [("safe", original, {**before, "description": "Clarify endpoint use"}),
                                ("weakened", original, weakened), ("binding", compiled, bound)]:
        page.goto(ORIGIN)
        page.click("#chooseTest")
        files = page.locator("#guideBody input[type=file]")
        files.nth(0).set_input_files(attachment("before.json", source))
        files.nth(1).set_input_files(attachment("after.json", json.dumps({"policy": draft}).encode()))
        page.click("#guideActions .primary")
        expect(page.locator("#lab")).to_be_visible()
        page.click("#guideActions .primary")
        page.locator("#guideBody").get_by_role("button", name="Verify changes", exact=True).click()
        expect(page.locator("#vBatch")).to_have_value("")
        page.click("#vRun")
        expect(page.locator("#vSave")).to_be_enabled(timeout=10000)
        expect(page.locator("#vSend")).to_be_disabled()
        report = json.loads(download("#vSave"))
        assert report["tx"] is None and report["device"] is None
        for section in (report["waf"], report["recovery"]):
            assert section["compared"] and section["compiled"] is False and section["native_verified"] is False
            assert section["status"] == ("PASS" if case == "safe" else "REVIEW")
        if case == "binding":
            page.click("[data-v=vReview]")
            panel = page.locator("#vItems")
            for label, fields in [("Draft · /policy", ["methods", "json-profiles"]),
                                  ("Original · /policy", ["methods"]),
                                  ("Draft · /policy/urls/0", ["urlContentProfiles", "header rule order"])]:
                heading = panel.get_by_text("WAF_SCOPE · " + label, exact=True)
                expect(heading).to_have_count(1)
                expect(heading).to_be_visible()
                for field in fields:
                    expect(heading.locator("..")).to_contain_text(field)
            assert panel.evaluate("el => el.scrollWidth <= el.clientWidth + 1")
        page.click("[data-v=vUndo]")
        if case == "safe":
            assert download("#vSavePolicy") == original
        else:
            expect(page.locator("#vSavePolicy")).to_be_disabled()
        if case == "weakened":
            codes = {item["code"] for item in report["waf"]["findings"]}
            assert {"WAF_MODE_CHANGE", "WAF_SIGNATURE_OMITTED", "WAF_URL_DENY_REMOVED",
                    "WAF_BLOCK_DISABLED", "WAF_OVERRIDE_REMOVED", "WAF_TRANSPARENT", "WAF_STAGING"} <= codes
            assert report["waf"]["signature_changes"]["omitted"] == 2
            assert report["waf"]["url_denials_removed"] == 1
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
        page.click("#verifyClose")


def exercise(browser, width):
    context = browser.new_context(viewport={"width": width, "height": 850}, service_workers="block")
    errors = []

    def local(route):
        url = route.request.url
        path = (PUBLIC / (urlsplit(url).path.lstrip("/") or "index.html")).resolve()
        if (url.startswith(ORIGIN) and route.request.method == "GET" and
                path.is_relative_to(PUBLIC) and path.suffix in MIME and path.is_file()):
            if PACKAGED:
                return route.continue_()
            route.fulfill(body=path.read_bytes(), content_type=MIME[path.suffix])
        else:
            errors.append(url)
            route.abort()

    context.route("**/*", local)
    page = context.new_page()
    page.set_default_timeout(5000)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("dialog", lambda d: d.accept())
    page.goto(ORIGIN)
    assert not errors, errors
    loc = page.locator

    def download(selector):
        with page.expect_download() as event:
            page.click(selector)
        return event.value.path().read_bytes()

    page.click("#switchView")
    page.click("[data-tab=editor]")
    page.fill("#name", "qa-web")
    page.check("[name=mode][value=blocking]")
    page.fill("#paths", "/orders\n/cart")
    compiled = download("#export")
    policy = json.loads(compiled)["policy"]
    assert policy["name"] == "qa-web" and policy["enforcementMode"] == "blocking"
    assert {row["name"] for row in policy["urls"]} == {"/orders", "/cart"}
    assert json.loads(loc("#json").inner_text()) == json.loads(compiled)
    page.click("#toWorkspace")
    expect(loc("#workTitle")).to_have_text("qa-web")
    assert download("#exportDoc") == compiled

    page.click("[data-tab=imported]")
    page.set_input_files("#file", attachment("builder.json", compiled))
    expect(loc("#convert")).to_be_visible()
    assert download("#download") == compiled
    page.click("#convert")
    assert download("#export") == compiled

    page.click("[data-tab=imported]")
    original = b'\xef\xbb\xbf{"policy":{"name":"qa-lossless","enforcementMode":"transparent","id":9007199254740993,"extra":1.00e+4}}\r\n'
    edited = original.replace(b"transparent", b"blocking")
    page.set_input_files("#file", attachment("source.json", original))
    expect(loc("#importName")).to_have_text("qa-lossless")
    expect(loc("#convert")).to_be_hidden()
    page.select_option("#properties select", "blocking")
    expect(loc("#count")).to_have_text("1 changed values")
    assert download("#download") == edited
    page.click("#undo")
    assert download("#download") == original
    page.select_option("#properties select", "blocking")
    page.click("#expandImport")
    expect(loc("#workTitle")).to_have_text("qa-lossless")
    expect(loc("#workSource")).to_contain_text("Unsaved changes")
    loc("#workNav").get_by_text("Change review").click()
    expect(loc("#workPane")).to_contain_text('"transparent" → "blocking"')
    assert download("#exportDoc") == edited
    loc("#workPane").get_by_text("Revert to original").click()
    assert download("#exportDoc") == original
    loc("#workNav").get_by_text("Edit full source").click()
    raw = loc("#dialogBody textarea")
    raw.fill('{"policy":{"name":"bad","name":"duplicate"}}')
    page.click("#applyWork")
    expect(loc("#dialogError")).not_to_be_empty()
    raw.fill(edited.decode())
    page.click("#applyWork")
    expect(loc("#workPane")).to_contain_text("enforcementMode")
    expect(loc("#workPane")).to_contain_text('"transparent" → "blocking"')
    page.click("#workUndo")
    assert download("#exportDoc") == original
    page.click("#workRedo")
    candidate = download("#exportDoc")
    assert candidate == edited.replace(b"\r\n", b"\n")
    loc("#workNav").get_by_text("Change review").click()
    other = candidate.replace(b"qa-lossless", b"qa-baseline")
    with page.expect_file_chooser() as dialog:
        loc("#workPane").get_by_text("Compare another file").click()
    dialog.value.set_files(attachment("compare.json", other))
    expect(loc("#workPane")).to_contain_text("qa-baseline")
    expect(loc("#workPane")).not_to_contain_text("enforcementMode")
    assert download("#exportDoc") == candidate
    loc("#workPane").get_by_text("Revert to original").click()
    assert download("#exportDoc") == other

    xml = (b'<?xml version="1.0" encoding="UTF-8"?>\r\n<policy xmlns="http://www.f5.com/ASM/CP/policy" name="qa-xml">'
           b'<blocking><enforcement_mode>transparent</enforcement_mode><violation name="large"><block>0</block>'
           b'</violation></blocking><!-- <block>0</block> --><extra><![CDATA[<x/>]]></extra></policy>')
    page.click("[data-tab=imported]")
    page.set_input_files("#file", attachment("source.xml", xml))
    expect(loc("#importName")).to_have_text("qa-xml")
    assert download("#download") == xml
    page.check("#switches input")
    changed_xml = xml.replace(b"<block>0", b"<block>1", 1)
    assert download("#download") == changed_xml
    page.click("#expandImport")
    expect(loc("#workTitle")).to_have_text("qa-xml")
    expect(loc("#workSource")).to_contain_text("Unsaved changes")
    loc("#workNav").get_by_text("Change review").click()
    expect(loc("#workPane")).to_contain_text("XML changed")
    assert download("#exportDoc") == changed_xml
    loc("#workPane").get_by_text("Revert to original").click()
    assert download("#exportDoc") == xml
    page.click("#workUndo")
    assert download("#exportDoc") == changed_xml
    page.set_input_files("#docFile", attachment("unsafe.xml", b'<!DOCTYPE policy><policy name="invalid"/>'))
    expect(loc("#notice.error")).to_be_visible()
    assert download("#exportDoc") == changed_xml
    compare_policies(page, download, compiled)
    assert not errors, errors
    context.close()
    print(f"PASS {width}px offline WAF builder, JSON/XML import/export, diff, undo/redo, invalid files, scope guidance and policy recovery")


if __name__ == "__main__":
    with sync_playwright() as pw:
        chrome = pw.chromium.launch(executable_path=os.environ.get("BROWSER"), args=["--disable-background-networking"])
        for viewport in (1280, 375):
            exercise(chrome, viewport)
        chrome.close()
