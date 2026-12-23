"""Read-only browser test. Static assets only, no controller or device requests."""
import os
from playwright.sync_api import sync_playwright, expect

url=os.getenv("STUDIO_URL","http://localhost:8080/")
original=b"""#TMSH-VERSION: 17.5.1.6
sys global-settings { hostname lab.example.invalid }
ltm node /Common/n { address 192.0.2.22 connection-limit 1 }
ltm node /Common/keep { address 192.0.2.23 }
"""
proposal="ltm node /Common/n { address 192.0.2.22 connection-limit 2 }"
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=os.environ["BROWSER"])
 p=b.new_page()
 p.set_default_timeout(6000)
 errors=[]
 p.on("pageerror",lambda e:errors.append(str(e)))
 p.route("**/*",lambda r:r.continue_() if r.request.method=="GET" and r.request.url.startswith(url) else r.abort())
 for width in (1280,375):
  p.set_viewport_size(dict(width=width,height=860))
  p.goto(url)
  p.click("#openVerify")
  p.select_option("#vFormat","merge")
  p.fill("#vMerge",proposal)
  p.click("#vRun")
  expect(p.locator("#vInputError")).to_contain_text("original")
  p.set_input_files("#vFile",dict(name="original.conf",mimeType="text/plain",buffer=original))
  expect(p.locator("#vBaseline")).to_contain_text("original.conf")
  expect(p.locator("#vMerge")).to_have_value(proposal)
  p.set_input_files("#vMergeFile",dict(name="changes.conf",mimeType="text/plain",buffer=proposal.encode()))
  p.click("#vRun")
  expect(p.locator("#vItems")).to_contain_text("3 before, 3 after")
  expect(p.locator("#vItems")).to_contain_text("1 → 2")
  expect(p.locator("#vItems")).not_to_contain_text("/Common/keep")
  expect(p.locator("#vSend")).to_be_disabled()
  expect(p.locator("#vSaveUndo")).to_be_enabled()
  expect(p.locator("#vScript")).to_contain_text("modify ltm node /Common/n connection-limit 1")
  p.click('[data-v="vConfig"]')
  p.fill("#vMerge","ltm node /Common/n { address 999.0.2.1 }")
  expect(p.locator("#vSaveUndo")).to_be_disabled()
  expect(p.locator("#vSave")).to_be_disabled()
  p.click("#vRun")
  expect(p.locator("#vState")).to_have_text("Change blocked")
  expect(p.locator("#vSaveUndo")).to_be_disabled()
  expect(p.locator("#vSend")).to_be_disabled()
  p.click('[data-v="vConfig"]')
  p.select_option("#vFormat","tmsh")
  expect(p.locator("#vBatch")).to_have_value("")
  p.click("#vClear")
 assert not errors,errors
 b.close()
print("Desktop and mobile configuration merge, state diff, rollback binding, stale result reset and rejection passed")
