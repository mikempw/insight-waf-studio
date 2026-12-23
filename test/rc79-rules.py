"""Check the nine typed operations in the shipped Rust WASM runtime."""
import os
from playwright.sync_api import sync_playwright,expect
commands=[
 "modify ltm virtual /Common/test pool /Common/test",
 "modify ltm pool /Common/test monitor /Common/http",
 "modify ltm node /Common/test connection-limit 50",
 "create ltm node /Common/test address 192.0.2.101",
 "create ltm pool /Common/test members add { /Common/node:8080 { } }",
 "create ltm virtual /Common/test destination /Common/198.51.100.10:443 ip-protocol tcp pool /Common/pool profiles add { /Common/tcp { } }",
 "create ltm virtual /Common/test destination /Common/198.51.100.10:443 ip-protocol tcp pool /Common/pool profiles add { /Common/tcp { } /Common/myssl { context clientside } }",
 "create net vlan /Common/test tag 106",
 "create net self /Common/test address 198.51.100.9/24 vlan /Common/vlan allow-service none"
]
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=os.environ["BROWSER"])
 p=b.new_page()
 p.set_default_timeout(5000)
 url=os.getenv("STUDIO_URL","http://localhost:8080/")
 p.route("**/*",lambda r:r.continue_() if r.request.method=="GET" and r.request.url.startswith(url) else r.abort())
 p.goto(url)
 p.click("#openVerify")
 p.click("#vRecorded")
 p.click("#vRun")
 expect(p.locator("#vItems")).to_contain_text("Both VEs accepted the batch for validation only")
 expect(p.locator("#vTx")).to_have_text("Model passed")
 expect(p.locator("#vSaveUndo")).to_be_disabled()
 p.click('[data-v="vConfig"]')
 p.fill("#vBatch",p.input_value("#vBatch").replace("qa_client","changed"))
 p.click("#vRun")
 expect(p.locator("#vInputError")).not_to_be_empty()
 expect(p.locator("#vItems")).not_to_contain_text("Recorded MCPD result")
 failures=[]
 for cmd in commands+[commands[6].replace('myssl','clientssl'),'create net vlan /Common/test','create /cli transaction\n'+commands[7]+'\nsubmit /cli transaction validate-only']:
  p.fill("#vBatch",cmd)
  p.click("#vRun")
  expect(p.locator("#vRun")).to_be_enabled()
  fixed=commands[7] in cmd
  if fixed:expect(p.locator("#vItems")).to_contain_text("01070061")
  if p.inner_text("#vState")!=("Separate rollback required" if fixed else "Offline rules passed"):
   failures.append((cmd,p.inner_text("#vItems")[:400],p.inner_text("#vInputError")))
  if cmd==commands[0]:
   expect(p.locator("#vItems")).to_contain_text("The model has no backend members")
   expect(p.locator("#vItems")).to_contain_text("A pool switch redirects traffic")
  expect(p.locator("#vSaveUndo")).to_be_disabled()
  expect(p.locator("#vSend")).to_be_disabled()
  p.click('[data-v="vConfig"]')
 for cmd in [commands[0]+" unexpected",commands[7][:-3]+"4095","delete sys config",commands[0]+"; "+commands[1]]:
  p.fill("#vBatch",cmd)
  p.click("#vRun")
  expect(p.locator("#vInputError")).not_to_be_empty()
  expect(p.locator("#vSaveUndo")).to_be_disabled()
 b.close()
 assert not failures,failures
 print("Nine offline models and four invalid or unsupported inputs passed")
