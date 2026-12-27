"""Check seventeen typed operations in the shipped Rust WASM runtime."""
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
 "create net self /Common/test address 198.51.100.9/24 vlan /Common/qa_client allow-service none"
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
 expect(p.locator("#vItems")).to_contain_text("Both lab VEs accepted these commands in validation-only transactions")
 expect(p.locator("#vItems")).to_contain_text("No change was committed")
 expect(p.locator("#vTx")).to_have_text("Lab accepted")
 expect(p.locator("#vSaveUndo")).to_be_disabled()
 p.click('[data-v="vConfig"]')
 p.fill("#vBatch",p.input_value("#vBatch").replace("qa_client","changed"))
 p.click("#vRun")
 expect(p.locator("#vTx")).to_have_text("Model only")
 expect(p.locator("#vItems")).to_contain_text("MCPD result unknown")
 expect(p.locator("#vItems")).not_to_contain_text("Recorded MCPD result")
 expect(p.locator("#vSaveUndo")).to_be_disabled()
 p.click('[data-v="vConfig"]')
 examples=p.evaluate('''async()=> {const m=await import('/recorded-batches.mjs');return [...m.editorRows,...m.profileRows,...m.routeRows]}''')
 assert len(examples)==39
 for case in examples:
  p.fill('#vBatch','\n'.join(case['commands']))
  p.click('#vRun')
  expect(p.locator('#vItems')).to_contain_text('Both VEs accepted the batch for validation only')
  expect(p.locator('#vState')).to_have_text('No net change' if case['kind']=='cleanup' else
      'Separate rollback required' if case['id']=='vlan-fixed' else 'Offline rules passed')
  expect(p.locator('#vSaveUndo')).to_be_disabled()
  expect(p.locator('#vSend')).to_be_disabled()
  p.click('[data-v="vConfig"]')
 failures=[]
 extra=[
  "create ltm profile client-ssl /Common/shop_client defaults-from /Common/clientssl",
  "create ltm profile server-ssl /Common/shop_server defaults-from /Common/serverssl",
  "create net vlan /Common/shop_vlan interfaces add { 1.2 { untagged } }",
  "create net vlan /Common/shop_mtu mtu 1500",
  "create net route-domain /Common/shop_domain id 83",
  "create net vlan /Common/shop_vlan interfaces add { 1.2 { untagged } }\ncreate net self /Common/shop_ip address 198.51.100.9/24 vlan /Common/shop_vlan allow-service none\ncreate net route /Common/shop_route network 203.0.113.0/24 gw 198.51.100.1",
  "create ltm profile client-ssl /Common/shop_ssl defaults-from /Common/clientssl cert /Common/default.crt key /Common/default.key",
  "modify ltm virtual /Common/shop profiles add { /Common/clientssl { context clientside } }"
 ]
 for cmd in commands+extra+[commands[6].replace('myssl','clientssl'),'create net vlan /Common/test','create /cli transaction\n'+commands[7]+'\nsubmit /cli transaction validate-only']:
  p.fill("#vBatch",cmd)
  p.click("#vRun")
  expect(p.locator("#vRun")).to_be_enabled()
  fixed=commands[7] in cmd
  if fixed:expect(p.locator("#vItems")).to_contain_text("01070061")
  blocked=cmd in (commands[0],commands[1],commands[5],commands[6],commands[6].replace('myssl','clientssl'))
  if cmd==commands[8]:
   expect(p.locator("#vState")).to_have_text("Possible rejection")
   expect(p.locator("#vItems")).to_contain_text("Cannot resolve net vlan /Common/qa_client")
  elif p.inner_text("#vState")!=("Separate rollback required" if fixed else "Modeled risk blocks this change" if blocked else "Offline rules passed"):
   failures.append((cmd,p.inner_text("#vItems")[:400],p.inner_text("#vInputError")))
  if cmd in extra:expect(p.locator("#vItems")).not_to_contain_text("Recorded MCPD result")
  if cmd==commands[0]:
   expect(p.locator("#vItems")).not_to_contain_text("Recorded MCPD result")
   expect(p.locator("#vItems")).to_contain_text("The model has no backend members")
   expect(p.locator("#vItems")).to_contain_text("A pool switch redirects traffic")
  expect(p.locator("#vSaveUndo")).to_be_disabled()
  expect(p.locator("#vSend")).to_be_disabled()
  p.click('[data-v="vConfig"]')
 for cmd in ["create net vlan /Common/vlan",commands[8].replace("qa_client","vlan"),commands[0]+" unexpected",commands[7][:-3]+"4095","delete sys config",commands[0]+"; "+commands[1]]:
  p.fill("#vBatch",cmd)
  p.click("#vRun")
  expect(p.locator("#vRun")).to_be_enabled()
  if "/Common/vlan" in cmd or "4095" in cmd:
   expect(p.locator("#vState")).to_have_text("Check dependencies" if "4095" in cmd else "Possible rejection")
   expect(p.locator("#vItems")).to_contain_text("VLAN_TAG" if "4095" in cmd else "/Common/vlan")
   expect(p.locator("#vTx")).to_have_text("Unverified")
   p.click('[data-v="vConfig"]')
  else:
   expect(p.locator("#vInputError")).not_to_be_empty()
  expect(p.locator("#vSaveUndo")).to_be_disabled()
 p.click("#verifyClose")
 for width in (1280,375):
  p.set_viewport_size({"width":width,"height":850})
  p.click("#allModules")
  flow=p.locator("#changeFlow")
  def press(label):
   flow.get_by_role("button",name=label,exact=True).click()
  p.locator("#flowContent button").filter(has_text="LTM").first.click()
  for field in ("Virtual server","New default pool"):
   flow.get_by_role("textbox",name=field).fill("/Common/test")
  for label in ("Add to change plan","Continue to dry run","Choose targets","Repository","Review plan","Verify offline"):
   press(label)
  detail=flow.get_by_text("How the lab tested this command",exact=True)
  expect(detail).to_be_visible()
  detail.click()
  expect(flow).to_contain_text("The standalone command has no separate appliance result")
  expect(flow.locator("#planFile")).to_be_hidden()
  assert flow.evaluate("el=>el.scrollWidth<=el.clientWidth")
  p.once("dialog",lambda d:d.accept())
  press("Clear plan")
 b.close()
 assert not failures,failures
 print("39 exact batch matches, seventeen offline models and six invalid or unsupported inputs passed")
