"""RC.88 offline-only rollback export isolation in Chrome."""
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']


def exercise(browser, origin):
    page = browser.new_page(viewport={'width': 1280, 'height': 860}, service_workers='block')
    page.set_default_timeout(8000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('response', lambda r: errors.append(r.url) if r.status >= 400 else None)
    page.on('dialog', lambda d: d.accept() if d.type == 'confirm' else d.dismiss())

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin):
            return route.continue_()
        errors.append(route.request.url)
        route.abort()

    page.route('**/*', local_only)
    page.add_init_script("""
      window.testWorkers=[];
      window.Worker=class extends Worker {
        constructor(url,...args){
          super(url,...args);
          this.path=new URL(url,location.href).pathname;
          testWorkers.push(this.path);
        }
        postMessage(message,...args){
          if(window.failWorker===this.path){
            window.failWorker=null;
            queueMicrotask(()=>this.onmessage({data:{error:'unavailable'}}));
            return;
          }
          super.postMessage(message,...args);
        }
      };
    """)
    page.goto(origin)
    at = page.locator
    config = at('[data-v=vConfig]')
    root = at('#vReviewDrafts')
    menu = at('#vReviewChoice')
    editor = at('#vMerge')
    at('#vFormat').select_option('merge')
    at('#vReviewEditor > summary').click()
    expect(menu.locator('option')).to_have_count(73)
    records = page.evaluate("""async()=>{
      const {reviewOptions}=await import('/rc88-review-editor.mjs');
      return (await reviewOptions()).map(e=>({
        source:e.source,profile:e.profile,hash:e.hash,template:e.template,
        service:!!e.service,code:e.row.findings.includes('ASM_ASSOCIATION')?'ASM_ASSOCIATION':e.row.findings[0],
        change:e.setting?.change||e.row.recoveryControl?.example?.change
      }));
    }""")
    service = next(r for r in records if r['service'])

    def choose(row):
        config.click()
        menu.select_option(row['source'])

    def check_alternative():
        choose(service)
        root.get_by_role('button', name='Check alternative', exact=True).click()
        expect(at('#vSaveUndo')).to_be_enabled()
        expect(at('#vDownloadConf')).to_be_enabled()

    def no_exports(modeled=False):
        for field in ['vSaveUndo', 'vDownloadConf', 'vSend']:
            expect(at('#'+field)).to_be_disabled()
        if modeled:
            expect(at('#vScript')).to_contain_text('delete ltm virtual')
        else:
            expect(at('#vScript')).to_be_empty()

    # A user may save the checked alternative. A silently replaced proposal
    # must never receive the example's script or diagnostic report.
    check_alternative()
    at('#vSaveUndo').evaluate('b=>b.onclick()')
    assert page.evaluate("downloads[0].name==='rollback.tmsh'&&downloads[0].body===vScript.textContent")
    for button in ['vSaveUndo', 'vSave', 'vDownloadConf']:
        check_alternative()
        editor.evaluate("e=>e.value+=' '")
        before = page.evaluate('downloads.length')
        at('#'+button).evaluate('b=>b.onclick()')
        assert page.evaluate('downloads.length') == before, button
        no_exports()

    # Invalidate the generation during the asynchronous digest sequence.
    for button in ['vSaveUndo', 'vDownloadConf']:
        check_alternative()
        assert page.evaluate("""async id=>{
          const before=downloads.length;
          const task=document.getElementById(id).onclick();
          vMerge.value+=' ';
          await task;
          return before===downloads.length;
        }""", button), button
        no_exports()

    # Switching the selected case invalidates an earlier successful draft.
    check_alternative()
    choose(next(r for r in records if r['template']))
    no_exports()
    expect(at('#vSave')).to_be_disabled()

    # A failed worker cannot retain evidence from a previous alternative.
    for path in ['/offline-worker.js', '/rc88-native-worker.js']:
        check_alternative()
        config.click()
        page.evaluate('path=>window.failWorker=path', path)
        root.get_by_role('button', name='Check original', exact=True).click()
        expect(at('#vItems')).to_contain_text('Verification stopped')
        expect(at('#vSave')).to_be_disabled()
        assert page.evaluate('window.failWorker===null')
        no_exports()

    # Check each original profile, including settings without a prior value.
    # The three LDAP templates have no public body or load action.
    config.click()
    at('#vLabBaseline > summary').click()
    expect(at('#vLabProfile option')).to_have_count(18)
    checks, credentials, risk_holds, inactive = 0, 0, 0, 0
    for row in records:
        choose(row)
        if row['template']:
            root.get_by_role('button', name='Check credential recovery requirements').click()
            expect(root).to_contain_text('cannot recover the original credential')
            expect(root.locator('input,textarea')).to_have_count(0)
            credentials += 1
            no_exports()
            continue
        if row['service']:
            root.get_by_role('button', name='Check original', exact=True).click()
        else:
            at('#vLabProfile').select_option(row['profile'])
            at('#vUseLab').click()
            expect(at('#vPendingMerge')).to_be_hidden()
            editor.fill(row['change'])
            at('#vRun').click()
        expect(at('#vState')).to_have_text('Change blocked')
        historical = row['service'] and row['profile'] == 'asm,gtm,ltm'
        modeled = row['service'] and (row['profile'] == 'asm,ltm' or historical)
        if historical:
            assert row['code'] == 'ASM_ASSOCIATION' and row['source'].startswith('rc30-asm-services #')
            inactive += 1
        expect(at('#vTx')).to_have_text('PASS' if modeled else 'REVIEW')
        expect(at('#vBack')).to_have_text('Verified' if modeled else 'Blocked')
        if modeled:
            expect(at('#vRisk')).to_have_text('BLOCK')
            expect(at('#vItems')).to_contain_text(row['code'])
            risk_holds += 1
        no_exports(modeled)
        # Check handlers directly too. Disabled buttons alone are insufficient.
        assert page.evaluate("""async ([hash,risk,historical])=>{
          const before=downloads.length;
          await vSaveUndo.onclick();
          await vDownloadConf.onclick();
          if(downloads.length!==before)return false;
          await vSave.onclick();
          const r=JSON.parse(downloads.at(-1).body);
          if(historical){
            const {record,comparison}=r.recordedMerge;
            if(!record?.exact||record.modules!=='asm,gtm,ltm'||record.proposalSha256!==hash||
               record.baselineSha256!==r.tx.change_report.sha256.baseline||
               record.native!=='ACCEPTED'||record.strict!=='REVIEW'||record.rollback!==false||
               !record.warnings.includes('ASM_ASSOCIATION')||!record.warnings.includes('ROLLBACK_REQUIRED')||
               comparison.source!=='RECORDED_VE'||comparison.decision!=='ACCEPTED'||
               comparison.strict!=='PASS'||comparison.reason!=='RISK_BLOCK'||
               comparison.eligible!==false||comparison.nativeVerified!==false||comparison.deploymentEnabled!==false||
               r.tx.generated_rollback.command_count!==6||r.tx.generated_rollback.matches_baseline!==true)return false;
          }
          return downloads.length===before+1&&r.tx.change_report.sha256.proposal===hash&&
            r.recordedMerge.blocked===true&&r.sendable===false&&r.tx.change_report.decision==='BLOCK'&&
            (risk?r.preflight===null&&r.tx.generated_rollback.status==='PASS'&&r.tx.rollback_gate.verified===true&&
             r.tx.generated_rollback.script===vScript.textContent&&r.tx.generated_rollback.native_verified===false&&
             r.tx.change_report.factors.some(f=>f.code===risk&&f.points===80):
             r.preflight.source==='RUST_MODEL'&&r.preflight.blocked===true&&
             r.tx.generated_rollback.status==='NOT_RUN'&&!r.tx.generated_rollback.script&&
             r.tx.rollback_gate.verified===false);
        }""", [row['hash'], row['code'] if modeled else None, historical]), row['source']
        checks += 1
    assert (checks, credentials, risk_holds, inactive) == (70, 3, 47, 16)
    assert page.evaluate("testWorkers.filter(path=>path==='/rc88-native-worker.js').length") >= 71
    # The verifier shares these export controls with TMSH transactions.
    config.click()
    at('#vSample').click()
    at('#vRun').click()
    expect(at('#vSaveUndo')).to_be_enabled()
    assert page.evaluate("""async()=>{
      const before=downloads.length;
      await vSaveUndo.onclick();
      if(downloads.length!==before+1||downloads.at(-1).body!==vScript.textContent)return false;
      vBatch.value+=' ';
      await vSaveUndo.onclick();
      return downloads.length===before+1;
    }""")
    no_exports()
    assert not errors, errors
    page.close()
    print('73 original review paths passed, including stale downloads and worker failures')


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            exercise(browser, f'http://127.0.0.1:{server.server_port}/')
            browser.close()
        finally:
            server.shutdown()
