"""Exercise the offline review catalog in Studio using the actual WASM worker."""
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(10000)
    errors, prompts, urls = [], [], []
    page.on('pageerror', lambda error: errors.append(str(error)))
    allow = False

    def confirm(dialog):
        prompts.append(dialog.type)
        if dialog.type == 'confirm' and allow:
            dialog.accept()
        else:
            dialog.dismiss()

    def offline(route):
        req = route.request
        if req.method == 'GET' and req.url.startswith(origin):
            urls.append(req.url)
            return route.continue_()
        errors.append(req.url)
        route.abort()

    page.route('**/*', offline)
    page.on('dialog', confirm)
    page.goto(origin)
    at = page.locator
    qualification = at('[data-v=vQualification]')
    qualification.click()
    root = at('#vReviewCatalog')
    summary = root.get_by_text('Browse 887 offline reviews', exact=True)
    expect(summary).to_be_visible()
    assert origin + 'rc88-review-catalog-data.mjs' not in urls
    summary.click()
    status = root.locator('.catalogStatus')
    expect(status).to_contain_text('1–10 of 887')
    profile = root.get_by_label('VE profile', exact=True)
    outcome = root.get_by_label('VE result', exact=True)
    search = root.get_by_role('searchbox')
    entries = root.locator('.catalogEntry')
    pager = root.locator('.catalogPager')
    next_page = pager.get_by_role('button', name='Next')
    prev_page = pager.get_by_role('button', name='Previous')
    next_page.click()
    expect(status).to_contain_text('11–20 of 887')
    prev_page.click()
    expect(prev_page).to_be_disabled()
    # Exercise all pagination boundaries and compare every rendered action to
    # the declaration bytes selected by its profile and catalog index.
    assert page.evaluate("""async()=>{
      const {default:rows}=await import('/rc88-review-catalog-data.mjs');
      const root=document.querySelector('#vReviewCatalog'),seen=new Set();
      const next=root.querySelector('.catalogPager button:last-child');
      let withheld=0;
      for(let i=0;i<89;i++){
        const cards=[...root.querySelectorAll('.catalogEntry')];
        if(cards.length!==(i===88?7:10))return false;
        for(const card of cards){
          const button=card.querySelector('button'),pre=card.querySelector('pre');
          if(!button){
            if(pre)return false;
            withheld++;
            continue;
          }
          const {catalogIndex:index,catalogProfile:profile}=button.dataset;
          const row=rows.find(r=>r.modules===profile&&r.index===Number(index));
          if(!row||row.template||!row.text||row.text!==pre.textContent)return false;
          seen.add(profile+'/'+index);
        }
        if(next.disabled!==(i===88))return false;
        if(!next.disabled)next.click();
      }
      return withheld===8&&seen.size===879;
    }""")
    expect(next_page).to_be_disabled()
    for key, count in [('asm,ltm', 452), ('apm,ltm', 435)]:
        profile.select_option(key)
        expect(status).to_contain_text(f'of {count}')
    profile.select_option('')
    for key, count in [('accepted', 511), ('rejected', 364), ('warning', 12)]:
        outcome.select_option(key)
        expect(status).to_contain_text(f'of {count}')
    search.fill('no-such-fixture-qa')
    expect(status).to_contain_text('No matching reviews')
    expect(entries).to_have_count(0)
    expect(pager).to_be_hidden()
    root.get_by_role('button', name='Clear filters').click()
    expect(status).to_contain_text('of 887')
    search.fill('ldap')
    expect(root).to_contain_text('temporary credentials')
    expect(root).not_to_contain_text('@EPHEMERAL@')
    search.fill('01071176')
    expect(root).to_contain_text('LDAP_ADMIN_PASSWORD')
    expect(root.locator('.catalogPreview')).to_have_count(0)
    search.fill('')
    editor = at('#vMerge')
    previous = ''
    for group, modules in [('accepted', 'asm,ltm'), ('rejected', 'apm,ltm'), ('warning', 'asm,ltm')]:
        profile.select_option(modules)
        outcome.select_option(group)
        entry = entries.filter(has=page.locator('button')).first
        entry.locator('summary').click()
        sample = entry.locator('pre').text_content()
        assert sample
        assert root.evaluate('r=>r.scrollWidth<=r.clientWidth+1'), (width, group)
        button = entry.get_by_role('button', name='Check this example offline')
        if group == 'accepted':
            # Corrupt one recorded profile binding after rendering the list.
            # Selection must recheck its own evidence before editor handoff.
            button.evaluate("""async b=>{
              const {default:data}=await import('/rc88-full-data.mjs');
              const {default:rows}=await import('/rc88-review-catalog-data.mjs');
              const r=rows.find(r=>r.index===Number(b.dataset.catalogIndex)&&r.modules===b.dataset.catalogProfile);
              const target=data.lookup[r.sha256],i=1+data.profiles.indexOf(r.modules),original=target[i];
              window.restoreCatalog=()=>target[i]=original;
              target[i]=-1;
            }""")
            button.click()
            expect(entry).to_contain_text('Unable to verify this example')
            expect(editor).to_have_value('')
            page.evaluate('restoreCatalog()')
        if previous:
            allow = False
            button.click()
            expect(entry).to_contain_text('Your inputs are unchanged')
            expect(editor).to_have_value(previous)
            expect(root).to_be_visible()
        allow = True
        before = urls.count(origin + 'offline-worker.js')
        button.click()
        expect(at('#vReview')).to_be_visible()
        expect(at('#vRun')).to_be_enabled()
        assert urls.count(origin + 'offline-worker.js') > before
        expect(editor).to_have_value(sample)
        expect(at('#vBaseline')).to_contain_text(modules.upper().replace(',', ' + '))
        expect(at('#vTx')).to_have_text('REVIEW')
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vNative')).to_have_text('Not run')
        previous = sample
        qualification.click()
        expect(profile).to_have_value(modules)
        expect(outcome).to_have_value(group)
    if width >= 600:
        # Exercise the same catalog component with a single real browser
        # worker to verify every handoff without creating 879 Chrome workers.
        assert page.evaluate("""async()=>{
          const {mountCatalog}=await import('/rc88-review-catalog.mjs');
          const {default:data}=await import('/rc88-review-catalog-data.mjs');
          const {modeledBaseline}=await import('/merge-generator.mjs');
          const worker=new Worker('/offline-worker.js'),seen=new Set();
          const fixture=document.createElement('section');
          document.getElementById('vQualification').append(fixture);
          let selected;
          try{
            await mountCatalog(fixture, async(modules,base,change)=>{
              if(modules!==selected.modules||base!==modeledBaseline(modules)||change!==selected.text)return false;
              const result=await new Promise((resolve,reject)=>{
                worker.onmessage=event=>resolve(event.data);
                worker.onerror=reject;
                worker.postMessage({mode:1,target:'17.5.1.6',strict:true,network:'',base,change});
              });
              if(result.change_report.sha256.proposal!==selected.sha256||result.status!=='REVIEW'||
                 result.rollback_gate.verified!==false||result.native_verified!==false||
                 JSON.stringify([...new Set(result.findings.map(f=>f.code))])!==JSON.stringify(selected.findings))return false;
              seen.add(modules+'/'+selected.index);
              return true;
            });
            const shell=fixture.querySelector('details');
            shell.open=true;
            await shell.ontoggle();
            for(let i=0;i<89;i++){
              for(const button of fixture.querySelectorAll('[data-catalog-index]')){
                const {catalogIndex:index,catalogProfile:profile}=button.dataset;
                selected=data.find(r=>r.modules===profile&&r.index===Number(index));
                const card=button.closest('details');
                card.open=true;
                await button.onclick();
                if(!seen.has(profile+'/'+index))throw Error('Replay mismatch at '+profile+'/'+index);
                card.open=false;
              }
              fixture.querySelector('.catalogPager button:last-child').click();
            }
            return seen.size;
          }finally{worker.terminate();fixture.remove()}
        }""") == 879
        print('Verified all 879 non-sensitive catalog submissions with browser WASM', flush=True)
    assert prompts == ['confirm'] * 4 and not errors, (prompts, errors)
    page.close()
    print(f'{width}px catalog passed all 887 entries, selection integrity, cancellation and WASM handoff', flush=True)


def corrupted(browser, origin):
    for field, mutation in [
        ('proposal', "copy.find(r=>r.text).text+=' '"),
        ('redaction', "copy.find(r=>r.text===null).text='unapproved'"),
        ('profile', "copy[0].modules='ltm'"),
        ('result', "copy[0].native='SYNTAX_REJECTED'")
    ]:
        page = browser.new_page(service_workers='block')

        def replace(route):
            response = route.fetch()
            module = response.text().replace('export default ', 'const original=', 1)
            module += '\nconst copy=structuredClone(original);' + mutation + ';export default copy;'
            route.fulfill(response=response, body=module)

        page.route(origin + 'rc88-review-catalog-data.mjs', replace)
        page.goto(origin)
        page.locator('[data-v=vQualification]').click()
        root = page.locator('#vReviewCatalog')
        root.get_by_text('Browse 887 offline reviews', exact=True).click()
        expect(root).to_contain_text('catalog could not be verified')
        expect(root.locator('pre,button')).to_have_count(0)
        expect(page.locator('#vMerge')).to_have_value('')
        page.close()
        print(f'Changed {field} blocked before preview', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for width in (375, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', width)
            corrupted(browser, f'http://127.0.0.1:{server.server_port}/')
            browser.close()
        finally:
            server.shutdown()
