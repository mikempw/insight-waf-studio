"""Cookie profile walkthrough. No browser cookie state or real client inputs are used."""
from http.server import ThreadingHTTPServer
from hashlib import sha256
import json
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import sync_playwright, expect

matrix = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = matrix['Assets'], matrix['replace_draft']


def transactions(page):
    # Reconstruct only the network-independent test text. These hashes match
    # cookieBatches() joined with LF, including the deliberately wrong undo.
    dual = page.evaluate("async ()=>(await import('./rc91-http-vectors.mjs')).dual")
    create = 'create ltm persistence cookie /Common/qa_browser defaults-from /Common/cookie method '
    edit = 'modify ltm persistence cookie /Common/qa_browser cookie-name '
    wrong = '\n'.join([create+'hash cookie-name ShopRoute hash-offset 1 hash-length 8',
                       edit+'ShopBackup hash-offset 2 hash-length 12',edit+'ShopRoute hash-offset 3 hash-length 8'])
    listener = dual[7].replace('.3:80 ','.3:443 ').replace('} source-address-translation',
        '/Common/clientssl { context clientside } } persist replace-all-with { /Common/qa_browser { default yes } } source-address-translation')
    insert = '\n'.join(dual[:7]+[create+'insert cookie-name ShopRoute', listener])
    mirror = insert.replace('cookie-name ShopRoute','cookie-name ShopRoute mirror enabled')
    assert sha256(wrong.encode()).hexdigest() == 'adab87da2c8e662777b6d21638c8c09aa0a0bbf2bd532e7f85b77334c8e260b4'
    assert sha256(mirror.encode()).hexdigest() == 'c021c8e6523920e5fa01f09349a0c8c17c3f362002f062944afc061a0cee2191'
    assert sha256(insert.encode()).hexdigest() == 'ceccaacdf5c5bff0155b522a62eb26a9717a43dcbd9f79b7cdca52adc0e245c9'
    at = page.locator
    batch, items = at('#vBatch'), at('#vItems')
    at('#vFormat').select_option('tmsh')
    batch.fill(wrong)
    at('#vRun').click()
    expect(items).to_contain_text('The last command sets offset 3.')
    expect(items).to_contain_text('Both lab VEs accepted these commands')
    expect(at('#vState')).to_have_text('Review needed')
    expect(at('#vRisk')).to_have_text('Offset differs')
    expect(at('#vSend')).to_be_disabled()
    at('[data-v=vConfig]').click()
    batch.fill(mirror)
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(items).to_contain_text('01070632:3')
    expect(items).to_contain_text('Mirroring was refused for insert.')
    expect(at('#vSend')).to_be_disabled()
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(items).to_contain_text('Alternative accepted by both VEs')
    assert insert in items.text_content()
    button = items.get_by_role('button',name='Review tested alternative')
    replace_draft(page,button,False)
    expect(batch).to_have_value(mirror)
    replace_draft(page,button,True)
    expect(batch).to_have_value(insert)
    expect(items).to_contain_text('Both lab VEs accepted these commands')
    expect(items).to_contain_text('did not verify cookie exchange')
    expect(at('#vSend')).to_be_disabled()


def previews(page):
    at = page.locator
    at('#vFormat').select_option('merge')
    at('#vPersistenceBuilder > summary').click()
    expect(at('#vPersistenceCase')).to_have_value('http-cookie')
    at('#vPersistenceMode').select_option('cookie')
    expect(at('#vPersistenceCase')).to_have_value('http-insert')
    at('#vPersistenceBuilder').get_by_text('Preview profiles, pool and virtual server', exact=True).click()
    rows = page.evaluate("""async ()=>{
        const {cookieprofileExamples}=await import('./rc91-cookieprofile-examples.mjs');
        const rows=cookieprofileExamples(),expected=new Map(rows.map(r=>[r.id,r.text]));
        const read=id=>document.getElementById('vPersistence'+id);
        const set=(id,value)=>{const el=read(id);el.value=value;el.dispatchEvent(new Event('change'))};
        if(read('Group').options.length!==2)throw Error('Unexpected service');
        for(const group of read('Group').options){
            set('Group',group.value);
            for(const row of read('Case').options){
                set('Case',row.value);
                const text=read('Preview').textContent,guide=document.querySelector('#vCookieGuide').textContent;
                if(expected.get(row.value)!==text||!expected.delete(row.value))throw Error(row.value);
                if(guide.includes('withholds Secure')!==(group.value==='http'&&text.includes(' secure enabled ')))
                    throw Error(row.value);
                if(guide.includes('client SSL')!==(group.value==='https'))throw Error(row.value);
                if(read('Builder').scrollWidth>read('Builder').clientWidth+1)throw Error(row.value);
            }
        }
        if(expected.size)throw Error('Unreachable examples '+expected.size);
        return rows;
    }""")
    assert len(rows) == 96
    return rows


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(9000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))

    def local_only(route):
        request = route.request
        if request.method == 'GET' and request.url.startswith(origin.rstrip('/') + '/') and '?' not in request.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    # No request to the worker may contain real client cookie fields. Refuse
    # response claims that contradict the configured profile or traffic scope.
    page.add_init_script("""window.Worker=class extends Worker{
        postMessage(message){
            if(message.flow){
                if(Object.keys(JSON.parse(message.flow)).some(k=>/cookie/i.test(k)))throw Error('Unexpected request fields');
                if(window.tamper){
                    const receive=this.onmessage, fault=window.tamper;
                    window.tamper=null;
                    this.onmessage=event=>{
                        const c=event.data.flow.after.cookie_persistence;
                        if(fault==='tls')c.client_ssl=!c.client_ssl;
                        else c.cookie_verified=true;
                        receive(event);
                    };
                }
            }
            super.postMessage(message);
        }
    };""")
    page.route('**/*', local_only)
    page.goto(origin)
    transactions(page)
    page.goto(origin)
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vMerge'), at('#vItems')
    group, case, generate = [at('#vPersistence'+s) for s in ('Group','Case','Generate')]
    output, after = at('#vFlowResult'), at('#vFlowAfter')
    card, run = after.locator('.flowCookie'), at('#vFlowRun')
    rows = previews(page)
    examples = {row['id']:row['text'] for row in rows}
    at('#vPersistenceProfile').select_option('asm,ltm' if width == 1280 else 'apm,ltm')
    editor.fill('ltm node /Common/customer { address 192.0.2.61 }')
    receipt = json.loads(Path(__file__).with_name('rc91-ve-matrix-cookieprofile.json').read_bytes())
    assert receipt['validationOnly'] and receipt['unchanged'] and not receipt['rollbackVerified']
    verdicts = {}
    for row, a, b in zip(rows, *receipt['reports'], strict=True):
        assert a[1] == b[1]
        verdicts[row['id']] = a[1]

    def load(name, cancel=False):
        config.click()
        group.select_option(name.split('-')[0])
        case.select_option(name)
        expect(items).to_be_empty()
        if cancel:
            before = editor.input_value()
            replace_draft(page, generate, False)
            expect(editor).to_have_value(before)
        replace_draft(page, generate, True)
        expect(at('#vReview')).to_be_visible()
        expect(editor).to_have_value(examples[name])
        expect(at('#vSend')).to_be_disabled()
        labels = {'ACCEPTED':'Accepted by the lab VE', 'MCPD_REJECTED':'Rejected by MCPD',
                  'SYNTAX_REJECTED':'Syntax rejected', 'INPUT_REJECTED':'Input rejected'}
        expect(items).to_contain_text(labels[verdicts[name]])
        at('#vFlow > summary').click()
        expect(at('#vFlowDestination')).to_have_value('198.51.100.99')
        expect(at('#vFlowPort')).to_have_value('443' if name.startswith('https-') else '80')
        expect(at('#vFlowHostname')).to_have_value('shop.example.invalid')
        expect(at('#vFlowSecond')).to_have_count(0)
        expect(at('#vFlow input[id*=Cookie]')).to_have_count(0)

    def snapshot():
        return [at(k).text_content() for k in ('#vState','#vTx','#vBack','#vRisk')]+[
            at('#vSaveUndo').is_disabled(),at('#vDownloadConf').is_disabled(),editor.input_value()]

    def trace(method):
        before = snapshot()
        run.click()
        expect(card).to_contain_text('No cookie value was used')
        if method:
            expect(card).to_contain_text('Cookie method · '+method)
            expect(card).to_contain_text('First request · no cookie')
            expect(card).to_contain_text('Returning request')
        else:
            expect(card).to_contain_text('Cookie behavior unresolved')
            expect(card).not_to_contain_text('Returning request')
        expect(at('#vSend')).to_be_disabled()
        assert before == snapshot()
        assert at('#vFlow').evaluate('node=>node.scrollWidth<=node.clientWidth+1')

    load('http-insert', cancel=True)
    trace('insert')
    expect(card).to_contain_text('Name ShopRoute')
    for fault in ('tls','verified'):
        page.evaluate('fault=>window.tamper=fault', fault)
        run.click()
        expect(at('#vFlowStatus')).to_contain_text('Could not confirm')
        expect(output).to_be_empty()
    at('#vFlowPort').fill('8000')
    expect(output).to_be_empty()
    run.click()
    expect(after).to_contain_text('No matching virtual server')
    expect(card).to_have_count(0)
    load('http-insert-flags')
    trace('insert')
    expect(card).to_contain_text('Secure enabled')
    expect(card).to_contain_text('HttpOnly enabled')
    expect(card).to_contain_text('withholds Secure')
    load('https-insert-flags')
    trace('insert')
    expect(card).not_to_contain_text('withholds Secure')
    expect(card).to_contain_text('HTTPS assumes successful client TLS termination')
    for method in ('passive','rewrite','hash'):
        load('https-'+method)
        trace(method)
    load('http-hash-slice')
    trace('hash')
    expect(card).to_contain_text('Hash offset 1')
    expect(card).to_contain_text('Hash length 8')
    load('https-fallback')
    trace('insert')
    expect(card).to_contain_text('Source address fallback is configured')
    for name, hold in (('http-insert-none','COOKIE_NAME'),('https-rewrite-none','COOKIE_NAME')):
        load(name)
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vBack')).to_have_text('Verified')
        expect(items).to_contain_text(hold)
        expect(at('#vSaveUndo')).to_be_disabled()
        trace(None)
    load('https-rewrite-implicit')
    trace(None)
    load('http-insert-slice')
    trace(None)
    for name, alternative in [('http-missing','insert'),('https-detached','insert'),('http-unknown','insert'),
                              ('https-hash-offset-65536','hash'),('http-passive-none','passive'),
                              ('https-rewrite-mirror','rewrite')]:
        load(name)
        run.click()
        expect(after).to_contain_text('rejected this exact proposal')
        expect(card).to_have_count(0)
        items.get_by_text('Compare a lab alternative', exact=True).click()
        assert items.locator('details pre').text_content() == examples[name.split('-')[0]+'-'+alternative]
        before = snapshot()
        items.get_by_role('button', name='Check alternative offline').click()
        expect(items).to_contain_text('The original proposal is unchanged.')
        assert before == snapshot()
        expect(at('#vSend')).to_be_disabled()

    config.click()
    edited = examples['http-insert'].replace('stick91_', 'local_')
    editor.fill(edited)
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(items).not_to_contain_text('Accepted by the lab VE')
    at('#vFlow > summary').click()
    expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    at('#vFlowDestination').fill('198.51.100.99')
    at('#vFlowPort').fill('80')
    trace('insert')
    expect(card).to_contain_text('/Common/local_browser')
    config.click()
    at('#vPersistenceMode').select_option('mask')
    expect(items).to_be_empty()
    expect(case).to_have_value('http-subnet')
    at('#vPersistenceMode').select_option('profiles')
    expect(case).to_have_value('http-cookie')
    expect(at('#vCookieGuide')).to_have_count(0)
    assert not errors, errors
    page.close()
    print(width, 'passed 96 cookie previews, first and returning requests, TLS scope and comparison checks', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', size)
            browser.close()
        finally:
            server.shutdown()
