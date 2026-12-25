"""Compare source mask keys locally without observing a real client or session."""
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
from runpy import run_path
from threading import Thread
from playwright.sync_api import sync_playwright, expect

matrix = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = matrix['Assets'], matrix['replace_draft']


def previews(page):
    at = page.locator
    at('#vFormat').select_option('merge')
    at('#vPersistenceBuilder > summary').click()
    expect(at('#vPersistenceCase')).to_have_value('http-cookie')
    at('#vPersistenceMode').select_option('mask')
    expect(at('#vPersistenceCase')).to_have_value('http-subnet')
    at('#vPersistenceBuilder').get_by_text('Preview profiles, pool and virtual server', exact=True).click()
    rows = page.evaluate("""async ()=>{
        const {sourcemaskExamples}=await import('./rc91-sourcemask-examples.mjs');
        const rows=sourcemaskExamples(), expected=new Map(rows.map(r=>[r.id,r.text]));
        const read=id=>document.getElementById('vPersistence'+id);
        const set=(key,value)=>{const node=read(key);node.value=value;node.dispatchEvent(new Event('change'))};
        if(read('Group').options.length!==2)throw Error('Unexpected service');
        for(const group of read('Group').options){
            set('Group',group.value);
            for(const row of read('Case').options){
                set('Case',row.value);
                const src=read('Preview').textContent;
                if(expected.get(row.value)!==src||!expected.delete(row.value))throw Error(row.value);
                if(read('Builder').scrollWidth>read('Builder').clientWidth+1)throw Error(row.value);
            }
        }
        if(expected.size)throw Error('Unreachable examples '+expected.size);
        return rows;
    }""")
    assert len(rows) == 88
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

    # Test echo binding for the second client and reject unearned traffic credit.
    page.add_init_script("""window.Worker=class extends Worker{
        postMessage(message){
            if(message.flow && window.tamper && JSON.parse(message.flow).source==='203.0.113.91'){
                const receive=this.onmessage, fault=window.tamper;
                window.tamper=null;
                this.onmessage=event=>{
                    const flow=event.data.flow;
                    if(fault==='echo')flow.request.source='203.0.113.12';
                    else flow.after.source_group.traffic_verified=true;
                    receive(event);
                };
            }
            super.postMessage(message);
        }
    };""")
    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vMerge'), at('#vItems')
    group, case, generate = [at('#vPersistence'+s) for s in ('Group','Case','Generate')]
    output, after = at('#vFlowResult'), at('#vFlowAfter')
    source, second = at('#vFlowSource'), at('#vFlowSecond')
    card, run = after.locator('.flowSourceGroup'), at('#vFlowRun')
    rows = previews(page)
    examples = {row['id']: row['text'] for row in rows}
    profile = 'asm,ltm' if width == 1280 else 'apm,ltm'
    at('#vPersistenceProfile').select_option(profile)
    editor.fill('ltm node /Common/customer { address 192.0.2.61 }')
    receipt = json.loads(Path(__file__).with_name('rc91-ve-matrix-sourcemask.json').read_bytes())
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
        expect(source).to_have_value('203.0.113.11')
        expect(second).to_have_value('203.0.113.91')
        expect(at('#vFlowDestination')).to_have_value('198.51.100.99')
        expect(at('#vFlowPort')).to_have_value('80')
        expect(at('#vFlowHostname')).to_have_value('shop.example.invalid' if name.startswith('http-') else '')

    def snapshot():
        return [at(k).text_content() for k in ('#vState','#vTx','#vBack','#vRisk')]+[
            at('#vSaveUndo').is_disabled(),at('#vDownloadConf').is_disabled(),editor.input_value()]

    def compare(result, key=None):
        before = snapshot()
        run.click()
        expect(card).to_contain_text(result)
        expect(card).to_contain_text('No persistence records, backend selection or delivery were verified')
        if key:
            expect(card).to_contain_text(key)
        expect(at('#vSend')).to_be_disabled()
        assert before == snapshot()
        assert at('#vFlow').evaluate('node=>node.scrollWidth<=node.clientWidth+1')

    same, different = 'Same configured source key','Different configured source keys'
    load('http-subnet', cancel=True)
    compare(same, '203.0.113.11 → 203.0.113.0')
    expect(card).to_contain_text('203.0.113.91 → 203.0.113.0')
    expect(card).to_contain_text('Mask 255.255.255.0 /24')
    expect(card).to_contain_text('Timeout 180 seconds')
    for fault in ('echo','traffic'):
        page.evaluate('fault=>window.tamper=fault', fault)
        run.click()
        expect(at('#vFlowStatus')).to_contain_text('Could not confirm')
        expect(output).to_be_empty()
    second.fill('203.0.114.11')
    expect(output).to_be_empty()
    compare(different, '203.0.114.11 → 203.0.114.0')
    second.fill(source.input_value())
    run.click()
    expect(at('#vFlowStatus')).to_contain_text('two distinct IPv4')
    expect(output).to_be_empty()
    second.fill('203.0.113.999')
    run.click()
    expect(at('#vFlowStatus')).to_contain_text('Check the second IPv4 address')
    expect(output).to_be_empty()
    second.fill('')
    compare('Source address key', '203.0.113.11 → 203.0.113.0')
    expect(card).not_to_contain_text('203.0.113.91')
    load('tcp-host')
    compare(different, '203.0.113.91 → 203.0.113.91')
    expect(card).to_contain_text('255.255.255.255 /32')
    load('http-quarter')
    compare(different, '203.0.113.91 → 203.0.113.64')
    source.fill('203.0.113.65')
    expect(output).to_be_empty()
    compare(same, '203.0.113.65 → 203.0.113.64')
    for name, hold in (('http-zero','PERSIST_MASK_SCOPE'),('http-ipv6','PERSIST_MASK_SCOPE'),('http-timeout-indefinite','PERSIST_TIMEOUT_SCOPE')):
        load(name)
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vBack')).to_have_text('Verified')
        expect(items).to_contain_text(hold)
        expect(at('#vSaveUndo')).to_be_disabled()
        compare('Source comparison unresolved')
    load('tcp-inherited')
    compare('Source comparison unresolved')
    expect(card).not_to_contain_text(' → ')
    for name in ('http-missing','tcp-detached','http-split','tcp-timeout-0'):
        load(name)
        run.click()
        expect(after).to_contain_text('rejected this exact proposal')
        expect(card).to_have_count(0)
        items.get_by_text('Compare a lab alternative', exact=True).click()
        assert items.locator('details pre').text_content() == examples[name.split('-')[0]+'-subnet']
        before = snapshot()
        items.get_by_role('button', name='Check alternative offline').click()
        expect(items).to_contain_text('The original proposal is unchanged.')
        assert before == snapshot()
        expect(at('#vSend')).to_be_disabled()

    config.click()
    edited = examples['http-subnet'].replace('stick91_', 'custom_')
    editor.fill(edited)
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(items).not_to_contain_text('Accepted by the lab VE')
    at('#vFlow > summary').click()
    expect(source).to_have_value('192.0.2.25')
    expect(second).to_have_value('')
    at('#vFlowDestination').fill('198.51.100.99')
    at('#vFlowPort').fill('80')
    second.fill('192.0.2.66')
    compare(same, '/Common/custom_client')
    config.click()
    at('#vPersistenceMode').select_option('profiles')
    expect(items).to_be_empty()
    expect(case).to_have_value('tcp-cookie')
    group.select_option('http')
    for original in ('http-source','http-custom-source'):
        case.select_option(original)
        replace_draft(page, generate, True)
        expect(at('#vTx')).to_have_text('PASS')
        expect(at('#vBack')).to_have_text('Verified')
        own_undo = at('#vScript').text_content().splitlines()
        assert own_undo[0] == 'delete ltm virtual /Common/stick91_service'
        assert len(own_undo) == (5 if original == 'http-custom-source' else 4)
        if original == 'http-custom-source':
            assert own_undo[-1] == 'delete ltm persistence source-addr /Common/stick91_client'
        at('#vFlow > summary').click()
        expect(source).to_have_value('192.0.2.17')
        if original == 'http-source':
            expect(second).to_have_count(0)
        else:
            expect(second).to_have_value('')
        before = snapshot()
        run.click()
        expect(after).to_be_visible()
        expect(after).not_to_contain_text(same)
        expect(at('#vSend')).to_be_disabled()
        assert before == snapshot() and at('#vScript').text_content().splitlines() == own_undo
        config.click()
    assert not errors, errors
    page.close()
    print(width, 'passed 88 source mask previews, grouped and distinct keys, guarded comparisons', flush=True)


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
