"""Run the two-site walkthrough locally. Traffic and monitor health stay unverified."""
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
    at('#vSitesBuilder > summary').click()
    expect(at('#vSitesMode')).to_have_value('configuration')
    expect(at('#vDnsHistory')).to_be_hidden()
    at('#vSitesMode').select_option('failover')
    expect(at('#vSitesCase')).to_have_value('dns-failover-standard')
    at('#vDnsHistory > summary').click()
    for phrase in ['RC.41', '8 east, 0 west', '0 east, 8 west', 'do not verify this proposal']:
        expect(at('#vDnsHistory')).to_contain_text(phrase)
    at('#vSitesBuilder').get_by_text('Preview configuration', exact=True).click()
    rows = page.evaluate("""async ()=>{
        const {failoverExamples}=await import('./rc91-failover-examples.mjs');
        const rows=failoverExamples(),expected=new Map(rows.map(r=>[r.id,r.text]));
        const read=id=>document.getElementById('vSites'+id);
        const set=(key,value)=>{const node=read(key);node.value=value;node.dispatchEvent(new Event('change'))};
        for(const group of read('Group').options){
            set('Group',group.value);
            for(const row of read('Case').options){
                set('Case',row.value);
                const src=read('Preview').textContent, map=read('Map').innerText;
                if(expected.get(row.value)!==src||!expected.delete(row.value))throw Error(row.value);
                if(!map.includes('UDP · 203.0.113.53:53')||!map.includes('TCP · 203.0.113.53:53'))throw Error(row.value);
                if(map.includes('Local HTTPS')!==(group.value!=='dns'))throw Error(row.value);
                if(map.includes('TTL 300 seconds')!==row.value.endsWith('-no-prober'))throw Error(row.value);
                const hasAddress=!row.value.endsWith('empty-prober')&&!row.value.endsWith('no-prober');
                if(map.includes('declared at 198.51.100.110')!==hasAddress)throw Error(row.value);
                if(read('Builder').scrollWidth>read('Builder').clientWidth+1)throw Error(row.value);
            }
        }
        if(expected.size)throw Error('Unreachable examples '+expected.size);
        return rows;
    }""")
    assert len(rows) == 66
    return rows


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(10000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))

    def local_only(route):
        request = route.request
        if request.method == 'GET' and request.url.startswith(origin.rstrip('/') + '/') and '?' not in request.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.add_init_script("""window.Worker=class extends Worker{
        postMessage(message){
            if(message.flow&&window.changeEcho){
                const receive=this.onmessage;
                window.changeEcho=false;
                this.onmessage=event=>{
                    event.data.flow.request.dns_query.name='other.example.invalid';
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
    group, case, generate = [at('#vSites'+s) for s in ('Group', 'Case', 'Generate')]
    phase, output, after, status = at('#vDnsPhase'), at('#vFlowResult'), at('#vFlowAfter'), at('#vFlowStatus')
    site = after.locator('.flowDnsSite')
    rows = previews(page)
    examples = {row['id']: row['text'] for row in rows}
    profile = 'asm,ltm' if width == 1280 else 'apm,ltm'
    at('#vSitesProfile').select_option(profile)
    editor.fill('ltm node /Common/customer { address 192.0.2.61 }')
    receipt = json.loads(Path(__file__).with_name('rc91-ve-matrix-failover.json').read_bytes())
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
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSitesReview')).to_contain_text('GTM is absent')
        expect(items).not_to_contain_text('8 east, 0 west')
        labels = {'ACCEPTED':'Accepted by the lab VE', 'MCPD_REJECTED':'Rejected by MCPD',
                  'SYNTAX_REJECTED':'Syntax rejected', 'INPUT_REJECTED':'Input rejected'}
        expect(items).to_contain_text(labels[verdicts[name]])
        at('#vFlow > summary').click()
        expect(at('#vDnsEnabled')).to_have_value('on')
        expect(at('#vFlowDestination')).to_have_value('203.0.113.53')
        expect(at('#vFlowPort')).to_have_value('53')
        expect(at('#vFlowProtocol')).to_have_value('udp')
        expect(phase).to_have_value('before')
        expect(at('#vDnsWeb')).to_have_count(0 if name.startswith('dns-') else 1)

    def trace(key, result, proto='Udp', port='443'):
        state = [at(k).text_content() for k in ('#vState','#vTx','#vBack','#vRisk')]
        if phase.input_value() != key:
            phase.select_option(key)
            expect(output).to_be_empty()
        at('#vDns'+proto).click()
        expect(at('#vFlowProtocol')).to_have_value(proto.lower())
        expect(at('#vFlowBefore .flowDnsSite')).to_contain_text('Site choice unresolved')
        expect(after.locator('.flowDns')).to_contain_text('Configured DNS listener · '+proto.upper())
        expect(site).to_contain_text('Site health is assumed')
        if result in ('east','west'):
            expect(site).to_contain_text('Candidate site')
            expect(site).to_contain_text('site91_'+result+'_host:site91_'+result+'_service')
            expect(site).to_contain_text('Address · 198.51.100.'+('111' if result == 'east' else '112'))
            expect(site).to_contain_text('Service port '+port)
        else:
            expect(site).to_contain_text(result)
            expect(site).not_to_contain_text('Address ·')
        expect(at('#vSend')).to_be_disabled()
        assert state == [at(k).text_content() for k in ('#vState','#vTx','#vBack','#vRisk')]
        assert at('#vFlow').evaluate('node=>node.scrollWidth<=node.clientWidth+1')

    load('dns-failover-standard', cancel=True)
    for proto in ('Udp','Tcp'):
        for key, selected in [('before','east'), ('outage','west'), ('return','east'), ('west','east'),
                              ('down','No available site'), ('unknown','Site choice unresolved')]:
            trace(key, selected, proto)
    page.evaluate('window.changeEcho=true')
    at('#vDnsUdp').click()
    expect(status).to_contain_text('Could not confirm')
    expect(output).to_be_empty()
    phase.select_option('custom')
    at('#vDnsMember1').fill(at('#vDnsMember0').input_value())
    at('#vFlowRun').click()
    expect(status).to_contain_text('Use distinct')
    expect(output).to_be_empty()
    phase.select_option('before')
    at('#vDnsName').fill('Site91.EXAMPLE.invalid.')
    at('#vFlowRun').click()
    expect(site).to_contain_text('Candidate site')
    at('#vDnsName').fill('other.example.invalid')
    expect(output).to_be_empty()
    at('#vFlowRun').click()
    expect(site).to_contain_text('Site choice unresolved')
    at('#vDnsEnabled').select_option('off')
    expect(output).to_be_empty()
    at('#vFlowRun').click()
    expect(after.locator('.flowDns')).to_be_visible()
    expect(site).to_have_count(0)
    load('ltm-failover-west-first')
    trace('before','west')
    trace('west','east','Tcp')
    load('dns-failover-alternate-port')
    trace('outage','west','Udp','8443')
    load('dns-failover-no-prober')
    trace('before','Site choice unresolved')
    load('waf-failover-standard')
    trace('outage','west')
    at('#vDnsWeb').click()
    expect(at('#vFlowDestination')).to_have_value('198.51.100.111')
    expect(at('#vFlowPort')).to_have_value('443')
    expect(after.locator('.flowWaf')).to_be_visible()
    expect(site).to_have_count(0)
    trace('outage','west','Tcp')

    for family, missing, fix in [('dns','pool','standard'), ('ltm','profile','derived'), ('waf','pool','standard')]:
        name = family+'-failover-missing-'+missing
        load(name)
        at('#vDnsUdp').click()
        expect(after).to_contain_text('rejected this exact proposal')
        expect(site).to_have_count(0)
        items.get_by_text('Compare a lab alternative', exact=True).click()
        assert items.locator('details pre').text_content() == examples[family+'-failover-'+fix]
        items.get_by_role('button', name='Check alternative offline').click()
        expect(items).to_contain_text('The original proposal is unchanged.')
        expect(editor).to_have_value(examples[name])
        expect(at('#vSend')).to_be_disabled()

    config.click()
    edited = examples['dns-failover-standard'].replace('site91_', 'custom_')
    editor.fill(edited)
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vSitesReview')).to_have_count(0)
    expect(items).to_contain_text('No matching declaration in the recorded VE tests')
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(items).not_to_contain_text('Rejected by MCPD')
    at('#vFlow > summary').click()
    expect(at('#vDnsEnabled')).to_have_value('off')
    expect(phase).to_have_count(0)
    at('#vDnsEnabled').select_option('on')
    expect(at('#vDnsName')).to_have_value('')
    at('#vFlowDestination').fill('203.0.113.53')
    at('#vFlowPort').fill('53')
    at('#vDnsName').fill('site91.example.invalid')
    for i, base in enumerate(('east','west')):
        at('#vDnsMember'+str(i)).fill('/Common/custom_'+base+'_host:custom_'+base+'_service')
        at('#vDnsHealth'+str(i)).select_option('available' if i else 'offline')
    at('#vFlowRun').click()
    expect(site).to_contain_text('custom_west_host:custom_west_service')
    expect(at('#vSend')).to_be_disabled()
    assert not errors, errors
    page.close()
    print(width, 'passed 66 previews, paired corrections, UDP/TCP site choices and custom inventory', flush=True)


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
