"""Trace fixed port examples in Studio with only same-origin static asset reads."""
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
from runpy import run_path
from threading import Thread
from playwright.sync_api import expect, sync_playwright


matrix = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = matrix['Assets'], matrix['replace_draft']


def receipts(page, profile):
    rows = page.evaluate("""async profile=>{
        const {fireportsExamples}=await import('./rc91-fireports-examples.mjs');
        const {firefixExamples}=await import('./rc91-firefix-examples.mjs');
        const {serviceComparison}=await import('./rc91-service-comparison.mjs');
        const {modeledBaseline}=await import('./merge-generator.mjs');
        const base=modeledBaseline(profile),groups={};
        for(const [part,cases] of Object.entries({fireports:fireportsExamples(),firefix:firefixExamples()})){
            const results=[];
            for(const {id,text} of cases){
                const correction=await serviceComparison(base,text,profile);
                results.push([id,text,correction?.text??null]);
            }
            groups[part]=results;
        }
        return groups;
    }""", profile)
    outcomes = {}
    for part, cases in rows.items():
        record = json.loads(Path(__file__).with_name('rc91-ve-matrix-'+part+'.json').read_bytes())
        assert record['validationOnly'] and record['unchanged']
        for (name, text, correction), a, b in zip(cases, *record['reports'], strict=True):
            assert a[1] == b[1]
            assert (correction is None) == (a[1] == 'ACCEPTED'), name
            outcomes[name] = (text, a[1], correction)
    return outcomes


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

    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vMerge'), at('#vItems')
    profile = 'apm,ltm' if width == 320 else 'asm,ltm'
    at('#vFormat').select_option('merge')
    at('#vFirewallBuilder > summary').click()
    at('#vFireportsBuilder > summary').click()
    group, choice, preview, generate = [at('#vFireports'+s) for s in ('Group', 'Case', 'Preview', 'Generate')]
    after, output, port = at('#vFlowAfter'), at('#vFlowResult'), at('#vFlowSourcePort')
    filter_box, waf = after.locator('.flowFirewall'), after.locator('.flowWaf')
    target, probe = at('#vFlowFireportsTarget'), at('#vFireportsProbe')
    expect(choice).to_have_value('enforced-exact')
    at('#vFireportsProfile').select_option(profile)
    at('#vFireportsDrafts details > summary').click()
    previews = page.evaluate("""()=>{
        const el=name=>document.getElementById('vFireports'+name);
        const select=(name,value)=>{el(name).value=value;el(name).dispatchEvent(new Event('change'))};
        const seen={};
        for(const family of el('Group').options){
            select('Group',family.value);
            if(el('Case').options.length!==40)throw Error(family.value);
            for(const option of el('Case').options){
                select('Case',option.value);
                const text=el('Preview').textContent;
                const mode=text.includes('fw-staged-policy ')?'Staged':'Enforced';
                if(!el('Map').textContent.includes(mode)||el('Builder').scrollWidth>el('Builder').clientWidth+1)
                    throw Error(option.value);
                seen[option.value]=text;
            }
        }
        return seen;
    }""")
    assert len(previews) == 160
    outcomes = receipts(page, profile)
    assert {name: item[0] for name, item in outcomes.items()} == previews
    editor.fill('ltm node /Common/customer { address 192.0.2.20 }')

    def load(name, cancel=False):
        config.click()
        family = name.split('-')[0]
        group.select_option(family)
        choice.select_option(name)
        expect(items).to_be_empty()
        assert preview.text_content() == previews[name]
        if cancel:
            previous = editor.input_value()
            replace_draft(page, generate, False)
            assert editor.input_value() == previous
        replace_draft(page, generate, True)
        expect(at('#vReview')).to_be_visible()
        expect(editor).to_have_value(previews[name])
        expect(at('#vSend')).to_be_disabled()
        expect(items).to_contain_text('The two lab profiles do not list AFM')
        verdict = outcomes[name][1]
        labels = {'MCPD_REJECTED': 'Rejected by MCPD', 'ACCEPTED': 'Accepted by the lab VE',
                  'SYNTAX_REJECTED': 'Syntax rejected', 'INPUT_REJECTED': 'Input rejected'}
        expect(items).to_contain_text(labels[verdict])
        at('#vFlow > summary').click()
        expect(port).to_have_value('50000')
        expect(at('#vFlowSource')).to_have_value('2001:db8:5::8' if family == 'staged' else '192.0.2.8')
        expect(at('#vFlowDestination')).to_have_value('2001:db8:6::98' if family == 'staged' else '198.51.100.98')
        expect(at('#vFlowPort')).to_have_value({'waf': '443', 'udp': '53'}.get(family, '80'))
        expect(at('#vFlowProtocol')).to_have_value('udp' if family == 'udp' else 'tcp')
        expect(at('#vFlowHostname')).to_have_value('' if family == 'udp' else 'shop.example.invalid')
        expect(at('#vFlowUri')).to_have_value('' if family == 'udp' else '/shop/cart')

    def trace(sample, action, staged=False, guard=False):
        prior = [at(s).text_content() for s in ('#vState', '#vTx', '#vBack', '#vRisk')]
        target.select_option(sample)
        expect(output).to_be_empty()
        probe.click()
        if action == 'missing':
            expect(after).to_contain_text('No matching virtual server')
            expect(filter_box).to_have_count(0)
        else:
            expected = {'accept': 'Matched rule · clients · accept', 'drop': 'Matched rule · otherwise · drop',
                        'unknown': 'Firewall rule unresolved'}[action]
            body = filter_box.locator('.flowStaged' if staged else '.flowEnforced')
            expect(body).to_contain_text(expected)
            expect(filter_box).to_contain_text('Live enforcement and traffic delivery remain unverified.')
            source = 'unspecified' if sample == 'unknown' else port.input_value()
            expect(filter_box).to_contain_text('Source port '+source+' → Destination port '+at('#vFlowPort').input_value())
            if staged:
                expect(body).to_contain_text('comparison only')
            if guard:
                expect(waf).to_contain_text('ASM policy · /Common/ports91_guard')
                expect(waf).to_contain_text('Candidate pool · /Common/ports91_pool')
            else:
                expect(waf).to_have_count(0)
                if staged or action == 'accept':
                    expect(after).to_contain_text('Pool · /Common/ports91_pool')
                else:
                    expect(after).not_to_contain_text('/Common/ports91_pool')
        assert prior == [at(s).text_content() for s in ('#vState', '#vTx', '#vBack', '#vRisk')]
        assert at('#vFlow').evaluate('node=>node.scrollWidth<=node.clientWidth+1')
        expect(at('#vSend')).to_be_disabled()

    load('enforced-exact', cancel=True)
    trace('start', 'accept')
    trace('50001', 'drop')
    trace('other', 'drop')
    trace('listener', 'missing')
    trace('unknown', 'unknown')
    port.fill('65536')
    at('#vFlowRun').click()
    expect(at('#vFlowStatus')).to_contain_text('port')
    expect(output).to_be_empty()
    load('enforced-range')
    trace('49999', 'accept')
    trace('50001', 'accept')
    trace('50002', 'drop')
    load('enforced-minimum')
    trace('1', 'accept')
    trace('start', 'drop')
    load('enforced-maximum')
    trace('65535', 'accept')
    load('enforced-first-drop')
    trace('start', 'drop')
    load('enforced-reverse')
    trace('start', 'unknown')
    expect(items).not_to_contain_text('Compare a lab alternative')
    load('staged-source-miss')
    trace('start', 'drop', staged=True)
    trace('50001', 'accept', staged=True)
    config.click()
    at('#vFireportsAttachment').click()
    expect(choice).to_have_value('staged-other-mode-miss')
    expect(items).to_be_empty()
    expect(editor).to_have_value(previews['staged-source-miss'])
    assert preview.text_content() == previews['staged-source-miss'].replace('fw-staged-policy', 'fw-enforced-policy')
    load('staged-other-mode-miss')
    trace('start', 'drop')
    load('udp-exact')
    trace('start', 'accept')
    trace('50001', 'drop')
    load('udp-service')
    trace('start', 'unknown')
    expect(items).not_to_contain_text('Compare a lab alternative')
    load('waf-exact')
    trace('start', 'accept', guard=True)
    trace('50001', 'drop')
    load('waf-other-mode-miss')
    trace('start', 'drop', staged=True, guard=True)
    load('waf-no-source-port')
    trace('unknown', 'accept', guard=True)
    rejected = [name for name, (_, verdict, _) in outcomes.items() if verdict != 'ACCEPTED']
    assert len(rejected) == 64
    for name in rejected:
        load(name)
        original, _, alternative = outcomes[name]
        assert alternative, name
        if 'port-lists ' in original:
            expect(items).to_contain_text('It will not follow shared list updates.')
        expect(at('#vState')).to_have_text('Change blocked')
        items.get_by_text('Compare a lab alternative', exact=True).click()
        expect(items.locator('details pre').first).to_have_text(alternative)
        items.get_by_role('button', name='Check alternative offline').click()
        expect(items).to_contain_text('The original proposal is unchanged.')
        expect(editor).to_have_value(original)
        probe.click()
        expect(at('#vFlowStatus')).to_have_text('Proposed path unavailable')
        expect(filter_box).to_have_count(0)
        expect(waf).to_have_count(0)
        expect(at('#vSaveUndo')).to_be_disabled()
    config.click()
    editor.fill(previews['enforced-exact'].replace('50000 ', '51000 '))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(items).not_to_contain_text('Compare a lab alternative')
    at('#vFlow > summary').click()
    expect(target).to_have_count(0)
    expect(port).to_have_value('')
    config.click()
    at('#vFile').set_input_files({
        'name': 'bigip.conf', 'mimeType': 'text/plain',
        'buffer': b'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname offline.example.invalid }\n'
    })
    expect(at('#vBaseline')).to_contain_text('bigip.conf')
    editor.fill(previews['enforced-exact'])
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).not_to_contain_text('Accepted by the lab VE')
    at('#vFlow > summary').click()
    expect(target).to_have_count(0)
    expect(port).to_have_value('')
    assert not errors, errors
    page.close()
    print(width, 'passed 160 port previews, staged and enforced traces, WAF and all 64 paired alternatives', flush=True)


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
