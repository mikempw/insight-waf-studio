"""Exercise the combined service, mock no device APIs, and allow only same-origin asset GETs."""
import hashlib
import json
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

fixtures = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = fixtures['Assets'], fixtures['replace_draft']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))

    def local_only(route):
        req = route.request
        if req.method == 'GET' and req.url.startswith(origin.rstrip('/') + '/') and '?' not in req.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    # Alter one field after a real diagnostic is returned. The UI must
    # reject stale transports and impossible claims without altering review.
    page.add_init_script("""window.Worker = class extends Worker {
        postMessage(request) {
            if(request.flow && window.edgeFault){
                const deliver=this.onmessage, field=window.edgeFault;
                window.edgeFault=null;
                this.onmessage=event=>{
                    const dns=event.data.flow.after.dns;
                    if(field==='port') dns.transport='tcp';
                    if(field==='response') dns.response_verified=true;
                    if(field==='blocked') dns.status='BLOCKED';
                    deliver(event);
                };
            }
            super.postMessage(request);
        }
    };""")
    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vMerge'), at('#vItems')
    group, choice = at('#vEdgeGroup'), at('#vEdgeCase')
    builder, generate = at('#vEdgeBuilder'), at('#vEdgeGenerate')
    diagram, preview = at('#vEdgeMap'), at('#vEdgePreview')
    review, after, target = at('#vEdgeReview'), at('#vFlowAfter'), at('#vFlowEdgeTarget')
    dns, waf = after.locator('.flowDns'), after.locator('.flowWaf')
    p = 0 if width == 1280 else 1
    profile = ['asm,ltm','apm,ltm'][p]
    at('#vFormat').select_option('merge')
    at('#vEdgeBuilder > summary').click()
    expect(at('#vEdgeProfile')).to_have_value('asm,ltm')
    at('#vEdgeProfile').select_option(profile)
    expect(choice).to_have_value('enforced-standard')
    builder.get_by_text('Preview configuration', exact=True).click()
    rows = page.evaluate("async () => (await import('./rc91-edge-examples.mjs')).edgeExamples()")
    texts = {r['id']:r['text'] for r in rows}
    rendered = builder.evaluate("""el=>{
        const group=el.querySelector('#vEdgeGroup'), choice=el.querySelector('#vEdgeCase'), list=[];
        for(const scope of group.options){
            group.value=scope.value;
            group.dispatchEvent(new Event('change'));
            for(const option of choice.options){
                choice.value=option.value;
                choice.dispatchEvent(new Event('change'));
                list.push([choice.value,el.querySelector('#vEdgePreview').textContent,
                  el.querySelector('#vEdgeMap').innerText,el.scrollWidth<=el.clientWidth+1,
                  el.querySelector('#vEdgeStandard').hidden]);
            }
        }
        return list;
    }""")
    assert len(rendered) == len(texts) == 74
    for name, text, summary, fits, standard in rendered:
        assert fits and text == texts[name], (name,width)
        scope, key = name.split('-',1)
        assert standard == (key == 'standard')
        assert 'AFM and GTM are absent' in summary
        assert ('ASM is also absent' in summary) == (p == 1)
        assert 'No DNS answer' in summary and 'edge91.example.invalid' in summary
        assert ('Staged AFM' in summary) == (scope == 'staged' or key == 'udp-staged')
        assert ('No listener AFM policy' in summary) == (scope != 'shared')
        assert ('Client SSL · clientside' in summary) == (key not in ('no-tls','wrong-side'))
        assert ('8443' in summary) == (key == 'service-port')
        assert ('5353' in summary) == (key == 'udp-port')
        if key in ('no-origin','no-service','no-dns-pool','no-monitor','no-guard'):
            assert 'missing' in summary or 'unknown' in summary or 'absent' in summary

    def pending():
        expect(at('#vPendingMerge')).to_be_visible()
        expect(items).to_be_empty()
        expect(review).to_have_count(0)
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()

    def select(name):
        config.click()
        family = name.split('-')[0]
        if family != group.input_value():
            variant = choice.input_value().split('-',1)[1]
            group.select_option(family)
            other = family+'-'+variant
            expect(choice).to_have_value(other if other in texts else family+'-standard')
            if other not in texts:
                expect(builder).to_contain_text('No matching example')
        choice.select_option(name)
        pending()
        assert preview.text_content() == texts[name]

    def shown(name):
        expect(at('#vReview')).to_be_visible()
        expect(review).to_be_visible()
        expect(editor).to_have_value(texts[name])
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vDownloadConf')).to_be_disabled()
        assert diagram.text_content() == review.locator('section').text_content()
        assert review.evaluate('el=>el.scrollWidth<=el.clientWidth+1')

    def verify(name):
        select(name)
        replace_draft(page, generate, True)
        shown(name)

    def open_trace(private=False):
        at('#vFlow > summary').click()
        expect(target).to_have_value('web')
        expect(at('#vFlowSource')).to_have_value('10.71.6.8' if private else '192.0.2.8')
        expect(at('#vFlowDestination')).to_have_value('10.71.22.111' if private else '198.51.100.111')
        expect(at('#vFlowHostname')).to_have_value('orders91.example.invalid' if private else 'edge91.example.invalid')

    def probe(kind, second, verdict, staged=False, rejected=False, private=False):
        if target.input_value() != kind:
            target.select_option(kind)
            expect(at('#vFlowResult')).to_be_empty()
        at('#vEdgeSecond' if second else '#vEdgeFirst').click()
        expect(at('#vFlowSource')).to_have_value(('10.71.6.' if private else '192.0.2.')+('9' if second else '8'))
        expect(at('#vFlowProtocol')).to_have_value('udp' if kind == 'udp' else 'tcp')
        web='10.71.22.111' if private else '198.51.100.111'
        dns_ip='192.168.71.53' if private else '203.0.113.53'
        prefix='orders91' if private else 'edge91'
        expect(at('#vFlowDestination')).to_have_value(web if kind=='web' else dns_ip)
        expect(at('#vFlowHostname')).to_have_value(prefix+'.example.invalid' if kind=='web' else '')
        expect(at('#vFlowUri')).to_have_value('/shop' if kind=='web' else '')
        expect(after).to_be_visible()
        if rejected:
            expect(after).to_contain_text('The lab VE rejected this exact proposal')
            expect(after.locator('.flowFirewall,.flowWaf,.flowDns')).to_have_count(0)
            return
        if verdict:
            fw = after.locator('.flowStaged' if staged else '.flowEnforced')
            expect(fw).to_contain_text(' · '+verdict)
            expect(after.locator('.flowEnforced' if staged else '.flowStaged')).to_have_count(0)
        else:
            expect(after.locator('.flowFirewall')).to_have_count(0)
        blocked = verdict == 'drop' and not staged
        if blocked:
            expect(after).to_contain_text('Enforced rule specifies drop')
            expect(after).not_to_contain_text(prefix+'_origin')
        if kind == 'web' and not blocked:
            expect(waf).to_contain_text('ASM policy · /Common/'+prefix+'_guard')
            expect(waf).to_contain_text('Candidate pool · /Common/'+prefix+'_origin')
            expect(waf).to_contain_text('No WAF enforcement')
        else:
            expect(waf).to_have_count(0)
        if kind != 'web':
            expect(dns).to_contain_text(('AFM stops DNS processing' if blocked else 'Configured DNS listener')+' · '+kind.upper())
            expect(dns).to_contain_text('Wide IP declarations in inventory · 1')
            expect(dns).to_contain_text('No DNS query was sent')
        else:
            expect(dns).to_have_count(0)
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vSend')).to_be_disabled()
        assert at('#vFlow').evaluate('el=>el.scrollWidth<=el.clientWidth+1'), width

    select('enforced-no-filter')
    at('#vEdgeStandard').click()
    pending()
    expect(choice).to_have_value('enforced-standard')
    expect(editor).to_have_value('')
    generate.click()
    shown('enforced-standard')
    open_trace()
    probe('web', False, 'accept')
    probe('web', True, 'drop')
    select('staged-standard')
    replace_draft(page, generate, False)
    pending()
    expect(editor).to_have_value(texts['enforced-standard'])
    at('#vRun').click()
    expect(at('#vReview')).to_be_hidden()
    replace_draft(page, generate, True)
    shown('staged-standard')
    open_trace()
    probe('web', True, 'drop', staged=True)
    config.click()
    editor.fill(texts['staged-standard'].replace('192.0.2.8','192.0.2.12'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Accepted by the lab VE')
    at('#vFlow > summary').click()
    expect(target).to_have_count(0)
    expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    config.click()
    editor.fill(texts['staged-standard'])
    at('#vFile').set_input_files({'name':'local.conf','mimeType':'text/plain','buffer':
        b'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname local.example.invalid }\n'})
    expect(at('#vBaseline')).to_contain_text('local.conf')
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(review).to_have_count(0)
    expect(items).not_to_contain_text('Recorded appliance result')
    at('#vFlow > summary').click()
    expect(target).to_have_count(0)

    record = json.loads(Path(__file__).with_name('rc91-ve-matrix-edge.json').read_bytes())
    assert record['validationOnly'] and record['unchanged'] and not record['rollbackVerified']
    hashes = [hashlib.sha256(r['text'].encode()).hexdigest() for r in rows]
    assert record['inputs'] == hashlib.sha256(json.dumps(hashes,separators=(',', ':')).encode()).hexdigest()
    accepted = 0
    corrections = 0
    for row, obs in zip(rows,record['reports'][p],strict=True):
        name = row['id']
        group_name, key = name.split('-',1)
        verify(name)
        if obs[1] == 'ACCEPTED':
            accepted += 1
            expect(items).to_contain_text('Accepted by the lab VE')
            if key == 'standard':
                open_trace()
                for kind in ('web','udp','tcp'):
                    for second in (False,True):
                        fw = kind=='web' or group_name=='shared'
                        probe(kind,second,('drop' if second else 'accept') if fw else None,group_name=='staged')
                if group_name=='shared':
                    target.select_option('udp')
                    for fault in ['port','response','blocked']:
                        page.evaluate('key=>window.edgeFault=key',fault)
                        at('#vEdgeFirst').click()
                        expect(at('#vFlowStatus')).to_contain_text('Could not confirm this request')
                        expect(at('#vFlowResult')).to_be_empty()
                        expect(at('#vSend')).to_be_disabled()
                    probe('udp',False,'accept')
            elif name in ['shared-udp-staged','shared-udp-source','shared-udp-first','shared-order','shared-broader',
                          'shared-dns-only','shared-web-only','shared-service-port','shared-udp-port']:
                open_trace()
                if key == 'udp-staged':
                    probe('udp',True,'drop',staged=True)
                    probe('tcp',True,'drop')
                elif key == 'udp-source':
                    probe('udp',False,'drop')
                    probe('udp',True,'accept')
                elif key == 'udp-first':
                    probe('udp',False,'drop')
                elif key == 'order':
                    probe('web',False,'drop')
                    probe('tcp',False,'drop')
                elif key == 'broader':
                    probe('web',True,'accept')
                    probe('udp',True,'drop')
                elif key == 'dns-only':
                    probe('web',False,'drop')
                    probe('tcp',False,'accept')
                elif key == 'web-only':
                    probe('web',False,'accept')
                    probe('tcp',False,'drop')
                elif key == 'service-port':
                    expect(at('#vFlowPort')).to_have_value('8443')
                elif key == 'udp-port':
                    target.select_option('udp')
                    at('#vEdgeFirst').click()
                    expect(at('#vFlowPort')).to_have_value('5353')
                    expect(dns).to_contain_text('DNS path unresolved')
            continue
        assert obs[1] in ('SYNTAX_REJECTED','MCPD_REJECTED','INPUT_REJECTED'), (name,obs)
        expect(at('#vState')).to_have_text('Change blocked')
        if obs[1]=='MCPD_REJECTED':
            expect(items).to_contain_text(obs[2])
        items.get_by_text('Compare a lab alternative', exact=True).click()
        expect(items).to_contain_text('does not authorize a customer change')
        assert items.locator('details pre').text_content() == texts[row['repair']]
        action = items.get_by_role('button', name='Check alternative offline')
        if not corrections:
            editor.evaluate("e=>e.value+=' '")
            action.click()
            expect(items).to_contain_text('The review changed')
            editor.evaluate('e=>e.value=e.value.slice(0,-1)')
        action.click()
        expect(items).to_contain_text('The original proposal is unchanged.')
        expect(editor).to_have_value(texts[name])
        expect(at('#vState')).to_have_text('Change blocked')
        if not corrections or key in ['no-filter','udp-filter']:
            open_trace()
            probe('web',False,None,rejected=True)
        corrections += 1
    assert accepted and corrections and not errors, errors
    print(width,'passed 74 examples,',accepted,'accepted,',corrections,'comparisons, AFM and DNS client paths',flush=True)
    config.click()
    at('#vEdgeScope').select_option('private')
    pending()
    private = page.evaluate("async () => (await import('./rc91-private-examples.mjs')).privateExamples()")
    assert len(private)==51
    texts.update({r['id']:r['text'] for r in private})
    archive = json.loads(Path(__file__).with_name('rc91-ve-matrix-private.json').read_bytes())
    hashes = [hashlib.sha256(r['text'].encode()).hexdigest() for r in private]
    assert archive['inputs']==hashlib.sha256(json.dumps(hashes,separators=(',', ':')).encode()).hexdigest()
    fixes=0
    for row, obs in zip(private,archive['reports'][p],strict=True):
        name=row['id']
        family=row['group'].removeprefix('private-')
        config.click()
        if family!=group.input_value():
            group.select_option(family)
        choice.select_option(name)
        pending()
        expect(diagram).to_contain_text('orders91.example.invalid')
        expect(diagram).to_contain_text('172.29.71.51:8080')
        expect(diagram).not_to_contain_text('edge91')
        if name.endswith('-any'):
            expect(diagram.locator('.siteWarning')).to_contain_text('0.0.0.0/0 exception includes every IPv4 source')
        assert preview.text_content()==row['text']
        replace_draft(page,generate,True)
        shown(name)
        if obs[1]=='ACCEPTED':
            expect(items).to_contain_text('Accepted by the lab VE')
            if name.endswith('-standard'):
                open_trace(private=True)
                for kind in ('web','udp','tcp'):
                    for second in (False,True):
                        fw=kind=='web' or family=='shared'
                        probe(kind,second,('drop' if second else 'accept') if fw else None,family=='staged',private=True)
            if name in ['private-shared-any','private-shared-host','private-shared-network']:
                open_trace(private=True)
                for kind in ('web','udp','tcp'):
                    probe(kind,True,'drop' if name.endswith('-host') else 'accept',private=True)
            if name.endswith('-any'):
                expect(review.locator('.siteWarning')).to_contain_text('0.0.0.0/0 exception includes every IPv4 source')
            continue
        expect(at('#vState')).to_have_text('Change blocked')
        items.get_by_text('Compare a lab alternative',exact=True).click()
        assert items.locator('details pre').text_content()==texts[row['repair']]
        items.get_by_role('button',name='Check alternative offline').click()
        expect(items).to_contain_text('The original proposal is unchanged.')
        expect(editor).to_have_value(row['text'])
        expect(at('#vSend')).to_be_disabled()
        fixes+=1
    assert fixes and not errors,errors
    page.close()
    print(width,'passed 51 private samples and',fixes,'comparisons',flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever,daemon=True).start()
        try:
            browser=pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320,1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', size)
            browser.close()
        finally:
            server.shutdown()
