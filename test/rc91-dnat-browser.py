"""Compare destination translation edits with whole-batch validation and supplied rollback."""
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
        request = route.request
        if request.method == 'GET' and request.url.startswith(origin.rstrip('/') + '/') and '?' not in request.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vBatch'), at('#vItems')
    group, choice, mode = at('#vEditGroup'), at('#vEditCase'), at('#vEditMode')
    builder, generate = at('#vEditBuilder'), at('#vEditGenerate')
    delta = at('#vEditDelta')
    at('#vFormat').select_option('merge')
    expect(builder).to_be_hidden()
    at('#vFormat').select_option('tmsh')
    at('#vEditBuilder > summary').click()
    expect(choice).to_have_value('priority-forward')
    expect(mode).to_have_value('batch')
    expect(builder).to_contain_text('5 → 15')
    raw, previews = page.evaluate("""async () => {
        const {serviceBaseline}=await import('./rc91-edit-baseline.mjs');
        const rows=(await import('./rc91-dnat-vectors.mjs')).dnatVectors();
        const el=id=>document.getElementById('vEdit'+id);
        function select(id,value){
            el(id).value=value;
            el(id).dispatchEvent(new Event('change'));
        }
        let previews=0;
        for(const family of ['http','https']){
            select('Group','dnat-'+family);
            const labels=new Set();
            for(const option of el('Case').options){
                labels.add(option.text);
                const {id,commands}=rows.find(row=>'dnat-'+row.id===option.value);
                if(!id.startsWith(family+'-'))throw Error(id);
                select('Case',option.value);
                for(const view of ['batch','edit']){
                    select('Mode',view);
                    const cut=view==='edit'&&/-(reverse|wrong)$/.test(id)?5:commands.length;
                    if(el('Setup').textContent!==(view==='batch'?commands.slice(0,4).join('\\n'):serviceBaseline(commands))||
                       el('Delta').textContent!==commands.slice(4,cut).join('\\n')||
                       el('Undo').textContent!==(commands[cut]?commands[cut]+'\\n':'')||el('Generate').disabled||
                       el('Builder').scrollWidth>el('Builder').clientWidth+1)throw Error(id+' '+view);
                    previews++;
                }
            }
            if(labels.size!==24)throw Error('Duplicate or missing option');
        }
        return [JSON.stringify(rows),previews];
    }""")
    vectors = {r['id']: r['commands'] for r in json.loads(raw)}
    assert previews == 96 and len(vectors) == 48
    assert not errors, errors
    panel = at('#vEditDestination')

    def select(name, view):
        config.click()
        group.select_option('dnat-'+name.partition('-')[0])
        choice.select_option('dnat-'+name)
        mode.select_option(view)
        expect(items).to_be_empty()
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vScript')).to_be_empty()
        expect(at('#vSaveUndo')).to_be_disabled()

    def verify(name, view):
        select(name, view)
        commands = vectors[name]
        cut = 5 if view == 'edit' and name.endswith(('-wrong', '-reverse')) else len(commands)
        expect(delta).to_have_text('\n'.join(commands[4:cut]))
        replace_draft(page, generate, True)
        expect(at('#vReview')).to_be_visible()
        expect(items).not_to_contain_text('Verification stopped')
        expect(editor).to_have_value('\n'.join(commands[4 if view == 'edit' else 0:cut]))
        expect(at('#vSend')).to_be_disabled()
        if view == 'edit':
            expect(items).to_contain_text('No recorded VE result applies')
            expect(items).not_to_contain_text('Recorded MCPD result')
            expect(items).not_to_contain_text('Whole batch only')
            expect(at('#vBaseline')).to_contain_text('Synthetic pool service')
        else:
            expect(items).to_contain_text('Whole batch only')
            expect(at('#vSaveUndo')).to_be_disabled()
            expect(at('#vScript')).to_be_empty()
            expect(panel).to_have_count(0)

    editor.fill('modify ltm virtual /Common/existing translate-port enabled')
    select('http-address-reverse', 'edit')
    replace_draft(page, generate, False)
    expect(editor).to_have_value('modify ltm virtual /Common/existing translate-port enabled')
    expect(at('#vBaseline')).to_contain_text('No baseline selected')

    for family, listener in [('http', 80), ('https', 443)]:
        for key in ['address', 'port', 'both', 'enable']:
            for phase in ['forward', 'reverse', 'wrong']:
                name = f'{family}-{key}-{phase}'
                verify(name, 'edit')
                expect(panel).to_be_visible()
                expect(panel).to_contain_text('No member was selected')
                assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
                cards = panel.locator('li')
                expect(cards).to_have_count(3)
                expect(cards.nth(2)).to_contain_text('After generated undo' if phase == 'forward' else 'After supplied undo')
                start = (key != 'enable', key != 'enable')
                proposed = (key in ('port', 'enable'), key in ('address', 'enable'))
                residual = {'address': (False, True), 'port': (True, False),
                            'both': (True, False), 'enable': (False, True)}[key]
                for i, (address, port) in enumerate([start, proposed, residual if phase == 'wrong' else start]):
                    for member in ('192.0.2.81', '192.0.2.82'):
                        target = (member if address else '198.51.100.101')+':'+str(8080 if port else listener)
                        expect(cards.nth(i)).to_contain_text(member+':8080 → '+target)
                if phase == 'wrong':
                    expect(at('#vBack')).to_have_text('Blocked')
                    expect(at('#vScript')).to_be_empty()
                    expect(panel).to_contain_text('did not restore')
                    expect(items).to_contain_text('ROLLBACK_INCOMPLETE')
                else:
                    expect(at('#vBack')).to_have_text('Model only')
                    if phase == 'reverse':
                        expect(at('#vScript')).to_have_text(vectors[name][5])
        for case in ['implicit-reverse', 'implicit-forward', 'partial-forward']:
            verify(family+'-'+case, 'edit')
            expect(at('#vBack')).to_have_text('Blocked')
            expect(panel).to_contain_text('omitted')
            expect(at('#vScript')).to_be_empty()
            expect(panel).to_contain_text('Matching destinations' if case == 'implicit-reverse' else 'No modeled rollback path')
        verify(family+'-invalid-address', 'edit')
        expect(panel).to_have_count(0)
        expect(at('#vBack')).to_have_text('Blocked')
    verify('https-port-reverse', 'edit')
    config.click()
    editor.fill(vectors['https-address-forward'][4])
    expect(panel).to_have_count(0)
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(panel).to_have_count(0)
    expect(at('#vBack')).to_have_text('Blocked')
    expect(items).not_to_contain_text('Whole batch only')

    receipt = json.loads(Path(__file__).with_name('rc91-ve-dnat.json').read_bytes())
    assert receipt['vectorDigest'] == hashlib.sha256(raw.encode()).hexdigest()
    assert receipt['validationOnly'] and receipt['unchanged'] and not receipt['rollbackVerified']
    assert receipt['profiles'] == ['asm,ltm', 'apm,ltm']
    accepted = {'\n'.join(vectors[a[0]]) for a, b in zip(*receipt['reports'], strict=True) if a == b and a[1] == 'ACCEPTED'}
    for name, a, b in zip(vectors, *receipt['reports'], strict=True):
        assert a[0] == b[0] == name and a == b
        verify(name, 'batch')
        if a[1] == 'ACCEPTED':
            expect(items).to_contain_text('Both lab VEs accepted these commands')
            if name.endswith('-wrong'):
                expect(items).to_contain_text('Incorrect undo')
            if name.endswith('-restored-pool'):
                expect(items).to_contain_text('Pool restored, translation disabled')
            continue
        expect(at('#vState')).to_have_text('Change blocked')
        if a[1] == 'MCPD_REJECTED':
            expect(at('#vTx')).to_have_text('Rejected by MCPD')
            expect(items).to_contain_text(a[2])
        else:
            assert a[2] in ('5:ERROR', '5:SYNTAX')
            expect(items).to_contain_text('refused command 5 before submission to MCPD')
            expect(items).not_to_contain_text('Recorded MCPD result')
        items.get_by_text('Alternative accepted by both VEs', exact=True).click()
        corrected = items.locator('details pre').text_content()
        assert corrected in accepted
        if name == 'https-invalid-address':
            alternative = items.get_by_role('button', name='Review tested alternative')
            replace_draft(page, alternative, False)
            expect(editor).to_have_value('\n'.join(vectors[name]))
            replace_draft(page, alternative, True)
            expect(editor).to_have_value(corrected)
            expect(items).to_contain_text('Both lab VEs accepted these commands')
            expect(at('#vSend')).to_be_disabled()
    config.click()
    editor.fill('\n'.join(vectors['https-port-reverse']).replace('/Common/qa_origin', '/Common/qa_other'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).not_to_contain_text('Recorded MCPD result')
    expect(items).not_to_contain_text('Whole batch only')

    # Paste complete commands for the independent spelling checks. No picker
    # or synthetic service edit can stand in for an exact whole-batch match.
    setup = '\n'.join(vectors['https-address-forward'][:4])
    setup = (setup.replace('qa_backend_', 'qa_image_').replace('qa_origin', 'qa_assets')
             .replace('qa_vip', 'qa_store').replace('198.51.100.101:443', '203.0.113.54:9443')
             .replace(':8080', ':9080').replace('192.0.2.8', '198.51.100.6'))
    words = {'on': 'enabled', 'off': 'disabled', 'upper': 'ENABLED', 'title': 'Disabled',
             'enable': 'enable', 'disable': 'disable', 'short': 'dis', 'no': 'no', 'yes': 'yes',
             'truth': 'true', 'falsehood': 'false', 'one': '1', 'zero': '0', 'invalid': 'invalid', 'clear': 'none'}
    renamed = [{'id': f'assets-{field}-{key}', 'commands': [*setup.splitlines(),
                f'modify ltm virtual /Common/qa_store translate-{field} {value}']}
               for field in ('address', 'port') for key, value in words.items()]
    receipt = json.loads(Path(__file__).with_name('rc91-ve-dnatwords.json').read_bytes())
    assert receipt['vectorDigest'] == hashlib.sha256(json.dumps(renamed, separators=(',', ':')).encode()).hexdigest()
    assert receipt['validationOnly'] and receipt['unchanged'] and not receipt['rollbackVerified']
    canonical = {'\n'.join(r['commands']) for r in renamed if r['id'].endswith(('-on', '-off'))}
    for row, first, second in zip(renamed, *receipt['reports'], strict=True):
        assert first == second and first[0] == row['id']
        config.click()
        text = '\n'.join(row['commands'])
        editor.fill(text)
        expect(items).to_be_empty()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(items).to_contain_text('Whole batch only')
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(panel).to_have_count(0)
        if first[1] == 'ACCEPTED':
            expect(items).to_contain_text('Both lab VEs accepted these commands')
            continue
        assert text not in canonical and first[2] in ('5:SYNTAX', '5:ERROR')
        expect(at('#vTx')).to_have_text('TMSH syntax rejected' if first[2] == '5:SYNTAX' else 'TMSH command refused')
        expect(items).to_contain_text('Use lowercase enabled or disabled')
        expect(items).to_contain_text('refused command 5 before submission to MCPD')
        expect(items).not_to_contain_text('Recorded MCPD result')
        items.get_by_text('Alternative accepted by both VEs', exact=True).click()
        corrected = items.locator('details pre').text_content()
        assert corrected in canonical and text.rsplit(' ', 1)[0] == corrected.rsplit(' ', 1)[0]
        if row['id'] == 'assets-address-invalid':
            replace_draft(page, items.get_by_role('button', name='Review tested alternative'), True)
            expect(editor).to_have_value(corrected)
            expect(items).to_contain_text('Both lab VEs accepted these commands')
            expect(at('#vSend')).to_be_disabled()

    # A customer file can display the same endpoint analysis without a paired receipt.
    config.click()
    vip = ('ltm virtual /Common/local_app { destination /Common/198.51.100.91:443 ip-protocol tcp '
           'pool /Common/local_pool profiles { /Common/tcp { } } translate-address enabled translate-port enabled }\n')
    baseline = ('#TMSH-VERSION: 17.5.1.6\nltm node /Common/local_node { address 192.0.2.11 }\n'
                'ltm pool /Common/local_pool { members { /Common/local_node:8443 { address 192.0.2.11 } } }\n'+vip)
    at('#vFile').set_input_files({'name': 'bigip.conf', 'mimeType': 'text/plain', 'buffer': baseline.encode()})
    expect(at('#vBaseline')).to_contain_text('bigip.conf')
    editor.fill(sorted(canonical)[0])
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).not_to_contain_text('Whole batch only')
    expect(items).not_to_contain_text('Recorded MCPD result')
    expect(items).not_to_contain_text('Both lab VEs')
    config.click()
    at('#vFormat').select_option('merge')
    at('#vMerge').fill(vip.replace('translate-port enabled', 'translate-port disabled'))
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    at('#vFlow > summary').click()
    at('#vFlowRun').click()
    expect(at('#vFlowBefore .flowDnat')).to_contain_text('192.0.2.11:8443 → 192.0.2.11:8443')
    expect(at('#vFlowAfter .flowDnat')).to_contain_text('192.0.2.11:8443 → 192.0.2.11:443')
    expect(items).not_to_contain_text('Whole batch only')
    expect(at('#vSend')).to_be_disabled()
    assert at('#vFlow').evaluate('el=>el.scrollWidth<=el.clientWidth+1')
    assert not errors, errors
    page.close()
    print(width, 'passed 96 translation previews, synthetic edit paths, 48 whole batches and 30 pasted controls', flush=True)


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
