"""Compare availability edits with whole-batch validation and supplied rollback."""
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


def compare_files(page, width):
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vMerge'), at('#vItems')
    config.click()
    at('#vClear').click()
    at('#vFormat').select_option('merge')
    at('#vTierBuilder > summary').click()
    at('#vAdminBuilder > summary').click()
    profile, family, case, run = [at('#vAdmin'+key) for key in ('Profile', 'Family', 'Case', 'Run')]
    expect(case).to_have_value('four-parent')
    profile.select_option('apm,ltm' if width == 320 else 'asm,ltm')
    at('#vAdminDrafts details summary').click()
    examples = page.evaluate("""async ()=>{
        const {adminFlagsExamples}=await import('./rc91-adminflags-examples.mjs');
        return Object.fromEntries(adminFlagsExamples().map(r=>[r.id,r.text]));
    }""")
    assert len(examples) == 52
    editor.fill('ltm node /Common/my_node { address 192.0.2.20 }')
    replace_draft(page, run, False)
    expect(editor).to_have_value('ltm node /Common/my_node { address 192.0.2.20 }')
    for ip, listener in [('four', '198.18.77.3'), ('six', '2001:db8:77::3')]:
        family.select_option(ip)
        names = case.evaluate('el=>[...el.options].map(o=>o.value)')
        assert len(names) == 26
        for name in names:
            case.select_option(name)
            assert at('#vAdminDrafts pre').text_content() == examples[name]
            assert at('#vTierBuilder').evaluate('e=>e.scrollWidth<=e.clientWidth+1')
        for name in names:
            kind = name.split('-', 1)[1]
            case.select_option(name)
            replace_draft(page, run, True)
            expect(at('#vReview')).to_be_visible()
            expect(items).not_to_contain_text('Whole batch only')
            expect(items).not_to_contain_text('Recorded MCPD result')
            expect(at('#vSend')).to_be_disabled()
            original = editor.input_value()
            assert original == examples[name]
            if kind.endswith(('-monitored', '-excluded', '-up', '-unhealthy', '-invalid-state')):
                expect(at('#vTx')).to_have_text('PASS')
                expect(at('#vBack')).to_have_text('Verified')
                expect(at('#vState')).to_have_text('Change blocked')
                expect(at('#vRisk')).to_have_text('BLOCK')
            denied = kind.endswith('-invalid-session')
            expect(items).to_contain_text('Syntax rejected' if denied else 'Accepted by the lab VE')
            if kind in ('parent', 'child', 'all-down', 'mixed') or kind.endswith('-invalid-state'):
                at('#vFlow > summary').click()
                expect(at('#vFlowDestination')).to_have_value(listener)
                expect(at('#vFlowVlan')).to_have_value('')
                expect(at('#vFlowPort')).to_have_value('80')
                at('#vFlowRun').click()
                card = at('#vFlowAfter .flowAvailability')
                expect(card).to_be_visible()
                if kind.endswith('-invalid-state'):
                    expect(at('#vState')).to_have_text('Change blocked')
                    expect(items).to_contain_text('The effect of state disabled is unresolved')
                    expect(items).not_to_contain_text('Compare a lab alternative')
                    expect(card).to_contain_text('Availability unresolved')
                    expect(at('#vFlowAfter .flowMembers b')).to_have_text(['Unknown', 'Unknown'])
                else:
                    expect(card).to_contain_text('No live health')
                assert at('#vFlow').evaluate('e=>e.scrollWidth<=e.clientWidth+1')
                if kind in ('parent','child'):
                    expect(card).to_contain_text('Excluded by '+('node' if kind == 'parent' else 'member'))
                    expect(card).to_contain_text('Eligible if healthy')
                elif kind in ('all-down', 'mixed'):
                    expect(at('#vFlowAfter')).to_contain_text('No enabled candidates')
                    expect(card).not_to_contain_text('Eligible if healthy')
            if kind in ('all-down','mixed') or denied:
                expect(at('#vState')).to_have_text('Change blocked')
                items.get_by_text('Compare a lab alternative', exact=True).click()
                items.get_by_role('button', name='Check alternative offline').click()
                expect(items).to_contain_text('The original proposal is unchanged.')
                expect(editor).to_have_value(original)
            else:
                expect(items).not_to_contain_text('Compare a lab alternative')
            config.click()
    editor.fill(examples['four-parent'].replace('edge91_', 'changed_'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).not_to_contain_text('Accepted by the lab VE')
    expect(items).not_to_contain_text('Compare a lab alternative')


def check_paste(page, vectors):
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vBatch'), at('#vItems')
    for imported in (False, True):
        config.click()
        at('#vClear').click()
        if imported:
            at('#vFile').set_input_files({
                'name': 'bigip.conf', 'mimeType': 'text/plain',
                'buffer': b'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname file.example.invalid }\n'
            })
        for key in ('four-both-disabled', 'six-mixed', 'six-node-disable', 'four-member-wrong'):
            config.click()
            editor.fill('\n'.join(vectors[key]))
            expect(items).to_be_empty()
            at('#vRun').click()
            expect(at('#vReview')).to_be_visible()
            expect(items).to_contain_text('Administrative settings')
            expect(at('#vSend')).to_be_disabled()
            if imported:
                expect(items).to_contain_text('No recorded VE result applies to this baseline')
                expect(items).not_to_contain_text('Recorded MCPD result')
                expect(items).to_contain_text('No live health')
            else:
                expect(items).to_contain_text('Both lab VEs accepted these commands')
                expect(items).to_contain_text('No existing sessions, draining or live traffic were checked')
                expect(at('#vSaveUndo')).to_be_disabled()
            if key.endswith(('-mixed', '-both-disabled')):
                expect(at('#vState')).to_have_text('Change blocked')
                expect(at('#vSaveUndo')).to_be_disabled()
            elif key.endswith('-wrong'):
                expect(items).to_contain_text('Incorrect undo')
                if imported:
                    expect(items).to_contain_text('entire batch including setup')
                    expect(at('#vBack')).to_have_text('Whole batch only')
            elif not imported:
                expect(at('#vRisk')).to_have_text('Health unknown')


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
    builder, family, case, mode = [at('#vAvailability'+x) for x in ['Builder', 'Family', 'Case', 'Mode']]
    compare, run, panel = [at('#vAvailability'+x) for x in ['Compare', 'Run', 'Review']]
    at('#vFormat').select_option('merge')
    expect(builder).to_be_hidden()
    at('#vFormat').select_option('tmsh')
    builder.locator('summary').first.click()
    expect(case).to_have_value('four-member-disable')
    expect(mode).to_have_value('edit')
    raw, rendered = page.evaluate("""async ()=>{
        const {availabilityVectors,availabilityEdit}=await import('./rc91-availability-vectors.mjs');
        const rows=availabilityVectors(),el=id=>document.getElementById('vAvailability'+id);
        const select=(id,value)=>{el(id).value=value;el(id).dispatchEvent(new Event('change'))};
        let count=0;
        for(const ip of ['four','six']){
            select('Family',ip);
            if(el('Case').options.length!==26)throw Error('Missing options');
            for(const option of el('Case').options){
                const {id,commands}=rows.find(r=>r.id===option.value);
                if(!id.startsWith(ip+'-'))throw Error(id);
                select('Case',id);
                for(const view of ['batch','edit']){
                    select('Mode',view);
                    const setup=commands.length===8;
                    const edit=view==='edit'&&!setup?availabilityEdit(id):null;
                    if(el('Base').textContent!==(edit?.base??commands.slice(0,8).join('\\n'))||
                       el('Change').textContent!==(edit?.change??commands.slice(8).join('\\n'))||
                       !el('Undo').textContent.endsWith(edit?.rollback??'')||
                       el('Undo').hidden!==!edit?.rollback||el('Run').disabled!==(view==='edit'&&setup)||
                       el('Builder').scrollWidth>el('Builder').clientWidth+1)throw Error(id+' '+view);
                    count++;
                }
            }
        }
        return [JSON.stringify(rows),count];
    }""")
    vectors = {r['id']: r['commands'] for r in json.loads(raw)}
    assert rendered == 104 and len(vectors) == 52

    def select(name, view):
        config.click()
        family.select_option(name.split('-')[0])
        case.select_option(name)
        mode.select_option(view)
        expect(items).to_be_empty()
        expect(at('#vScript')).to_be_empty()
        expect(at('#vSend')).to_be_disabled()

    def verify(name, view):
        select(name, view)
        replace_draft(page, run, True)
        expect(at('#vReview')).to_be_visible()
        expect(items).not_to_contain_text('Verification stopped')
        expect(at('#vSend')).to_be_disabled()
        if view == 'edit':
            expect(items).to_contain_text('No recorded VE result applies')
            expect(items).not_to_contain_text('Whole batch only')
            expect(items).not_to_contain_text('Recorded MCPD result')
            cut = 9 if name.endswith(('-inverse', '-wrong')) else None
            expect(editor).to_have_value('\n'.join(vectors[name][8:cut]))
        else:
            expect(items).to_contain_text('Whole batch only')
            expect(editor).to_have_value('\n'.join(vectors[name]))
            expect(at('#vSaveUndo')).to_be_disabled()
            expect(panel).to_have_count(0)

    editor.fill('modify ltm node /Common/current session user-disabled')
    select('four-member-disable', 'edit')
    compare.click()
    expect(case).to_have_value('four-member-offline')
    expect(at('#vAvailabilityChange')).to_contain_text('session user-disabled state user-down')
    expect(editor).to_have_value('modify ltm node /Common/current session user-disabled')
    replace_draft(page, run, False)
    expect(items).to_be_empty()
    expect(editor).to_have_value('modify ltm node /Common/current session user-disabled')
    for name, commands in vectors.items():
        if len(commands) == 8:
            continue
        verify(name, 'edit')
        if name.endswith(('-monitor', '-runtime', '-invalid-session', '-invalid-state', '-wrong-port', '-missing-node')):
            expect(panel).to_have_count(0)
            expect(at('#vBack')).to_have_text('Blocked')
            continue
        expect(panel).to_be_visible()
        assert panel.evaluate('el=>el.scrollWidth<=el.clientWidth+1'), name
        cards = panel.locator('li')
        expect(cards).to_have_count(3)
        expect(cards.nth(0)).to_contain_text('A at priority 10')
        expect(panel).to_contain_text('connection draining')
        if name.endswith(('-both-disabled', '-both-down', '-mixed')):
            expect(cards.nth(1)).to_contain_text('None eligible')
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vRisk')).to_have_text('No candidates')
            expect(at('#vSaveUndo')).to_be_disabled()
        else:
            expect(cards.nth(1)).to_contain_text('B at priority 5')
            source = 'node' if '-node-' in name or name.endswith('-parent') else 'member'
            expect(cards.nth(1)).to_contain_text('A · Excluded by '+source)
        if name.endswith('-wrong'):
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vBack')).to_have_text('Blocked')
            expect(cards.nth(2)).to_contain_text('B at priority 5')
            expect(panel).to_contain_text('leaves state user-down')
            expect(at('#vScript')).to_be_empty()
        else:
            expect(cards.nth(2)).to_contain_text('A at priority 10')
            expect(at('#vBack')).to_have_text('Model only')
            if name.endswith('-inverse'):
                expect(at('#vScript')).to_have_text(commands[9])
    verify('four-member-wrong', 'edit')
    config.click()
    compare.click()
    expect(case).to_have_value('four-member-inverse')
    expect(panel).to_have_count(0)
    expect(at('#vLoadedUndoText')).to_have_text(vectors['four-member-wrong'][9])
    replace_draft(page, run, True)
    expect(at('#vBack')).to_have_text('Model only')
    config.click()
    editor.fill(vectors['four-node-disable'][8])
    expect(panel).to_have_count(0)
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(at('#vState')).to_have_text('Change blocked')
    expect(items).to_contain_text('Availability comparison unavailable')
    expect(panel).to_have_count(0)
    assert not errors, errors

    receipt = json.loads(Path(__file__).with_name('rc91-ve-availability.json').read_bytes())
    assert receipt['vectorDigest'] == hashlib.sha256(raw.encode()).hexdigest()
    assert receipt['validationOnly'] and receipt['unchanged'] and not receipt['rollbackVerified']
    assert receipt['profiles'] == ['asm,ltm', 'apm,ltm']
    valid = {'\n'.join(vectors[a[0]]) for a, b in zip(*receipt['reports'], strict=True) if a == b and a[1] == 'ACCEPTED'}
    for name, a, b in zip(vectors, *receipt['reports'], strict=True):
        assert a == b and name == a[0]
        verify(name, 'batch')
        if a[1] == 'ACCEPTED':
            expect(items).to_contain_text('Both lab VEs accepted these commands')
            if name.endswith('-wrong'):
                expect(items).to_contain_text('Incorrect undo')
            if name.endswith(('-both-disabled', '-both-down', '-mixed')):
                expect(items).to_contain_text('No candidates for new connections')
                expect(at('#vState')).to_have_text('Change blocked')
            continue
        expect(at('#vState')).to_have_text('Change blocked')
        if a[1] == 'MCPD_REJECTED':
            expect(at('#vTx')).to_have_text('Rejected by MCPD')
            expect(items).to_contain_text(a[2])
        else:
            assert a[2] in ('9:ERROR', '9:SYNTAX')
            expect(items).to_contain_text('refused command 9 before submission to MCPD')
            expect(items).not_to_contain_text('Recorded MCPD result')
        items.get_by_text('Alternative accepted by both VEs', exact=True).click()
        replacement = items.locator('details pre').text_content()
        assert replacement in valid and replacement.splitlines()[:8] == vectors[name][:8]
        if name == 'four-wrong-port':
            replace_draft(page, items.get_by_role('button', name='Review tested alternative'), True)
            expect(editor).to_have_value(replacement)
            expect(items).to_contain_text('Both lab VEs accepted these commands')
        if name == 'six-missing-node':
            expect(items).to_contain_text('a different target')
            replace_draft(page, items.get_by_role('button', name='Review tested alternative'), False)
            expect(editor).to_have_value('\n'.join(vectors[name]))
    check_paste(page, vectors)
    compare_files(page, width)
    assert not errors, errors
    page.close()
    print(width, 'passed availability previews, edits, 52 whole batches and 52 file examples', flush=True)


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
