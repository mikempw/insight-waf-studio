"""Keep validation of whole batches separate from modeled service edits."""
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
    catalogs, inventories = page.evaluate("""async () => {
        const {serviceBaseline}=await import('./rc91-edit-baseline.mjs');
        const rows={
            backlog:(await import('./rc91-backlog-vectors.mjs')).backlogVectors(),
            threshold:(await import('./rc91-threshold-vectors.mjs')).thresholdVectors(),
            quorum:(await import('./rc91-quorum-vectors.mjs')).quorumVectors(),
            edit:(await import('./rc91-edit-vectors.mjs')).editVectors(),
            restore:(await import('./rc91-restore-vectors.mjs')).restoreVectors()
        };
        return [Object.entries(rows).map(([part,data])=>[part,JSON.stringify(data)]),
            Object.fromEntries([...rows.edit,...rows.restore,...rows.backlog.map(r=>({...r,id:'backlog-'+r.id})),...rows.threshold.map(r=>({...r,id:'threshold-'+r.id})),...rows.quorum.map(r=>({...r,id:'quorum-'+r.id}))].map(row=>[row.id,serviceBaseline(row.commands)]))];
    }""")
    vectors = {(part+'-' if part in ('quorum','threshold','backlog') else '')+row['id']: row['commands'] for part, raw in catalogs for row in json.loads(raw)}
    assert len(vectors) == 142 and len(vectors['service-forward']) == 4
    assert len(set(inventories.values())) == 8

    def split(name):
        if name.startswith(('threshold-','backlog-')) and len(vectors[name]) == 6:
            return 5
        return (6 if name.startswith('switch-') else 5) if name.endswith(('-reverse', '-wrong', '-generated', '-restore')) else len(vectors[name])

    rendered = builder.evaluate("""el=>{
        const group=el.querySelector('#vEditGroup'), choice=el.querySelector('#vEditCase');
        const mode=el.querySelector('#vEditMode'), list=[];
        function select(node,value){
            node.value=value;
            node.dispatchEvent(new Event('change'));
        }
        for(const scope of group.options){
            // The destination translation groups have their own receipt and trace suite.
            if(['dnat-http','dnat-https'].includes(scope.value))continue;
            select(group,scope.value);
            for(const option of choice.options){
                select(choice,option.value);
                for(const view of ['batch','edit']){
                    select(mode,view);
                    list.push([choice.value,view,el.querySelector('#vEditSetup').textContent,
                        el.querySelector('#vEditDelta').textContent,el.querySelector('#vEditGenerate').disabled,
                        el.querySelector('#vEditUndo').textContent,
                        el.scrollWidth<=el.clientWidth+1]);
                }
            }
        }
        return list;
    }""")
    assert len(rendered) == 284 == len({(row[0], row[1]) for row in rendered})
    for name, view, setup, edits, disabled, undo, fits in rendered:
        row = vectors[name]
        assert setup == (inventories[name] if view == 'edit' else '\n'.join(row[:4]))
        cut = split(name) if view == 'edit' else len(row)
        assert edits == ('\n'.join(row[4:cut]) or 'No edits in this example.')
        assert undo == ''.join(line + '\n' for line in row[cut:])
        assert disabled == (view == 'edit' and len(row) == 4)
        assert fits, (name, view, width)

    def select(name, view):
        config.click()
        group.select_option('connection-limit' if name.startswith('connection-limit-') else name.split('-')[0])
        choice.select_option(name)
        mode.select_option(view)
        expect(items).to_be_empty()
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSave')).to_be_disabled()
        expect(at('#vScript')).to_be_empty()
        cut = split(name) if view == 'edit' else len(vectors[name])
        assert delta.text_content() == ('\n'.join(vectors[name][4:cut]) or 'No edits in this example.')

    def verify(name, view):
        select(name, view)
        replace_draft(page, generate, True)
        expect(at('#vReview')).to_be_visible()
        expect(items).not_to_contain_text('Verification stopped')
        expect(at('#vSend')).to_be_disabled()
        if view == 'edit':
            expect(editor).to_have_value('\n'.join(vectors[name][4:split(name)]))
            expect(items).to_contain_text('No recorded VE result applies')
            expect(items).not_to_contain_text('Recorded MCPD result')
            expect(items).not_to_contain_text('Both lab VEs')
            expect(at('#vBaseline')).to_contain_text('Synthetic pool service')
        else:
            expect(editor).to_have_value('\n'.join(vectors[name]))
            expect(at('#vBaseline')).to_contain_text('Whole service batch')
            expect(at('#vSaveUndo')).to_be_disabled()
            expect(at('#vBack')).to_have_text('Device unknown')
            expect(items).to_contain_text('Whole batch only')

    select('service-forward', 'edit')
    expect(generate).to_be_disabled()
    expect(builder).to_contain_text('Choose Setup and edits')
    editor.fill('modify ltm node /Common/my_node connection-limit 123')
    select('priority-forward', 'edit')
    replace_draft(page, generate, False)
    expect(editor).to_have_value('modify ltm node /Common/my_node connection-limit 123')
    expect(at('#vBaseline')).to_contain_text('No baseline selected')
    verify('priority-forward', 'edit')
    expect(at('#vBack')).to_have_text('Model only')
    expect(at('#vSaveUndo')).to_be_enabled()
    at('[data-v=vUndo]').click()
    expect(at('#vScript')).to_contain_text('priority-group 5')
    expect(at('#vReverse')).to_contain_text('does not prove live restoration')
    select('priority-forward', 'batch')
    replace_draft(page, generate, False)
    expect(editor).to_have_value(vectors['priority-forward'][4])
    expect(at('#vBaseline')).to_contain_text('Synthetic pool service')
    supplied = [name for name in vectors if split(name) < len(vectors[name])]
    assert len(supplied) == 57
    for name in supplied:
        verify(name, 'edit')
        correction = '\n'.join(vectors[name][split(name):]) + '\n'
        expect(at('#vLoadedUndoText')).to_have_text(correction)
        expect(at('#vSaveUndo')).to_be_disabled()
        at('#vSave').click()
        report = page.evaluate('JSON.parse(window.downloads.at(-1).body)')
        gate = report['tx']['rollback_gate']
        unsafe = name.startswith(('quorum-two-', 'quorum-optional-'))
        malformed = name.endswith('-conjunction')
        ok = not (unsafe or malformed or name.endswith(('-wrong','-partial')))
        assert gate['source'] == 'supplied' and gate['required'] and gate['verified'] is ok
        assert report['suppliedEdit']['verified'] is ok and not report['sendable']
        assert report['tx']['strict'] and not report['tx']['applied'] and not report['tx']['native_verified']
        hashes = report['tx']['change_report']['sha256']
        for key, value in [('baseline', inventories[name]), ('proposal', editor.input_value()), ('rollback', correction)]:
            assert hashes[key] == hashlib.sha256(value.encode()).hexdigest()
        if unsafe or malformed:
            expect(at('#vBack')).to_have_text('Blocked')
            expect(at('#vScript')).to_be_empty()
            expect(at('#vReverse')).to_contain_text('Supplied rollback blocked')
            expect(items).to_contain_text('UNRESOLVED' if name.startswith('quorum-optional') else 'MONITOR_EXPR')
        elif name.endswith(('-wrong','-partial')):
            expect(items).to_contain_text('Deliberately incorrect undo')
            expect(items).to_contain_text('ROLLBACK_INCOMPLETE')
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vBack')).to_have_text('Blocked')
            expect(at('#vScript')).to_be_empty()
            expect(at('#vReverse')).to_contain_text('Supplied rollback blocked')
        else:
            expect(items).to_contain_text('Verified against the synthetic configuration only')
            expect(at('#vBack')).to_have_text('Model only')
            expect(at('#vScript')).to_have_text(correction)
        if name == 'priority-reverse':
            config.click()
            expect(at('#vLoadedUndo')).to_be_visible()
            editor.fill(vectors['limit-forward'][4])
            expect(items).to_be_empty()
            expect(at('#vScript')).to_be_empty()
            at('#vRun').click()
            expect(at('#vReview')).to_be_visible()
            expect(at('#vBack')).to_have_text('Blocked')
            expect(items).to_contain_text('ROLLBACK_INCOMPLETE')
    verify('priority-missing-member', 'edit')
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vBack')).to_have_text('Blocked')
    verify('switch-forward', 'edit')
    expect(at('#vScript')).to_contain_text('pool /Common/qa_origin')
    expect(at('#vScript')).to_contain_text('delete ltm pool /Common/qa_alternate')
    config.click()
    # Even exact pasted whole-batch bytes must not bring a receipt onto the
    # populated starting inventory.
    editor.fill('\n'.join(vectors['priority-forward']))
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).to_contain_text('No recorded VE result applies')
    expect(items).not_to_contain_text('Recorded MCPD result')
    expect(items).not_to_contain_text('Whole batch only')
    results = []
    for part, raw in catalogs:
        path = Path(__file__).with_name(f'rc91-ve-{part}.json')
        receipt = json.loads(path.read_bytes())
        assert receipt['vectorDigest'] == hashlib.sha256(raw.encode()).hexdigest()
        assert receipt['validationOnly'] and receipt['unchanged'] and not receipt['rollbackVerified']
        assert receipt['profiles'] == ['asm,ltm', 'apm,ltm']
        first, second = receipt['reports']
        if part in ('quorum','threshold','backlog'):
            for batch in (first,second):
                for item in batch:
                    item[0] = part+'-'+item[0]
        names = [(part+'-' if part in ('quorum','threshold','backlog') else '')+row['id'] for row in json.loads(raw)]
        results.extend(zip(names, first, second, strict=True))
    assert len(results) == len(vectors)
    for name, left, right in results:
        assert left[0] == right[0] == name
        verdict = left[1] if left == right else 'UNCLASSIFIED'
        verify(name, 'batch')
        expect(at('#vLoadedUndo')).to_be_hidden()
        expect(at('#vLoadedUndoText')).to_be_empty()
        expect(items).not_to_contain_text('Verified against the synthetic configuration only')
        if verdict == 'ACCEPTED':
            expect(items).to_contain_text('Both lab VEs accepted these commands')
            if name.endswith('-restored'):
                assert any(key == name[:-9] and a == b and a[1] == 'MCPD_REJECTED' for key, a, b in results)
                expect(items).to_contain_text('Do not apply the intermediate change separately')
                expect(items).not_to_contain_text('Cleanup can hide an invalid change')
                expect(at('#vTx')).to_have_text('Full batch only')
                expect(at('#vState')).to_have_text('Change blocked')
                expect(at('#vRisk')).to_have_text('Unsafe first edit')
            if name.startswith(('quorum-two-','quorum-optional-')):
                expect(at('#vTx')).to_have_text('Full batch only')
                expect(at('#vState')).to_have_text('Change blocked')
            if name.endswith(('-wrong','-partial')):
                expect(items).to_contain_text('Deliberately incorrect undo')
                expect(items).to_contain_text('the undo leaves the service changed')
        elif verdict == 'MCPD_REJECTED':
            expect(items).to_contain_text('Both lab VEs rejected these commands')
            expect(items).to_contain_text(left[2])
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vTx')).to_have_text('Rejected by MCPD')
            alternative = items.get_by_role('button', name='Review tested alternative')
            if alternative.count():
                items.get_by_text('Alternative accepted by both VEs', exact=True).click()
                corrected = items.locator('details pre').text_content()
                target = next(key for key, lines in vectors.items() if '\n'.join(lines) == corrected)
                assert any(key == target and a == b and a[1] == 'ACCEPTED' for key, a, b in results)
                if name == 'priority-missing-member':
                    replace_draft(page, alternative, False)
                    expect(editor).to_have_value('\n'.join(vectors[name]))
                replace_draft(page, alternative, True)
                expect(editor).to_have_value(corrected)
                expect(items).to_contain_text('Both lab VEs accepted these commands')
                expect(at('#vSaveUndo')).to_be_disabled()
                expect(at('#vSend')).to_be_disabled()
        elif left == right and (left[2] == '5:SYNTAX' or name.startswith('backlog-') and left[2] == '5:ERROR'):
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vTx')).to_have_text('TMSH syntax rejected' if left[2]=='5:SYNTAX' else 'TMSH command refused')
            expect(items).to_contain_text('refused command 5')
            expect(items).not_to_contain_text('Recorded MCPD result')
            expect(items).to_contain_text('Alternative accepted by both VEs')
        else:
            expect(at('#vTx')).to_have_text('Unverified')
            expect(items).to_contain_text('No paired MCPD verdict')
    config.click()
    editor.fill('\n'.join(vectors['priority-forward']).replace('/Common/qa_origin', '/Common/qa_other'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).not_to_contain_text('Recorded MCPD result')
    expect(items).not_to_contain_text('Whole batch only')
    expect(items).to_contain_text('MCPD result unknown')
    assert not errors, errors
    page.close()
    print(width, 'passed 142 service previews, 57 supplied inverses and', len(results), 'whole batches', flush=True)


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
