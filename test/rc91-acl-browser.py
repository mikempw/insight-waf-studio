"""Read the paired AFM TMSH trials through Studio without network or device calls."""
import hashlib
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

HERE = Path(__file__).resolve().parent
matrix = run_path(str(HERE / 'rc91-matrix-browser.py'))
Assets, replace_draft = matrix['Assets'], matrix['replace_draft']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))

    # Inject a synthetic LTM-only export locally, without contacting the server.
    fixture = r"""
        import {verification} from './verification.mjs';
        window.calls=[];
        verification({$:id=>document.getElementById(id),work:{state:()=>({})},
          host:()=>'192.0.2.77',secured:fn=>fn(),api:async name=>{
            window.calls.push(name);
            if(name!=='verify/inspect') throw Error('Unexpected call');
            return {base:'#TMSH-VERSION: 17.5.1.6\nltm node /Common/client { address 192.0.2.1 }\n',
              id:'fixture',host:'192.0.2.77',build:'0.0.25',version:'17.5.1.6',level:'nominal',
              expires: Date.now()+(window.expireNow?0:600000)};
          }});
        document.getElementById('openVerify').click();
    """

    def local_only(route):
        request = route.request
        if request.method == 'GET' and request.url == origin + 'fixture.mjs':
            return route.fulfill(status=200, content_type='text/javascript', body=fixture)
        if request.method == 'GET' and request.url.startswith(origin) and '?' not in request.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    config, editor, items = at('[data-v=vConfig]'), at('#vBatch'), at('#vItems')
    builder, group, choice = at('#vAclBuilder'), at('#vAclGroup'), at('#vAclCase')
    generate, preview = at('#vAclGenerate'), at('#vAclPreview')
    at('#vFormat').select_option('merge')
    expect(builder).to_be_hidden()
    expect(at('#vFirewallBuilder')).to_be_visible()
    at('#vFormat').select_option('tmsh')
    expect(at('#vFirewallBuilder')).to_be_hidden()
    at('#vAclBuilder > summary').click()
    expect(choice).to_have_value('enforced-forward')
    builder.get_by_text('Preview TMSH commands', exact=True).click()
    raw = page.evaluate("""async () => {
        const {aclVectors,aclControlVectors}=await import('./rc91-acl-vectors.mjs');
        return JSON.stringify([...aclVectors(), ...aclControlVectors()]);
    }""")
    rows = json.loads(raw)
    texts = {row['id']: '\n'.join(row['commands']) for row in rows}
    assert len(rows) == len(texts) == 40
    rendered = builder.evaluate("""el=>{
        const group=el.querySelector('#vAclGroup'), choice=el.querySelector('#vAclCase'), list=[];
        for(const scope of group.options){
            group.value=scope.value;
            group.dispatchEvent(new Event('change'));
            for(const option of choice.options){
                choice.value=option.value;
                choice.dispatchEvent(new Event('change'));
                list.push([choice.value, el.querySelector('#vAclPreview').textContent]);
            }
        }
        return list;
    }""")
    assert len(rendered) == 40 and dict(rendered) == texts
    assert builder.evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width
    # A partial inspected export cannot represent existing AFM objects, even
    # after the trusted comparison token has expired.
    at('[data-v=vLab]').click()
    page.evaluate('value=>window.expireNow=value', width == 320)
    page.once('dialog', lambda d: d.accept())
    at('#vInspect').click()
    expect(config).to_be_visible()
    expect(at('#vBaseline')).to_contain_text('1 objects')
    if width == 320:
        expect(at('#vProfile')).to_contain_text('Snapshot expired')
    for edit in (texts['enforced-forward'], 'modify ltm virtual /Common/app fw-staged-policy /Common/inbound'):
        editor.fill(edit)
        at('#vRun').click()
        expect(at('#vInputError')).to_contain_text('The inspected LTM export omits firewall objects')
        expect(at('#vState')).to_have_text('Full baseline needed')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
        expect(items).to_be_empty()
    assert page.evaluate('window.calls') == ['verify/inspect']
    at('#vFormat').select_option('merge')
    at('#vMerge').fill('ltm node /Common/client2 { address 192.0.2.2 }')
    at('#vRun').click()
    expect(at('#vInputError')).to_contain_text('inspected LTM export is partial')
    at('#vClear').click()
    expect(editor).to_have_value('')
    receipt = json.loads((HERE / 'rc91-ve-acl.json').read_bytes())
    assert hashlib.sha256(raw.encode()).hexdigest() == receipt['vectorDigest']
    assert receipt['validationOnly'] and receipt['unchanged'] and not receipt['rollbackVerified']
    assert receipt['profiles'] == ['asm,ltm', 'apm,ltm']
    first, second = receipt['reports']
    assert len(first) == len(second) == 40
    assert [name for name, verdict, _ in first if verdict == 'ACCEPTED'] == ['isolated-address']
    assert all(verdict == 'UNCLASSIFIED' for _, verdict, _ in second)

    # Derive accepted merge texts independently from the separate paired
    # receipt. The TMSH receipt must remain visible until a confirmed switch.
    merge_rows = page.evaluate("""async () => (await import('./rc91-acl-merge.mjs')).aclMergeExamples()""")
    receipt2 = json.loads((HERE / 'rc91-ve-matrix-aclmerge.json').read_bytes())
    hashes = [hashlib.sha256(row['text'].encode()).hexdigest() for row in merge_rows]
    encoded = json.dumps(hashes, separators=(',', ':')).encode()
    assert len(merge_rows) == 17 and hashlib.sha256(encoded).hexdigest() == receipt2['inputs']
    assert receipt2['validationOnly'] and receipt2['unchanged'] and not receipt2['rollbackVerified']
    left, right = receipt2['reports']
    accepted = {row['id']: row['text'] for row, a, b in zip(merge_rows, left, right, strict=True)
                if a == b == [0, 'ACCEPTED']}
    assert len(accepted) == 12
    targets = {'list-forward': 'literal-rule', 'list-late': 'literal-rule', 'list-missing': 'literal-rule',
               'policy-forward': 'literal-linked', 'policy-missing': 'literal-linked',
               'literal-missing': 'literal-linked'}
    for role in ('enforced', 'staged'):
        for variant in ('forward', 'missing-policy', 'missing-list', 'missing-address'):
            targets[role + '-' + variant] = 'literal-' + role
        targets['absent-' + role] = 'direct-' + role
    panel, switch = at('#vAclComparison'), at('#vAclMergeRun')
    select, proposal = at('#vAclMergeProfile'), at('#vMerge')

    def review(text, pair):
        expect(at('#vReview')).to_be_visible()
        expect(at('#vRun')).to_be_enabled()
        expect(editor).to_have_value(text)
        expect(items).to_contain_text('Recorded TMSH transactions')
        expect(items).to_contain_text('No change was committed')
        expect(items).to_contain_text('A configuration merge uses different syntax')
        expect(items).to_contain_text('No live rollback was verified')
        expect(items).to_contain_text('No paired MCPD verdict')
        expect(items).not_to_contain_text('Both lab VEs accepted')
        expect(items).not_to_contain_text('Both lab VEs rejected')
        expect(items).not_to_contain_text('Alternative accepted by both VEs')
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vBack')).to_have_text('Device unknown')
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSendBox')).to_be_hidden()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vFlow')).to_have_count(0)
        expect(at('#vTx')).to_have_text('TMSH syntax rejected' if pair[0] == pair[1] else 'Unverified')
        for profile, (_, result, detail) in zip(receipt['profiles'], pair, strict=True):
            heading = profile.upper().replace(',', ' + ')
            body = items.locator('div').filter(has=page.get_by_text(heading, exact=True)).locator('p')
            if result == 'ACCEPTED':
                expect(body).to_have_text('Accepted this batch for validation only.')
                continue
            assert result == 'UNCLASSIFIED'
            position, reason = detail.split(':')
            if reason.startswith('SYNTAX'):
                expect(body).to_contain_text('TMSH refused command ' + position + ' before MCPD validation')
                expect(body).to_contain_text({'SYNTAX_RULE': 'rule-list syntax error',
                                              'SYNTAX_POLICY': 'policy syntax error'}[reason])
            else:
                assert reason == 'ERROR'
                expect(body).to_contain_text('an error while staging command ' + position)
                expect(body).to_contain_text('No confirmed MCPD decision')
        assert items.evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width

    compared = 0
    for i, (row, a, b) in enumerate(zip(rows, first, second, strict=True)):
        name = row['id']
        assert name == a[0] == b[0]
        if i:
            config.click()
        group.select_option(name.split('-')[0] if i < 28 else 'scope')
        choice.select_option(name)
        expect(items).to_be_empty()
        expect(preview).to_have_text(texts[name])
        if i:
            if i == 1:
                previous = editor.input_value()
                replace_draft(page, generate, False)
                expect(editor).to_have_value(previous)
            replace_draft(page, generate, True)
        else:
            generate.click()
        review(texts[name], (a, b))
        target = accepted.get(targets.get(name, name))
        if target is None:
            expect(panel).to_have_count(0)
            continue
        compared += 1
        panel.locator('summary').click()
        expect(panel).to_contain_text('original transaction remains blocked')
        expect(panel).to_contain_text('Verify AFM provisioning, rollback and traffic separately.')
        expect(at('#vAclMergeText')).to_have_text(target)
        assert panel.evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width
        expect(switch).to_be_enabled()
        if name == 'enforced-forward':
            # Fast/silent edits cannot be overwritten, even if an input event
            # was skipped and the comparison button still exists.
            proposal.evaluate("e=>{e.value='preserve my merge'}")
            switch.click()
            expect(panel.get_by_role('alert')).to_contain_text('inputs or lab evidence changed')
            expect(proposal).to_have_value('preserve my merge')
            proposal.evaluate("e=>{e.value=''}")
            expect(editor).to_have_value(texts[name])

    assert compared == 28
    config.click()
    changed = texts['enforced-forward'].replace('/qa_', '/customer_')
    editor.fill(changed)
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).to_contain_text('MCPD result unknown')
    expect(items).not_to_contain_text('Recorded TMSH transactions')
    expect(items).not_to_contain_text('accepted by both VEs')
    expect(panel).to_have_count(0)
    expect(at('#vSend')).to_be_disabled()
    config.click()
    original = texts['enforced-forward']
    editor.fill(original)
    at('#vRun').click()
    panel.locator('summary').click()
    profile = 'asm,ltm' if width == 1280 else 'apm,ltm'
    select.select_option(profile)
    expect(panel).to_contain_text('will not follow shared address list updates')
    confirmations = []

    def cancel_switch(dialog):
        confirmations.append(dialog.message)
        dialog.dismiss()

    page.once('dialog', cancel_switch)
    switch.click()
    expect(switch).to_be_enabled()
    assert len(confirmations) == 1 and 'Switch to' in confirmations[0]
    expect(editor).to_have_value(original)
    expect(at('#vFormat')).to_have_value('tmsh')
    expect(at('#vState')).to_have_text('Change blocked')
    page.once('dialog', lambda d: d.accept())
    switch.click()
    expect(at('#vFormat')).to_have_value('merge')
    expect(at('#vBaseline')).to_contain_text(profile.upper().replace(',', ' + '))
    expect(proposal).to_have_value(accepted['literal-enforced'])
    expect(items).to_contain_text('Separate merge only')
    expect(items).to_contain_text('Accepted by the lab VE')
    expect(items).not_to_contain_text('Recorded TMSH transactions')
    expect(at('#vTx')).to_have_text('REVIEW')
    expect(at('#vSend')).to_be_disabled()
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(editor).to_have_value(original)
    config.click()
    at('#vFormat').select_option('tmsh')
    expect(editor).to_have_value(original)
    at('#vClear').click()
    # Preserve an imported proposal while reviewing a standalone batch.
    at('#vFormat').select_option('merge')
    imported = 'ltm node /Common/imported { address 192.0.2.3 }\n'
    at('#vMergeFile').set_input_files({'name': 'plan.conf', 'mimeType': 'text/plain', 'buffer': imported.encode()})
    expect(proposal).to_have_value(imported)
    at('#vFormat').select_option('tmsh')
    editor.fill(original)
    at('#vRun').click()
    expect(items).to_contain_text('Recorded TMSH transactions')
    expect(panel).to_have_count(0)
    expect(proposal).to_have_value(imported)
    config.click()
    at('#vClear').click()
    baseline = b'#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname client.example.invalid }\n'
    at('#vFile').set_input_files({'name': 'bigip.conf', 'mimeType': 'text/plain', 'buffer': baseline})
    expect(at('#vBaseline')).to_contain_text('bigip.conf')
    editor.fill(texts['enforced-missing-policy'])
    at('#vRun').click()
    expect(items).to_contain_text('The lab result does not validate this baseline.')
    expect(items).to_contain_text('No live rollback was verified')
    expect(items.get_by_text('Alternative accepted by both VEs')).to_have_count(0)
    expect(panel).to_have_count(0)
    expect(at('#vSend')).to_be_disabled()
    assert page.evaluate('window.calls') == ['verify/inspect']
    assert not errors, errors
    page.close()
    print(width, 'passed 40 AFM transactions, 28 merge comparisons and evidence isolation', flush=True)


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
