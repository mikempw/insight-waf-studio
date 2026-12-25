"""Offline TMSH transport commands, editable inverse and isolated comparisons."""
from http.server import ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

fixtures = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = fixtures['Assets'], fixtures['replace_draft']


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

    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    config, items = at('[data-v=vConfig]'), at('#vItems')
    batch, undo = at('#vBatch'), at('#vFaststackUndo')
    group, choice = at('#vFaststackGroup'), at('#vFaststackCase')
    builder, verify = at('#vFaststackBuilder'), at('#vFaststackGenerate')
    comparison = at('#vFaststackComparison')
    packet = at('#vFaststackPath')
    at('#vFormat').select_option('merge')
    expect(builder).to_be_hidden()
    at('#vFormat').select_option('tmsh')
    at('#vFaststackBuilder > summary').click()
    expect(group).to_have_accessible_name('TLS connections')
    expect(choice).to_have_accessible_name('Transport and profiles')
    expect(choice).to_have_value('terminating-fp-tcp-http')
    builder.get_by_text('Preview commands and rollback', exact=True).click()
    rows, baseline = page.evaluate("""async () => [
      (await import('./rc91-faststack-vectors.mjs')).faststackVectors(),
      (await import('./rc91-tmsh.mjs')).labBase
    ]""")
    texts = {row['id']: '\n'.join(row['commands']) for row in rows}
    rendered = builder.evaluate("""el=>{
      const group=el.querySelector('#vFaststackGroup'),choice=el.querySelector('#vFaststackCase'),rows=[];
      for(const family of group.options){
        group.value=family.value;
        group.dispatchEvent(new Event('change'));
        for(const option of choice.options){
          choice.value=option.value;
          choice.dispatchEvent(new Event('change'));
          const vip=el.querySelector('#vFaststackPreview').textContent.split('\\n').at(-1);
          const map=el.querySelector('#vFaststackMap').innerText;
          for(const entry of vip.split(' profiles add { ')[1].split(' source-address-translation ')[0].matchAll(/\\/Common\\/(\\w+) \\{/g)){
            if(!map.includes(entry[1]))throw Error('Missing '+entry[1]+' in '+option.value);
          }
          rows.push([option.value,option.text,el.querySelector('#vFaststackPreview').textContent,
            el.querySelector('#vFaststackInverse').textContent,el.scrollWidth<=el.clientWidth+1]);
        }
      }
      return rows;
    }""")
    assert len(rendered) == len(texts) == 164 and set(texts) == {item[0] for item in rendered}
    scripts = {}
    for name, label, text, inverse, fits in rendered:
        assert fits and label and text == texts[name], (name, label, width)
        expected = ['delete ' + line[7:line.index(' ', line.index('/Common/'))]
                    for line in reversed(text.split('\n'))]
        assert inverse == '\n'.join(expected) + '\n', name
        scripts[name] = inverse
    print(width, 'passed', len(rendered), 'transport previews', flush=True)

    def select(name):
        if group.input_value() != name.split('-')[0]:
            group.select_option(name.split('-')[0])
        choice.select_option(name)
        expect(items).to_be_empty()
        expect(at('#vSave')).to_be_disabled()

    def reviewed():
        expect(at('#vReview')).to_be_visible()
        expect(items).to_contain_text('Transport validation scope')
        expect(items).to_contain_text('No traffic, TLS handshake or live rollback was tested.')
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()

    original = 'terminating-fp-tcp-http'
    select(original)
    verify.click()
    reviewed()
    expect(at('#vBack')).to_have_text('Model only')
    expect(items).to_contain_text('Verified against the synthetic configuration only.')
    config.click()
    select('bridge-overlap')
    replace_draft(page, verify, False)
    expect(batch).to_have_value(texts[original])
    expect(undo).to_have_value(scripts[original])
    undo.fill('')
    at('#vRun').click()
    expect(at('#vInputError')).to_contain_text('Enter separate rollback')
    expect(at('#vSave')).to_be_disabled()
    undo.fill(scripts[original].split('\ndelete ltm node')[0])
    at('#vRun').click()
    reviewed()
    expect(at('#vState')).to_have_text('Change blocked')
    expect(at('#vBack')).to_have_text('Blocked')
    expect(items).not_to_contain_text('Recorded MCPD result')
    expect(packet).to_have_count(0)
    expect(comparison).to_have_count(0)
    config.click()
    undo.fill(scripts[original])
    batch.fill(texts[original].replace('qa_fp_', 'changed_'))
    at('#vRun').click()
    reviewed()
    expect(items).not_to_contain_text('Recorded MCPD result')
    expect(packet).to_have_count(0)
    expect(comparison).to_have_count(0)
    expect(at('#vState')).to_have_text('Change blocked')
    config.click()
    at('#vClear').click()
    expect(undo).to_be_hidden()
    batch.fill(texts[original])
    at('#vRun').click()
    reviewed()
    config.click()
    expect(undo).to_have_value(scripts[original])
    # An external file with the exact same bytes cannot acquire lab status.
    at('#vFile').set_input_files({'name': 'local.conf', 'mimeType': 'text/plain', 'buffer': baseline.encode()})
    expect(at('#vBaseline')).to_contain_text('local.conf')
    expect(undo).to_be_hidden()
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).not_to_contain_text('Recorded MCPD result')
    expect(items).not_to_contain_text('Transport validation scope')
    expect(packet).to_have_count(0)
    expect(comparison).to_have_count(0)
    assert not errors, errors
    print(width, 'passed supplied rollback, editor invalidation, paste and baseline guards', flush=True)

    # A later repair or object deletion can hide a defective listener. These
    # pasted transactions are independent of the fixed forward-only selector.
    original = texts['bridge-fp-tcp-htwo']
    profiles = original.split(' profiles add ')[1].split(' source-address-translation ')[0]
    modify = '\nmodify ltm virtual /Common/qa_fp_vip profiles replace-all-with '
    cleanup = ''.join('\ndelete ltm ' + key for key in (
        'virtual /Common/qa_fp_vip', 'pool /Common/qa_fp_pool',
        'node /Common/qa_fp_node', 'profile client-ssl /Common/qa_fp_client'))
    faults = {
        'missing': profiles.replace('/Common/qa_fp_client', '/Common/qa_fp_missing'),
        'side': profiles.replace('client { context clientside', 'client { context serverside'),
        'notls': profiles.replace('/Common/qa_fp_client { context clientside } ', ''),
        'nohttp': profiles.replace('/Common/http { context all } ', ''),
        'transport': profiles.replace('/Common/tcp { }', '/Common/udp { }'),
        'overlap': profiles.replace('/Common/tcp { }', '/Common/tcp { } /Common/fastL4 { }')
    }
    plan = json.loads(Path(__file__).with_name('rc91-fprepair-plan.json').read_bytes())
    hashes = {row['id']: row['proposal'] for row in plan['rows']}
    config.click()
    at('#vClear').click()
    for kind, conflict in faults.items():
        faulty = original.replace(profiles, conflict)
        for phase, text in [('cleanup', faulty + cleanup),
                            ('repair', faulty + modify + profiles),
                            ('reset', original + modify + conflict + modify + profiles)]:
            assert hashes[kind+'-'+phase] == hashlib.sha256(text.encode()).hexdigest()
            batch.fill(text)
            at('#vRun').click()
            expect(at('#vReview')).to_be_visible()
            expect(at('#vSend')).to_be_disabled()
            expect(at('#vSaveUndo')).to_be_disabled()
            if phase == 'cleanup':
                expect(items).to_contain_text('Cleanup can hide an invalid change')
                expect(items).to_contain_text('missing references or conflicting profiles')
                expect(items).to_contain_text('The forward commands alone may fail validation.')
                expect(at('#vState')).not_to_have_text('Offline rules passed')
            else:
                expect(items).not_to_contain_text('Cleanup can hide an invalid change')
                expect(items).to_contain_text('The model predicts possible acceptance.')
            config.click()
    at('[data-v=vReview]').click()
    print(width, 'passed 6 cleanup warnings and 12 corrected transactions', flush=True)

    observations = page.evaluate("""async texts=>{
      const {pairedFaststack}=await import('./rc91-faststack-evidence.mjs');
      return Object.fromEntries(await Promise.all(Object.entries(texts).map(async ([key,value])=>
        [key,await pairedFaststack(value)])));
    }""", texts)
    assert all(observations.values())
    counts = {}
    compared = set()
    for name, record in observations.items():
        config.click()
        select(name)
        if name == 'bridge-stock':
            expect(builder).to_contain_text('keep the HTTP braces')
            expect(builder).to_contain_text('/Common/http { }')
        replace_draft(page, verify, True)
        reviewed()
        expect(batch).to_have_value(texts[name])
        expect(undo).to_have_value(scripts[name])
        outcome = record['status']
        counts[outcome] = counts.get(outcome, 0) + 1
        if outcome == 'ACCEPTED':
            expect(items).to_contain_text('Both lab VEs accepted these commands')
            expect(at('#vTx')).to_have_text('Lab accepted')
            expect(packet.locator('summary')).to_have_text('Modeled packet path')
            if not packet.evaluate('el=>el.open'):
                packet.locator('summary').click()
            protocol = 'UDP' if ' ip-protocol udp ' in texts[name] else 'TCP'
            prefix = '/Common/qa_fp_' if '-fp-' in name else '/Common/qa_ctl_'
            expect(packet.locator('ol li')).to_have_text([
                'Before · No matching listener',
                f'Proposed · {protocol} 198.51.100.186:443 → {prefix}vip → {prefix}pool → 192.0.2.186:443',
                'After rollback · No matching listener'])
            expect(packet).to_contain_text('No live traffic')
            assert packet.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        elif outcome == 'MCPD_REJECTED':
            expect(items).to_contain_text('Both lab VEs rejected these commands')
            if record['code']:
                expect(items).to_contain_text(record['code'])
            expect(at('#vTx')).to_have_text('Rejected by MCPD')
        else:
            expect(items).to_contain_text('No paired MCPD verdict')
            expect(at('#vTx')).to_have_text('Unverified')
        alt = record['alternative']
        if name == 'bridge-stock':
            assert outcome == 'ACCEPTED' and not alt
            expect(at('#vBack')).to_have_text('Model only')
            for replacement in ['/Common/http { }', '/Common/http']:
                config.click()
                batch.fill(texts[name].replace('/Common/http { context all }', replacement))
                expect(items).to_be_empty()
                at('#vRun').click()
                reviewed()
                expect(items).not_to_contain_text('Recorded MCPD result')
                expect(at('#vTx')).to_have_text('Unverified')
                expect(packet).to_have_count(0)
                expect(comparison).to_have_count(0)
                if replacement.endswith('}'):
                    expect(items).to_contain_text('The model predicts possible acceptance.')
                    expect(at('#vBack')).to_have_text('Model only')
                else:
                    expect(items).to_contain_text('TLS_TRANSPORT_CONTEXT')
                    expect(items).to_contain_text('The model predicts a rejection.')
                    expect(at('#vState')).to_have_text('Change blocked')
                    expect(at('#vBack')).to_have_text('Blocked')
            continue
        if outcome != 'ACCEPTED':
            expect(packet).to_have_count(0)
        if outcome != 'ACCEPTED' or alt:
            expect(at('#vState')).to_have_text('Change blocked')
            expect(at('#vBack')).to_have_text('Blocked')
        if not alt:
            expect(comparison).to_have_count(0)
            continue
        reason = 'Traffic comparison' if alt['trafficReview'] else 'Compare a correction'
        expect(comparison).to_contain_text(reason)
        expect(comparison).to_contain_text(alt['advice'])
        details = comparison.locator('details')
        details.locator('summary').click()
        assert details.locator('pre').nth(1).text_content() == alt['text']
        assert comparison.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        test = comparison.get_by_role('button', name='Check alternative offline')
        load = comparison.get_by_role('button', name='Load alternative')
        if reason not in compared:
            undo.evaluate("e=>e.value+=' '")
            test.click()
            expect(comparison).to_contain_text('The review changed')
            undo.evaluate("e=>e.value=e.value.slice(0,-1)")
        test.click()
        expect(comparison).to_contain_text('Your proposal and rollback are unchanged.')
        expect(batch).to_have_value(texts[name])
        expect(undo).to_have_value(scripts[name])
        expect(at('#vState')).to_have_text('Change blocked')
        if reason not in compared:
            replace_draft(page, load, False)
            expect(batch).to_have_value(texts[name])
            replace_draft(page, load, True)
            reviewed()
            expect(batch).to_have_value(alt['text'])
            expect(comparison).to_have_count(0)
            expect(items).to_contain_text('Both lab VEs accepted these commands')
            compared.add(reason)
    assert len(compared) == 2 and not errors, errors
    page.close()
    print(width, 'passed', counts, 'and independent correction and traffic comparisons', flush=True)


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
