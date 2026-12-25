"""Exercise pasted TMSH profile permutations, paired fixes and rollback isolation."""
import hashlib
from http.server import ThreadingHTTPServer
from itertools import permutations
import json
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

fixtures = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = fixtures['Assets'], fixtures['replace_draft']


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def matrices(seed, baseline):
    # Regenerate the vectors from the installed service. Independently bind
    # each command to the frozen plan and the complete set to its receipt.
    node, pool, vip = seed
    prefix = vip.partition(' profiles add { ')[0] + ' profiles add { '
    suffix = ' } source-address-translation ' + vip.partition(' } source-address-translation ')[2]
    forms = {'fporder': ('all', 'http'), 'fptcp': ('tcp', 'both'), 'fpone': ('all', 'http', 'tcp', 'both'), 'fpside': ()}
    for scope, variants in forms.items():
        rows = []
        for shape in (('th', 'thc', 'ths') if scope == 'fpone' else ('thcs',)):
            for order in permutations(shape):
                for variant in variants:
                    tokens = {
                        't': '/Common/tcp' + ('' if variant in ('tcp', 'both') else ' { context all }'),
                        'h': '/Common/http' + ('' if variant in ('http', 'both') else ' { context all }'),
                        'c': '/Common/clientssl { context clientside }',
                        's': '/Common/serverssl { context serverside }'
                    }
                    listener = prefix + ' '.join(tokens[k] for k in order) + suffix
                    rows.append({'id': ''.join(order) + '-' + variant, 'commands': [node, pool, listener]})
        if scope == 'fpside':
            front = prefix + '/Common/tcp { context all } /Common/http { context all } '
            shapes = {'front': ' { context clientside }', 'back': ' { context serverside }',
                      'all': ' { context all }', 'bare': '', 'empty': ' { }'}

            def add(key, *profiles):
                rows.append({'id': key, 'commands': [node, pool, front + ' '.join(profiles) + suffix]})

            for c, c_settings in shapes.items():
                client = '/Common/clientssl' + c_settings
                add('client-' + c, client)
                add('server-' + c, '/Common/serverssl' + c_settings)
                for s, s_settings in shapes.items():
                    server = '/Common/serverssl' + s_settings
                    add(f'cs-{c}-{s}', client, server)
                    add(f'sc-{s}-{c}', server, client)
        plan = json.loads(Path(__file__).with_name(f'rc91-{scope}-plan.json').read_bytes())
        assert plan['baseline'] == sha(baseline)
        assert [(r['id'], r['proposal']) for r in plan['rows']] == [
            (r['id'], sha('\n'.join(r['commands']))) for r in rows]
        yield scope, rows


def outcomes(scope, rows):
    data = json.loads(Path(__file__).with_name(f'rc91-ve-{scope}.json').read_bytes())
    assert data['vectorDigest'] == sha(json.dumps(rows, separators=(',', ':')))
    assert data['validationOnly'] and data['unchanged'] and not data['rollbackVerified']
    assert data['profiles'] == ['asm,ltm', 'apm,ltm']
    assert not data['deploymentEnabled']
    left, right = data['reports']
    assert left == right and [entry[0] for entry in left] == [row['id'] for row in rows]
    return {key: status for key, status, _ in left}


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(9000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))

    def local_only(route):
        req = route.request
        if req.method == 'GET' and req.url.startswith(origin.rstrip('/') + '/') and '?' not in req.url:
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin)
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    config, items, batch = at('[data-v=vConfig]'), at('#vItems'), at('#vBatch')
    seed, baseline = page.evaluate("""async()=>[
      (await import('./rc91-faststack-builder.mjs')).faststackDraft('bridge-stock').commands,
      (await import('./rc91-tmsh.mjs')).labBase
    ]""")

    builder = at('#vFaststackBuilder')
    shape, order, form = at('#vOrderShape'), at('#vOrderList'), at('#vOrderForm')
    generate, inverse = at('#vOrderGenerate'), at('#vFaststackUndo')
    path, compare = at('#vFaststackPath'), at('#vFaststackComparison')
    by_text = {}
    for scope, rows in matrices(seed, baseline):
        records = outcomes(scope, rows)
        for row in rows:
            text, key = '\n'.join(row['commands']), row['id']
            if text in by_text:
                assert scope == 'fpside' and records[key] == by_text[text][2]
                continue
            by_text[text] = scope, key, records[key]
    assert len(by_text) == 208
    at('#vFaststackBuilder > summary').click()
    at('#vProfileOrder > summary').click()
    expect(shape).to_have_value('thcs')
    expect(order).to_have_value('thcs')
    expect(form).to_have_value('http')
    rendered = builder.evaluate("""el=>{
      const group=el.querySelector('#vOrderShape'),order=el.querySelector('#vOrderList');
      const form=el.querySelector('#vOrderForm'),rows=[];
      function select(menu,value){
        menu.value=value;
        menu.dispatchEvent(new Event('change'));
      }
      for(const shape of Array.from(group.options,o=>o.value)){
        select(group,shape);
        for(const id of Array.from(order.options,o=>o.value)){
          select(order,id);
          for(const mode of Array.from(form.options,o=>o.value)){
            select(form,mode);
            rows.push([shape,id,mode,el.querySelector('#vOrderPreview').textContent,el.scrollWidth<=el.clientWidth+1]);
          }
        }
      }
      return rows;
    }""")
    assert len(rendered) == 208 and {r[3] for r in rendered} == set(by_text)
    for family, name, mode, text, fits in rendered:
        scope, key, _ = by_text[text]
        assert fits and sorted(family) == sorted(name), (width, name, mode)
        assert key == (mode if scope == 'fpside' else name + '-' + mode), (name, mode, key)
    print(width, 'passed', len(rendered), 'profile previews', flush=True)

    def paste(text, accepted, recorded=True):
        if recorded:
            at('#vClear').click()
        batch.fill(text)
        expect(items).to_be_empty()
        expect(at('#vScript')).to_be_empty()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        expect(batch).to_have_value(text)
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vBack')).to_have_text('Model only' if accepted else 'Blocked')
        expect(items).to_contain_text('The model predicts possible acceptance.' if accepted else 'The model predicts a rejection.')
        scope, _, _ = by_text[text]
        if not accepted:
            expect(items).to_contain_text('SSL_CONTEXT' if scope == 'fpside' else 'TLS_TRANSPORT_CONTEXT')
            expect(at('#vState')).to_have_text('Change blocked')
        if not recorded:
            expect(items).to_contain_text('MCPD result unknown')
            expect(items).not_to_contain_text('Recorded MCPD result')
            expect(path).to_have_count(0)
            expect(compare).to_have_count(0)
            expect(at('#vState')).to_have_text('Change blocked')
        elif accepted:
            expect(items).to_contain_text('Both lab VEs accepted these commands')
            expect(path).to_have_count(1)
            expect(compare).to_have_count(0)
            expect(path).to_contain_text('No live traffic')
        else:
            expect(items).to_contain_text('Both lab VEs rejected these commands')
            expect(path).to_have_count(0)
            expect(compare).to_have_count(1)
        assert items.evaluate('el=>el.scrollWidth<=el.clientWidth+1')

    bad, good = 0, 0
    for text, (scope, key, outcome) in by_text.items():
        assert outcome in ('MCPD_REJECTED', 'ACCEPTED')
        if outcome == 'ACCEPTED':
            paste(text, True)
            config.click()
            good += 1
            continue
        paste(text, False)
        alt = compare.locator('details')
        alt.locator('summary').click()
        fixed = alt.locator('pre').nth(1).text_content()
        assert fixed != text and by_text[fixed][2] == 'ACCEPTED', (scope, key)
        assert text.split(' profiles add ')[0] == fixed.split(' profiles add ')[0]
        assert [k for k in text.split() if k.startswith('/Common/')] == [
            k for k in fixed.split() if k.startswith('/Common/')], key
        compare.get_by_role('button', name='Check alternative offline').click()
        expect(compare).to_contain_text('Its separate rollback restored the synthetic baseline.')
        expect(batch).to_have_value(text)
        expect(at('#vBack')).to_have_text('Blocked')
        config.click()
        # Manual correction within an existing session can recover locally.
        # It cannot inherit the earlier binding or present an appliance path.
        prior = inverse.input_value()
        paste(fixed, True, recorded=False)
        expect(inverse).to_have_value(prior)
        config.click()
        bad += 1
    assert (good, bad) == (126, 82)

    # Switch from the manually edited draft via the picker. Cancellation
    # keeps the original proposal and rollback. Explicit acceptance checks it.
    shape.select_option('thcs')
    order.select_option('thcs')
    form.select_option('http')
    prior, undo = batch.input_value(), inverse.input_value()
    replace_draft(page, generate, False)
    expect(batch).to_have_value(prior)
    expect(inverse).to_have_value(undo)
    replace_draft(page, generate, True)
    expect(items).to_contain_text('Both lab VEs rejected these commands')
    expect(at('#vBack')).to_have_text('Blocked')
    config.click()
    form.select_option('all')
    replace_draft(page, generate, True)
    expect(items).to_contain_text('Both lab VEs accepted these commands')
    expect(path).to_have_count(1)
    expect(at('#vBack')).to_have_text('Model only')
    assert not errors, errors
    page.close()
    print(width, 'passed', good, 'accepted and', bad, 'refused drafts and independent edited rollback checks', flush=True)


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
