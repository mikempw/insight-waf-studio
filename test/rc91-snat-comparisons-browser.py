"""Renamed SNAT service alternatives keep the original MCPD refusal in the editor."""
import hashlib
import json
import os
from http.server import ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

TEST = Path(__file__).resolve().parent
Assets = run_path(str(TEST / 'rc88-generator-browser.py'))['Assets']


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def observed(part, rows):
    record = json.loads((TEST / f'rc91-ve-matrix-{part}.json').read_bytes())
    assert record['validationOnly'] and record['unchanged']
    assert not any(record[k] for k in ('deploymentEnabled', 'rollbackVerified', 'serviceRecoveryVerified'))
    assert [p['modules'] for p in record['profiles']] == ['asm,ltm', 'apm,ltm']
    hashes = [digest(row['text']) for row in rows]
    assert digest(json.dumps(hashes, separators=(',', ':'))) == record['inputs']
    for row, left, right in zip(rows, *record['reports'], strict=True):
        assert left == right, row['id']
        yield row, left


def exercise(browser, origin, width):
    origin = origin.rstrip('/')
    page = browser.new_page(viewport={'width': width, 'height': 880}, service_workers='block')
    page.set_default_timeout(12000)
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.on('download', lambda _: errors.append('Unexpected download'))

    def local_only(route):
        if route.request.method == 'GET' and route.request.url.startswith(origin+'/'):
            return route.continue_()
        errors.append('Unexpected network request')
        route.abort()

    page.route('**/*', local_only)
    page.goto(origin+'/')
    at = page.locator
    if not at('#verifyDialog').is_visible():
        at('#openVerify').click()
    at('#vFormat').select_option('merge')
    profile = 'asm,ltm' if width == 320 else 'apm,ltm'
    at('#vLabBaseline > summary').click()
    at('#vLabProfile').select_option(profile)
    at('#vUseLab').click()

    # Exercise all 54 pairs from assets shipped with this app. Only the five
    # representative cases below need an interactive editor and a worker.
    catalogs, matches = page.evaluate("""async profile => {
        const {modeledBaseline}=await import('./merge-generator.mjs');
        const {serviceComparison}=await import('./rc91-service-comparison.mjs');
        const base=modeledBaseline(profile);
        const novel=(await import('./rc91-novel-examples.mjs')).novelExamples();
        const holdout=(await import('./rc91-holdout-examples.mjs')).holdoutExamples();
        const repairs=(await import('./rc91-repairs-examples.mjs')).repairsExamples();
        const matches={};
        for(const {id,text} of [...novel,...holdout]){
            const match=await serviceComparison(base,text,profile);
            if(match)matches[id]=match;
        }
        return [{novel,holdout,repairs},matches];
    }""", profile)
    originals = {}
    for part in ('novel', 'holdout'):
        for row, outcome in observed(part, catalogs[part]):
            if outcome[1] == 'MCPD_REJECTED':
                originals[row['id']] = (row['text'], outcome[2])
    assert len(originals) == 54 and originals.keys() == matches.keys()
    for row, outcome in observed('repairs', catalogs['repairs']):
        assert outcome == [0, 'ACCEPTED']
        match = matches[row['id'].removesuffix('-repair')]
        assert match['text'] == row['text'] and match['sha256'] == digest(row['text'])
        assert match['advice'] and match['strict'] in ('PASS', 'REVIEW')
        for flag in ('eligible', 'rollbackVerified', 'deploymentEnabled'):
            assert match[flag] is False
    assert len(catalogs['repairs']) == 54

    editor, items = at('#vMerge'), at('#vItems')
    compare = items.get_by_text('Compare a lab alternative', exact=True)
    check = items.get_by_role('button', name='Check alternative offline', exact=True)

    def blocked(text, code):
        expect(editor).to_have_value(text)
        expect(at('#vLabProfile')).to_have_value(profile)
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vTx')).to_have_text('FAIL')
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vScript')).to_be_empty()
        expect(items).to_contain_text('Rejected by MCPD ('+code+')')
        for control in ('#vSaveUndo', '#vDownloadConf', '#vSend'):
            expect(at(control)).to_be_disabled()

    for key in ('http-novel-missing', 'tcp-holdout-no-pool', 'https-novel-empty',
                'combined-novel-domain', 'combined-holdout-unknown-domain'):
        text, code = originals[key]
        pair = matches[key]
        review = key.startswith('combined-')
        assert pair['strict'] == ('REVIEW' if review else 'PASS')
        editor.fill(text)
        expect(items).to_be_empty()
        at('#vRun').click()
        expect(at('#vReview')).to_be_visible()
        blocked(text, code)
        expect(compare).to_have_count(1)
        compare.click()
        details = items.locator('details').filter(has=page.get_by_role('button', name='Check alternative offline'))
        assert details.locator('pre').text_content() == pair['text']
        expect(items).to_contain_text(pair['advice'])
        result = details.locator('p')
        if key == 'http-novel-missing':
            editor.evaluate("e=>e.value+=' '")
            check.click()
            expect(result).to_contain_text('The review changed')
            expect(result).not_to_contain_text('Alternative only')
            editor.evaluate('e=>e.value=e.value.slice(0,-1)')
        check.click()
        expect(result).to_contain_text('Alternative only · Accepted by the lab VE')
        expect(result).to_contain_text('with '+profile.upper())
        expect(result).to_contain_text('No live check or deployment approval.')
        expect(result).to_contain_text('Rollback still needs verification.' if review else
                                       'The inverse restored the modeled baseline.')
        expect(result).to_contain_text('The original proposal is unchanged.')
        assert details.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
        blocked(text, code)
        at('[data-v=vConfig]').click()

    editor.fill(text+' ')
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    expect(items).to_contain_text('Appliance outcome unknown')
    expect(items).not_to_contain_text('Rejected by MCPD')
    expect(compare).to_have_count(0)
    expect(check).to_have_count(0)
    expect(at('#vSend')).to_be_disabled()
    assert not errors, errors
    page.close()
    print(width, profile, '54 exact SNAT pairs, five offline comparisons and stale draft passed', flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for width in (320, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}', width)
            browser.close()
        finally:
            server.shutdown()
