"""Exercise linked HTTPS dependencies against the packaged verifier in local Chrome."""
from hashlib import sha256
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
import re
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

fixtures = run_path(str(Path(__file__).with_name('rc91-matrix-browser.py')))
Assets, replace_draft = fixtures['Assets'], fixtures['replace_draft']

# Optional feature bit, reference in the all-feature service, repaired name.
LINKS = {
    'server-profile': (0, 'profiles', 'st91_guard_tls'),
    'tls-parent': (0, 'defaults-from', 'serverssl'),
    'monitor': (0, 'monitor', 'https'),
    'asm-action': (1, 'asm enable policy', 'st91_guard'),
    'ltm-policy': (1, 'policies {', 'st91_enforce'),
    'apm-policy': (2, 'access-policy', 'st91_ap'),
    'apm-profile': (2, 'profiles', 'st91_access'),
    'firewall': (4, 'fw-enforced-policy', 'st91_edge'),
    'dns-pool': (8, 'pools {', 'st91_dnspool'),
    'vlan': (16, 'vlans {', 'st91_vlan'),
}
GAP = '/Common/st91_gap'
FORWARD = 'e450132ad28b67be1ad7ab050eb7605c1a93384329f70a0d7a9e223d6f7099a6'


def exercise(browser, origin, width, profile):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(8000)
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))

    def local_assets(route):
        request = route.request
        if request.method == 'GET' and request.url.startswith(origin) and re.fullmatch(
                r'(?:[\w.-]+\.(?:m?js|css)|favicon\.ico)?', request.url[len(origin):]):
            return route.continue_()
        errors.append('Unexpected ' + request.method + ' request')
        route.abort()

    page.route('**/*', local_assets)
    page.goto(origin)
    at = page.locator
    at('#vFormat').select_option('merge')
    at('#vStackBuilder > summary').click()
    at('#vStackProfile').select_option(profile)
    recorded = page.evaluate("""async () => {
        const {default: extended} = await import('./rc91-extended-data.mjs');
        return Object.hasOwn(extended.receipts, 'links');
    }""")
    missing, link = at('#vStackMissing'), at('#vStackLink')
    preview, fix = at('#vStackPreview'), at('#vStackFix')
    generate, editor = at('#vStackGenerate'), at('#vMerge')
    config, results = at('[data-v=vConfig]'), at('#vItems')
    features = [at('#vStack'+name) for name in ('Asm', 'Apm', 'Afm', 'Dns', 'Net')]
    at('#vStackBuilder').get_by_text('Preview service configuration', exact=True).click()
    expect(preview).to_be_visible()
    expect(link).to_be_hidden()
    missing.check()
    expect(link).to_be_visible()
    expect(at('#vStackTransport')).to_be_disabled()
    # Walk all feature masks, changing one checkbox at a time.
    previous = 1
    for n in range(32):
        mask = n ^ (n >> 1)
        changed = previous ^ mask
        features[changed.bit_length()-1].set_checked(bool(changed & mask))
        previous = mask
        options = link.evaluate('s=>Array.from(s.options, o=>o.value)')
        assert options == [''] + [key for key, (bit, _, _) in LINKS.items() if not bit or bit & mask], mask
        expect(link).to_have_value('')
        expect(preview).to_contain_text('/Common/st91_missing')
    for field in features:
        field.check()
    # An explicit choice cannot survive removal of its owning feature.
    link.select_option('vlan')
    features[-1].uncheck()
    expect(link).to_have_value('')
    expect(preview).not_to_contain_text(GAP)
    features[-1].check()
    expect(at('#vStackRemedy')).to_contain_text('st91_edge')
    missing.uncheck()
    original = preview.text_content()
    assert sha256(original.encode()).hexdigest() == FORWARD

    def held(broken=False):
        expect(at('#vReview')).to_be_visible()
        expect(results).to_contain_text('Offline merge')
        if broken:
            expect(results).to_contain_text('The model predicts a rejection. Resolve the blocking findings before retrying.')
            expect(at('#vTx')).to_have_text('FAIL')
            expect(at('#vRisk')).to_have_text('BLOCK')
        expect(at('#vState')).to_have_text('Change blocked')
        expect(at('#vBack')).to_have_text('Blocked')
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vSaveUndo')).to_be_disabled()

    def no_record():
        expect(results).to_contain_text('No matching declaration in the recorded VE tests')
        expect(results).not_to_contain_text('Accepted by the lab VE')
        expect(results).not_to_contain_text('Rejected by MCPD')

    # First apply the intact example so each subsequent replacement needs confirmation.
    generate.click()
    held()
    expect(editor).to_have_value(original)
    expect(results).to_contain_text('Accepted by the lab VE')
    config.click()

    for key, (_, field, name) in LINKS.items():
        missing.check()
        link.select_option(key)
        expect(results).to_be_empty()
        broken = preview.text_content()
        path = '/Common/' + name
        assert broken.count(GAP) == 1 and broken.replace(GAP, path) == original, key
        assert field in next(line for line in broken.splitlines() if GAP in line).split(GAP)[0], key
        expect(at('#vStackRemedy')).to_contain_text('Replace '+GAP+' with '+path)
        assert at('#vStackBuilder').evaluate('el=>el.scrollWidth<=el.clientWidth+1'), (width, key)
        replace_draft(page, generate, True)
        held(broken=True)
        expect(editor).to_have_value(broken)
        expect(results).not_to_contain_text('Accepted by the lab VE')
        if recorded:
            expect(results).to_contain_text('Rejected by MCPD')
            expect(results).to_contain_text('Replace '+GAP+' with '+path)
            results.get_by_text('Compare a lab alternative', exact=True).click()
            results.get_by_role('button', name='Check alternative offline').click()
            expect(results).to_contain_text('Alternative only')
            expect(results).to_contain_text('The original proposal is unchanged.')
            expect(editor).to_have_value(broken)
            expect(at('#vSend')).to_be_disabled()
            expect(at('#vSaveUndo')).to_be_disabled()
        else:
            no_record()
        config.click()
        fix.click()
        expect(missing).not_to_be_checked()
        expect(link).to_be_hidden()
        expect(generate).to_be_focused()
        assert preview.text_content() == original
        expect(results).to_be_empty()
        expect(editor).to_have_value(broken)
        replace_draft(page, generate, False)
        expect(editor).to_have_value(broken)
        expect(results).to_be_empty()
        expect(at('#vSend')).to_be_disabled()
        replace_draft(page, generate, True)
        held()
        expect(editor).to_have_value(original)
        expect(results).to_contain_text('Accepted by the lab VE')
        expect(results).not_to_contain_text('Rejected by MCPD')
        config.click()

    # Edit the raw proposal without changing the name of any referenced object.
    edited = original.replace('192.0.2.81', '192.0.2.83')
    assert edited != original
    editor.fill(edited)
    expect(results).to_be_empty()
    expect(at('#vSaveUndo')).to_be_disabled()
    at('#vRun').click()
    held()
    no_record()
    expect(editor).to_have_value(edited)
    config.click()
    # A renamed gap must not retain the rejected receipt after a direct edit.
    missing.check()
    link.select_option('server-profile')
    replace_draft(page, generate, True)
    held(broken=True)
    if recorded:
        expect(results).to_contain_text('Rejected by MCPD')
    config.click()
    renamed = editor.input_value().replace(GAP, GAP + '2')
    editor.fill(renamed)
    expect(results).to_be_empty()
    at('#vRun').click()
    held(broken=True)
    no_record()
    config.click()
    assert not errors, errors
    page.close()
    print(width, profile, '32 feature masks and ten dependency repairs passed, links recorded =', recorded, flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for size, modules in [(375, 'apm,ltm'), (1280, 'asm,ltm')]:
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', size, modules)
            browser.close()
        finally:
            server.shutdown()
