"""Custom SNAT merges stay local and never inherit the example's receipt."""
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
    builder = at('#vSnatBuilder')
    custom, group, choice = at('#vSnatCustom'), at('#vSnatGroup'), at('#vSnatCase')
    preview, generate = at('#vSnatPreview'), at('#vSnatGenerate')
    config, editor, items = at('[data-v=vConfig]'), at('#vMerge'), at('#vItems')
    error = at('#vSnatError')

    def field(key):
        return at('#vSnat' + key)

    def pending():
        expect(items).to_be_empty()
        expect(at('#vSaveUndo')).to_be_disabled()
        expect(at('#vDownloadConf')).to_be_disabled()
        expect(at('#vPendingMerge')).to_be_visible()
        expect(at('#vSend')).to_be_disabled()
        expect(at('#vFlow')).to_have_count(0)

    def apply_custom():
        pending()
        text = preview.text_content()
        assert text
        replace_draft(page, generate, True)
        expect(at('#vReview')).to_be_visible()
        expect(editor).to_have_value(text)
        expect(at('#vSend')).to_be_disabled()
        expect(items).to_contain_text('model prediction only')
        expect(items).not_to_contain_text('Accepted by the lab VE')
        expect(items).not_to_contain_text('Rejected by MCPD')
        expect(items.get_by_text('Compare a lab alternative', exact=True)).to_have_count(0)

    at('#vFormat').select_option('merge')
    at('#vSnatBuilder > summary').click()
    at('#vSnatProfile').select_option('asm,ltm' if width == 1280 else 'apm,ltm')
    expect(custom).not_to_be_checked()
    expect(at('#vSnatFields')).to_be_hidden()
    choice.select_option('http-named-pair')
    original = preview.text_content()
    generate.click()
    expect(items).to_contain_text('Accepted by the lab VE')
    config.click()
    custom.check()
    pending()
    expect(builder).to_contain_text('do not inherit recorded VE results')
    expect(at('#vSnatFields')).to_be_visible()
    assert builder.evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width
    # Only the object prefix changes by default, including cross-module
    # references. The custom bytes must stay outside the fixed lookup.
    assert builder.evaluate("""async el=>{
        const {snatForText,snatDraft}=await import('./rc91-snat-builder.mjs');
        const group=el.querySelector('#vSnatGroup'), choice=el.querySelector('#vSnatCase');
        const {snatAlternative}=await import('./rc91-snat-alternatives.mjs');
        const toggle=el.querySelector('#vSnatAlternative'), source=el.querySelector('#vSnatPreview');
        let count=0,alternatives=0;
        for(const scope of group.options){
            group.value=scope.value;
            group.dispatchEvent(new Event('change'));
            for(const option of choice.options){
                choice.value=option.value;
                choice.dispatchEvent(new Event('change'));
                const preview=el.querySelector('#vSnatPreview').textContent;
                const {text}=snatDraft(choice.value,el.querySelector('#vSnatProfile').value);
                if(preview!==text.replaceAll('/Common/snat91_','/Common/shop_')||snatForText(preview))
                    throw Error('Unexpected customized preview for '+choice.value);
                const fix=snatAlternative(text);
                if(Boolean(fix)!==Boolean(toggle.getClientRects().length))
                    throw Error('Missing or spurious advice for '+choice.value);
                if(fix){
                    if(!el.querySelector('#vSnatAdvice').textContent.includes(fix.advice))
                        throw Error('Unexpected advice for '+choice.value);
                    toggle.click();
                    if(source.textContent!==fix.text.replaceAll('/Common/snat91_','/Common/shop_'))
                        throw Error('Unexpected alternative for '+choice.value);
                    toggle.click();
                    if(source.textContent!==preview)throw Error('Original preview changed');
                    alternatives++;
                }
                count++;
            }
        }
        return [count,alternatives];
    }""") == [148, 48]
    group.select_option('https')
    choice.select_option('https-named-pair')
    expect(field('Port')).to_have_value('443')
    group.select_option('http')
    expect(field('Port')).to_have_value('80')
    for key, invalid in {
        'Prefix': ['', '_x', '1app', 'app-name', 'app }', 'foo/bar', 'x' * 41, 'snat91'],
        'First': ['192.0.2.82', '192.0.2.25', '198.51.100.100', '192.0.2.0/24', '010.2.3.4'],
        'Second': ['0.0.0.0', '127.1.2.3', '224.0.0.1', '255.255.255.255', '10.1.1.256'],
        'Vip': ['::1', '10.3.4', '1.2.3.4%0', '1.2.3.4 }'],
        'Port': ['00', '065', '65536', '0', '443 {'],
        'BackendPort': ['-1', '80.0', '1e2', ' 80', '80 ']
    }.items():
        entry = field(key)
        good = entry.input_value()
        for bad in invalid:
            entry.fill(bad)
            expect(generate).to_be_disabled()
            expect(error).not_to_be_empty()
            expect(preview).to_be_empty()
            assert at('#vSnatFields [aria-invalid=true]').count() == 1
        entry.fill(good)
        expect(generate).to_be_enabled()
        expect(error).to_be_empty()
    assert builder.evaluate('e=>e.scrollWidth<=e.clientWidth+1')
    # Swap A and B. Each member should still match its node, even at port limits.
    for key, value in [('Prefix', 'Web_31'), ('First', '192.0.2.82'), ('Second', '192.0.2.81'),
                       ('Vip', '203.0.113.156'), ('Port', '65535'), ('BackendPort', '1')]:
        field(key).fill(value)
    assert '/Common/snat91_' not in preview.text_content()
    assert '/Common/Web_31_client { address 192.0.2.25 }' in preview.text_content()
    assert '/Common/Web_31_a:1 { address 192.0.2.82 }' in preview.text_content()
    assert '/Common/Web_31_b:1 { address 192.0.2.81 }' in preview.text_content()
    assert 'destination /Common/203.0.113.156:65535 ' in preview.text_content()
    replace_draft(page, generate, False)
    pending()
    expect(editor).to_have_value(original)
    at('#vRun').click()
    expect(at('#vReview')).to_be_hidden()
    apply_custom()
    at('#vFlow > summary').click()
    expect(at('#vFlowDestination')).to_have_value('203.0.113.156')
    expect(at('#vFlowPort')).to_have_value('65535')
    at('#vFlowRun').click()
    expect(at('#vFlowAfter')).to_contain_text('/Common/Web_31_service')
    expect(at('#vFlowAfter .flowSnat')).to_contain_text('Configured addresses · 2')
    expect(at('#vFlowAfter .flowSnat')).to_contain_text('Live translation and return-path reachability are unknown.')
    config.click()
    field('Vip').fill('203.0.113.157')
    pending()
    group.select_option('combined')
    expect(field('Port')).to_have_value('65535')
    expect(choice).to_have_value('combined-pool')
    text = preview.text_content()
    for suffix in ('guard', 'ap', 'access', 'enforce', 'pool', 'egress', 'service'):
        assert '/Common/Web_31_' + suffix + ' ' in text
    assert 'snat91_' not in text
    apply_custom()
    config.click()
    choice.select_option('combined-missing')
    apply_custom()
    expect(at('#vSaveUndo')).to_be_disabled()
    expect(at('#vDownloadConf')).to_be_disabled()
    config.click()
    alternative = field('Alternative')
    rejected = editor.input_value()
    expect(field('Advice')).to_contain_text('Reference the declared translation pool')
    expect(field('Advice')).to_contain_text('template guidance only')
    alternative.click()
    pending()
    expect(generate).to_have_text('Verify custom alternative offline')
    expect(preview).to_be_visible()
    assert preview.text_content() == text
    expect(editor).to_have_value(rejected)
    expect(choice).to_have_value('combined-missing')
    assert builder.evaluate('e=>e.scrollWidth<=e.clientWidth+1')
    replace_draft(page, generate, False)
    pending()
    expect(editor).to_have_value(rejected)
    alternative.click()
    assert preview.text_content() == rejected
    alternative.click()
    apply_custom()
    expect(editor).to_have_value(text)
    config.click()
    # The faulty template has no pool. Adding one introduces a new collision.
    group.select_option('http')
    choice.select_option('http-no-pool')
    field('First').fill('192.0.2.25')
    expect(generate).to_be_enabled()
    alternative.click()
    pending()
    expect(error).to_contain_text('outside the translation pool')
    expect(field('First')).to_have_attribute('aria-invalid', 'true')
    expect(generate).to_be_disabled()
    expect(preview).to_be_empty()
    expect(editor).to_have_value(text)
    alternative.click()
    expect(generate).to_be_enabled()
    expect(preview).to_contain_text('source-address-translation { type snat }')
    alternative.click()
    field('First').fill('192.0.2.82')
    expect(generate).to_be_enabled()
    expect(preview).to_contain_text('type snat pool /Common/Web_31_egress')
    choice.select_option('http-named-negative')
    expect(generate).to_have_text('Verify custom SNAT offline')
    expect(field('Advice')).to_contain_text('unsigned timeout')
    alternative.click()
    expect(preview).to_contain_text('tcp-idle-timeout 300')
    expect(preview).to_contain_text('/Common/Web_31_client')
    choice.select_option('http-pool')
    expect(alternative).to_be_hidden()
    field('Port').fill('8181')
    apply_custom()
    config.click()
    editor.fill(editor.input_value().replace('203.0.113.157', '203.0.113.158'))
    expect(items).to_be_empty()
    at('#vRun').click()
    expect(at('#vReview')).to_be_visible()
    at('#vFlow > summary').click()
    expect(at('#vFlowDestination')).to_have_value('198.51.100.91')
    expect(at('#vFlowPort')).to_have_value('443')
    config.click()
    custom.uncheck()
    pending()
    choice.select_option('http-named-pair')
    assert preview.text_content() == original
    replace_draft(page, generate, True)
    expect(items).to_contain_text('Accepted by the lab VE')
    assert not errors, errors
    page.close()
    print(width, 'passed custom SNAT input, preview, evidence and trace boundaries', flush=True)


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
