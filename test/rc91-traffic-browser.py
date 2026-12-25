"""Read the historical TMM records through the bundled Qualification dialog."""
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
import re
from runpy import run_path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

Assets = run_path(str(Path(__file__).with_name('rc88-generator-browser.py')))['Assets']


def exercise(browser, origin, width):
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(7000)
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
    draft = 'create ltm node /Common/draft address 192.0.2.81'
    at('#vBatch').fill(draft)
    at('[data-v=vQualification]').click()
    counts = at('#vQualification > p[role=status]')
    expect(counts).to_contain_text('25 of 1410 cases shown')
    panel = at('#vTraffic')
    header = at('#vTraffic > summary')
    expect(header).to_contain_text('Recorded TMM traffic')
    expect(header).to_contain_text('31 lab records')
    header.press('Enter')
    expect(panel.locator('p').first).to_be_visible()
    expect(panel).to_contain_text('MCPD checks configuration')
    expect(panel).to_contain_text('cannot verify your draft')
    expect(panel).to_contain_text('1 interruption and 1 quarantine')
    expect(panel.locator('button, a, input, select, textarea')).to_have_count(0)
    groups = panel.locator('details[data-traffic-source]')
    expect(groups).to_have_count(12)
    for group in groups.all():
        group.locator('summary').press('Enter')
        source = group.get_attribute('data-traffic-source')
        expect(group.locator('small')).to_be_visible()
        expect(group.locator('small')).to_contain_text(source)
        assert group.evaluate('el=>el.scrollWidth <= el.clientWidth + 1'), (source, width)
    expect(panel).to_contain_text('5 of 32 requests failed')
    expect(panel).to_contain_text('ended in quarantine')
    expect(panel).to_contain_text('IPv6 recovery failed')
    expect(panel).to_contain_text('did not check certificate trust')
    expect(panel).to_contain_text('ASM blocked QATEST')
    http = panel.locator('[data-traffic-source="test/rc29-traffic.json"]')
    expect(http).to_contain_text('one HTTP fixture by command hash')
    expect(http).to_contain_text('16-command batch')
    expect(http).to_contain_text('accepted the same 8 creation commands')
    expect(http).to_contain_text('rejected the separate 16-command batch')
    expect(http).to_contain_text('01070061:3')
    expect(http).to_contain_text('validation only')
    expect(http).to_contain_text('sent no HTTP requests')
    expect(http).to_contain_text('test/rc91-ve-http.json')
    expect(panel).to_contain_text('Build absent from this file')
    expect(panel).to_contain_text('TMOS 17.5.1.6 build 0.0.25')
    assert panel.evaluate('el=>el.scrollWidth <= el.clientWidth + 1')
    # Configuration filters and traffic measurements are independent.
    before = panel.inner_text()
    at('#vQualification').get_by_role('combobox', name='Outcome').select_option('MCPD rejection')
    expect(counts).to_contain_text('25 of 259 cases shown')
    assert panel.inner_text() == before
    expect(at('#vSend')).to_be_disabled()
    expect(at('#vSaveUndo')).to_be_disabled()
    at('[data-v=vConfig]').click()
    expect(at('#vBatch')).to_have_value(draft)
    assert page.evaluate('window.downloads') == []
    assert not errors, errors
    page.close()
    print('Read-only traffic records and independent configuration filters passed at', width, flush=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (375, 1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', size)
            browser.close()
        finally:
            server.shutdown()
