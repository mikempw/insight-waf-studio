"""Check the seven setting draft panels offline in Chromium, including real WASM workers."""
import os
from pathlib import Path
from playwright.sync_api import expect, sync_playwright


PUBLIC = Path(__file__).resolve().parents[1] / 'public'
ORIGIN = 'http://127.0.0.1:42002/'
BOOT = """
import data from './qualification-data.mjs';
import {settingsPanel,settingsRows} from './rc88-settings-draft.mjs';
const rows=data.rows.filter(r=>r.reviewAction==='platform');
window.examples=rows.map(row=>{
 const item=settingsRows.find(s=>s.id===row.sources[0][1]);
 document.body.append(settingsPanel(row));
 return {kind:item.kind, prior:item.prior, base:row.platformExample.base, change:item.change};
});
"""


def exercise(browser, width):
    page = browser.new_page(viewport={'width': width, 'height': 840}, service_workers='block')
    page.set_default_timeout(6000)
    errors, workers = [], []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('worker', lambda w: workers.append(w.url))

    def route_asset(route):
        req = route.request
        name = req.url.removeprefix(ORIGIN)
        path = PUBLIC / name
        if req.method != 'GET' or not req.url.startswith(ORIGIN):
            errors.append(req.url)
            return route.abort()
        if not name:
            return route.fulfill(content_type='text/html', headers={
                'Content-Security-Policy': "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'"
            }, body='<meta charset="utf-8"><link rel="stylesheet" href="studio.css"><script type="module" src="fixture.mjs"></script>')
        if name == 'fixture.mjs':
            return route.fulfill(content_type='text/javascript', body=BOOT)
        if name == path.name and path.suffix in ('.css', '.js', '.mjs') and path.is_file() and not path.is_symlink():
            return route.fulfill(content_type='text/css' if path.suffix == '.css' else 'text/javascript', body=path.read_bytes())
        errors.append(req.url)
        return route.abort()

    page.route('**/*', route_asset)
    page.goto(ORIGIN)
    panels = page.locator('body > details')
    expect(panels).to_have_count(7)
    for i, example in enumerate(page.evaluate('window.examples')):
        panel = panels.nth(i)
        panel.locator('summary').click()
        if not example['prior']:
            expect(panel).to_contain_text('interrupted availability')
            expect(panel.locator('button')).to_have_count(0)
            continue
        field, button, result = panel.locator('textarea'), panel.locator('button'), panel.locator('[aria-live]')
        expect(field).to_have_value('')
        field.fill(example['base'])
        button.click()
        expect(result).to_contain_text('Change blocked')
        field.fill(example['base'] + example['prior'])
        expect(result).to_be_empty()
        button.click()
        if example['kind'] == 'sslo':
            expect(result).to_contain_text('Omit this setting')
            expect(result.locator('pre')).to_have_count(0)
        else:
            expect(result).to_contain_text('Modeled setting restored')
            expect(result.locator('pre')).to_have_count(2)
            expect(result.locator('pre').first).to_have_text(example['change'])
            if example['kind'] == 'ntp':
                panel.locator('input').fill('new.lab.invalid')
                expect(result).to_be_empty()
                button.click()
                expect(result.locator('pre').first).to_contain_text('new.lab.invalid')
                panel.locator('input').fill('time.example.invalid')
            field.fill(example['base'] + example['change'])
            button.click()
            expect(result).to_contain_text('Omit this setting')
            expect(result.locator('pre')).to_have_count(0)
        field.fill('')
        expect(result).to_be_empty()
        panel.locator('summary').click()
    assert len(workers) == 16 and all(url == ORIGIN + 'offline-worker.js' for url in workers), workers
    assert not errors, errors
    page.close()
    print(f'{width}px passed seven settings panels, conditional undo, omissions and stale edits')


if __name__ == '__main__':
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
        for width in (1280, 375):
            exercise(browser, width)
        browser.close()
