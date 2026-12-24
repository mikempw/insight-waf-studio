"""Exercise the qualification recovery guides with bundled assets and no network."""
import os
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

public = Path(__file__).resolve().parents[1] / 'public'
origin = 'https://studio.invalid/'
bootstrap = """
import {verification} from './verification.mjs';
verification({$:id=>document.getElementById(id),work:{state:()=>({})}});
document.getElementById('openVerify').click();
"""


def exercise(browser, width):
    page = browser.new_page(viewport={'width': width, 'height': 880}, service_workers='block')
    page.set_default_timeout(5000)
    errors = []

    def route(request):
        url = request.request.url
        if request.request.method == 'GET' and url.startswith(origin):
            asset = url[len(origin):]
            if not asset:
                html = (public / 'index.html').read_text(encoding='utf8')
                return request.fulfill(content_type='text/html', body=html.replace('/app.mjs', '/fixture.mjs'))
            if asset == 'fixture.mjs':
                return request.fulfill(content_type='text/javascript', body=bootstrap)
            if '/' not in asset and asset.endswith(('.css', '.js', '.mjs')) and (public / asset).is_file():
                return request.fulfill(content_type='text/css' if asset.endswith('.css') else 'text/javascript',
                                       body=(public / asset).read_bytes())
        errors.append(url)
        return request.abort()

    page.on('pageerror', lambda e: errors.append(str(e)))
    page.route('**/*', route)
    page.goto(origin)
    page.locator('#vBatch').fill('local draft')
    page.locator('[data-v=vQualification]').click()
    panel = page.locator('#vQualification')
    action = panel.get_by_label('Review action')
    count = panel.locator(':scope > [role=status]')
    snapshot = """async () => JSON.stringify((await import('/qualification-data.mjs')).default.rows
        .filter(r=>['visibility','credentials','platform'].includes(r.reviewAction)))"""
    before = page.evaluate(snapshot)
    seen = set()
    templates = 0
    for label, total in [('Check object visibility', 17), ('Test credentials separately', 2)]:
        action.select_option(label)
        expect(count).to_have_text(f'{total} of {total} cases shown')
        cases = panel.locator('details:has(> details > label > select)')
        expect(cases).to_have_count(total)
        for case in cases.all():
            heading = case.locator(':scope > summary')
            expect(heading).to_contain_text('ACCEPTED / REVIEW')
            heading.click()
            reference = case.get_by_text('Historical case ', exact=False).inner_text()
            assert reference not in seen, reference
            seen.add(reference)
            compare = case.get_by_role('button',name='Compare module sets offline')
            if 'temporary LDAP value' in case.text_content():
                expect(compare).to_have_count(0)
            else:
                compare.click()
                expect(case).to_contain_text('Both baselines are synthetic.')
                expect(heading).to_contain_text('ACCEPTED / REVIEW')
            guide = case.locator('details').filter(has_text='Plan recovery from the original configuration')
            guide.locator('summary').click()
            expect(guide).to_contain_text('Review required')
            expect(guide.locator('input, textarea, button, a')).to_have_count(0)
            picker = guide.get_by_label('Original object state')
            expect(picker).to_have_value('Readback missing or incomplete')
            reminder = guide.get_by_role('status')
            expect(reminder).to_contain_text('cannot prove absence')
            checks = guide.locator('ol')
            expect(checks).to_be_hidden()
            if 'temporary LDAP value' in guide.text_content():
                templates += 1
                expect(guide).to_contain_text('Never paste secrets')
                expect(checks).to_contain_text('allowed bind and a denied bind')
                expect(checks).to_contain_text('revoke the disposable secret')
            for branch, message, visible in [
                ('Confirmed absent', 'remove only new objects', True),
                ('Already exists', 'Do not delete an existing object', True),
                ('Baseline changed', 'Discard the stale plan', False),
                ('Readback missing or incomplete', 'cannot prove absence', False),
            ]:
                picker.select_option(branch)
                expect(reminder).to_contain_text(message)
                if visible:
                    expect(checks).to_be_visible()
                    if 'temporary LDAP value' in guide.text_content():
                        expect(guide).to_contain_text('Synthetic LDAP rehearsal')
                        expect(guide).to_contain_text('Review remains open')
                else:
                    expect(checks).to_be_hidden()
                assert guide.evaluate('g=>g.scrollWidth<=g.clientWidth+1'), (reference, width, branch)
            expect(case).to_contain_text('Offline rollback unverified')
            heading.click()
        panel.get_by_label('Outcome').select_option('Verified rollback')
        expect(count).to_have_text('0 of 0 cases shown · No matching records in this platform scope. Clear the filters or change the platform. An empty search gives no appliance verdict.')
        panel.get_by_label('Outcome').select_option('All cases')
    assert len(seen) == 19 and templates == 3, (len(seen), templates)
    action.select_option('Check settings recovery')
    expect(count).to_have_text('7 of 7 cases shown')
    settings = panel.locator('details').filter(has=page.get_by_role('button', name='Replay setting offline', include_hidden=True))
    expect(settings).to_have_count(7)
    totals = {'conditional': 0, 'unchanged': 0, 'first': 0}
    for case in settings.all():
        heading = case.locator(':scope > summary')
        heading.click()
        button = case.get_by_role('button', name='Replay setting offline')
        button.click()
        result = case.get_by_role('status')
        expect(result).to_contain_text('Original remains under review.')
        expect(result).to_contain_text('Synthetic replay only. No device was contacted.')
        if 'Already enabled in the recorded lab' in case.text_content():
            expect(result).to_contain_text('Omit this step')
            totals['unchanged'] += 1
        elif 'sys provision sslo { level nominal }' in case.text_content():
            expect(result).to_contain_text('First use of SSLO remains blocked')
            totals['first'] += 1
        else:
            expect(result).to_contain_text('Generated and supplied undo both restored')
            totals['conditional'] += 1
        expect(heading).to_contain_text('ACCEPTED / REVIEW')
        expect(case).to_contain_text('Offline rollback unverified')
        expect(button).to_be_enabled()
        assert result.evaluate('e=>e.scrollWidth<=e.clientWidth+1'), width
        heading.click()
    assert totals == {'conditional': 4, 'unchanged': 2, 'first': 1}, totals
    panel.get_by_label('Outcome').select_option('Verified rollback')
    expect(count).to_have_text('0 of 0 cases shown · No matching records in this platform scope. Clear the filters or change the platform. An empty search gives no appliance verdict.')
    assert page.evaluate(snapshot) == before
    page.locator('[data-v=vConfig]').click()
    expect(page.locator('#vBatch')).to_have_value('local draft')
    assert not errors, errors
    page.close()
    print(f'Qualification at {width}px passed 19 guides, 76 recovery choices and 7 platform replays')


with sync_playwright() as pw:
    chrome = pw.chromium.launch(executable_path=os.environ['BROWSER'])
    exercise(chrome, 1280)
    exercise(chrome, 360)
    chrome.close()
