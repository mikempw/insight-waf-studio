"""Exercise recovery instructions in Qualification. Never open a real journal."""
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
    page = browser.new_page(viewport={'width': width, 'height': 850}, service_workers='block')
    page.set_default_timeout(5000)
    errors = []

    def route(r):
        if r.request.method == 'GET' and r.request.url.startswith(origin):
            asset = r.request.url[len(origin):]
            if not asset:
                html = (public / 'index.html').read_text(encoding='utf8')
                return r.fulfill(content_type='text/html', body=html.replace('/app.mjs', '/fixture.mjs'))
            if asset == 'fixture.mjs':
                return r.fulfill(content_type='text/javascript', body=bootstrap)
            if '/' not in asset and asset.endswith(('.js', '.mjs', '.css')) and (public / asset).is_file():
                return r.fulfill(content_type='text/css' if asset.endswith('.css') else 'text/javascript',
                                 body=(public / asset).read_bytes())
        errors.append(r.request.url)
        return r.abort()

    page.route('**/*', route)
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.goto(origin)
    page.locator('#vBatch').fill('local draft')
    page.locator('[data-v=vQualification]').click()
    panel = page.locator('#vQualification')
    count = panel.locator(':scope > [role=status]')
    panel.get_by_role('button', name='Show VE reviews').click()
    initial = count.inner_text()
    holds = panel.get_by_role('button', name='Review sandbox holds')
    holds.click()
    incident = panel.get_by_role('region', name='Sandbox incident review')
    expect(holds).to_have_attribute('aria-expanded', 'true')
    expect(incident).to_contain_text('Recorded in RC.88')
    expect(incident).to_contain_text('Current status unknown')
    expect(incident).to_contain_text('Studio verified four encrypted file copies')
    expect(incident).to_contain_text('One Studio operator can run the sandbox checks')
    expect(incident).to_contain_text('MCPD accepted all 18')
    expect(incident).to_contain_text('No transaction was committed')
    expect(incident).to_contain_text('55 object families and four settings')
    expect(incident).to_contain_text('Step 3 still needs a licensed restore')
    expect(incident).to_contain_text('both encrypted disk images')
    expect(incident).not_to_contain_text('Require independent approval')
    expect(incident.locator('code')).to_have_text([
        'node scripts/rc88-requalify.mjs check', 'node scripts/rc88-incidents.mjs check',
        'node scripts/rc88-requalify.mjs drill'
    ])
    expect(incident.locator('input,button,a,textarea,form,select')).to_have_count(0)
    steps = incident.locator('details')
    expect(steps).to_have_count(7)
    expect(incident.locator('details[open]')).to_have_count(1)
    checks = [
        ('Preserve both unresolved records', 'preserves the history and both holds'),
        ('Capture a fresh baseline for both VEs', 'investigate any drift'),
        ('Protect and test both device backups', 'journal backup alone cannot restore a device'),
        ('Run a controlled sandbox change', 'Use the enrolled Studio operator'),
        ('Verify rollback with real MCPD', 'verify-merge cannot prove rollback'),
        ('Match configuration and service to the baseline', 'Repeat the original traffic and service tests'),
        ('Confirm sandbox eligibility', 'cannot authorize production deployment')
    ]
    for i, (title, requirement) in enumerate(checks):
        step = steps.nth(i)
        summary = step.locator('summary')
        expect(summary).to_have_text(f'{i+1}. {title}')
        if i:
            expect(step.locator('p')).to_be_hidden()
            summary.press('Enter')
        expect(step.locator('p')).to_be_visible()
        expect(step.locator('p')).to_contain_text(requirement)
        expect(count).to_have_text(initial)
        assert incident.evaluate('g=>g.scrollWidth<=g.clientWidth+1')
    expect(incident.locator('details[open]')).to_have_count(7)
    expect(incident).to_contain_text('Current status unknown')
    holds.click()
    expect(incident).to_be_hidden()
    toggle = panel.get_by_role('button', name='Journal recovery')
    expect(toggle).to_have_attribute('aria-expanded', 'false')
    toggle.click()
    guide = panel.get_by_role('region', name='Journal recovery guide')
    expect(toggle).to_have_attribute('aria-expanded', 'true')
    mode = guide.get_by_label('View recovery instructions')
    expect(mode).to_have_value('standalone')
    expect(mode.locator('option')).to_have_text(['Standalone (default)', 'Enterprise (optional)'])
    expect(guide).to_contain_text('No separate approval host is required')
    expect(guide).to_contain_text('standard input only')
    expect(guide).to_contain_text('plaintext')
    expect(guide).to_contain_text('encryptedSha256')
    expect(guide.locator('code')).to_have_text([
        'node scripts/rc88-local-recovery.mjs drill /absolute/private/journal.sqlite',
        'node scripts/rc88-local-recovery.mjs backup /absolute/private/journal.sqlite /absolute/private/copy.enc',
        'node scripts/rc88-local-recovery.mjs restore /absolute/private/copy.enc /absolute/private/new-review.sqlite ENCRYPTED_SHA256'
    ])
    for variant in ('standalone', 'enterprise', 'standalone'):
        mode.select_option(variant)
        expect(guide).to_contain_text('cannot recover lost keys, clear existing holds or enable device writes')
        expect(guide).to_contain_text('does not change settings or check live systems')
        expect(guide.locator('input,button,a,textarea,form')).to_have_count(0)
        expect(count).to_have_text(initial)
        assert guide.evaluate('g=>g.scrollWidth<=g.clientWidth+1')
        if variant == 'enterprise':
            expect(guide.locator('code')).to_have_count(0)
            expect(guide).to_contain_text('independent administrator')
            expect(guide).to_contain_text('management lock')
        else:
            expect(guide.locator('code')).to_have_count(3)
            expect(guide).not_to_contain_text('management lock')
    toggle.click()
    expect(guide).to_be_hidden()
    page.locator('[data-v=vConfig]').click()
    expect(page.locator('#vBatch')).to_have_value('local draft')
    assert not errors, errors
    page.close()


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ['BROWSER'])
    for width in (1280, 360):
        exercise(browser, width)
    browser.close()
    print('Journal recovery instructions passed on desktop and phone')
