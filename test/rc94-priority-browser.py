# Browser parity for the exact lab transaction. This fixture performs no network writes.
from playwright.sync_api import expect


def ha_check(page):
    page.locator('#openReadiness').click(timeout=6000)
    panel = page.locator('#readinessDialog [aria-label="HA service continuity"]')
    expect(panel).to_be_visible()
    expect(panel).to_contain_text('Warning · In the latest unmirrored handoff')
    expect(panel).to_contain_text('Passed · Planned handoff with connected mirrors served 120 of 120')
    expect(panel).to_contain_text('Hold · Automatic takeover with connected mirrors timed out on 6 of 120')
    expect(panel).to_contain_text('1, 10 and 32 seconds')
    expect(panel).to_contain_text('HA deployment remains unavailable')
    page.keyboard.press('Escape')
    expect(page.locator('#readinessDialog')).not_to_be_visible()


def priority_check(page):
    ha_check(page)
    base = b"""ltm node /Common/qa_backend_a { address 198.18.78.4 }
ltm node /Common/qa_backend_b { address 198.18.78.5 }
ltm pool /Common/qa_origin { min-active-members 1 members { /Common/qa_backend_a:8443 { priority-group 10 } /Common/qa_backend_b:8443 { priority-group 5 } } monitor /Common/http }
"""
    command = 'modify ltm pool /Common/qa_origin members modify { /Common/qa_backend_b:8443 { priority-group 15 } }'
    page.locator('#openVerify').click(timeout=6000)
    page.locator('#vFile').set_input_files({'name':'trial.conf','mimeType':'text/plain','buffer':base})
    expect(page.locator('#vBaseline')).to_contain_text('trial.conf')
    page.locator('#vBatch').fill(command)
    page.locator('#vRun').click()
    expect(page.locator('#vScript')).to_contain_text('members replace-all-with')
    expect(page.locator('#vItems')).to_contain_text('Rollback affects the full pool')
    page.locator('[data-v="vConfig"]').click()
    page.locator('#vTargetRelease').select_option('17.5.1.6')
    expect(page.locator('#vSaveUndo')).to_be_disabled()
    expect(page.locator('#vScript')).to_have_text('')
    page.locator('#vRun').click()
    expect(page.locator('#vItems')).to_contain_text('You selected 17.5.1.6')
    expect(page.locator('#vScript')).to_have_text(command.replace('group 15','group 5'),timeout=15000)
    expect(page.locator('#vRisk')).to_have_text('REVIEW')
    if page.locator('html').get_attribute('data-edition') != 'offline':
        expect(page.locator('#vItems')).to_contain_text('node scripts/studio-live.mjs review')
    expect(page.locator('#vBack')).to_have_text('Verified')
    expect(page.locator('#vNative')).to_have_text('Not run')
    page.locator('[data-v="vUndo"]').click()
    expect(page.locator('#vSaveUndo')).to_be_enabled()
    expect(page.locator('#vSend')).to_be_disabled()
    page.locator('[data-v="vConfig"]').click()
    page.locator('#vFile').set_input_files({'name':'versioned.conf','mimeType':'text/plain',
                                           'buffer':b'#TMSH-VERSION: 17.5.1.6\n'+base})
    expect(page.locator('#vBaseline')).to_contain_text('versioned.conf')
    expect(page.locator('#vTargetChoice')).to_be_hidden()
    page.locator('#vRun').click()
    expect(page.locator('#vScript')).to_have_text(command.replace('group 15','group 5'))
    page.locator('#verifyClose').click()
