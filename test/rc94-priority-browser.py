# Browser parity for the exact lab transaction. This fixture performs no network writes.
from playwright.sync_api import expect


def priority_check(page):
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
