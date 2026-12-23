"""Exercise the locally generated report in Chrome without network access."""
import os
import sqlite3
from pathlib import Path

from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parents[1] / "runtime"
with sqlite3.connect((root / "rc30.sqlite").as_uri() + "?mode=ro", uri=True) as db:
    observations = db.execute("SELECT count(*) FROM observations").fetchone()[0]
    topics = db.execute("SELECT count(*) FROM topics").fetchone()[0]

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ["BROWSER"])
    page = browser.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(e))
    page.route("https://**/*", lambda route: route.abort())
    page.goto((root / "rc30.html").as_uri())
    output = page.locator("output")
    query = page.get_by_role("searchbox")
    assert output.inner_text() == f"{observations} rows"
    query.fill("rc30-https")
    assert output.inner_text() == "216 rows"
    query.fill("modes/ipv6/")
    assert output.inner_text() == "56 rows"
    captures = page.locator("body>div:visible tbody tr:visible td:first-child").all_inner_texts()
    assert sum(c.startswith("rc30-modes #") for c in captures) == 50
    assert sum(c.startswith("rc30-fixes #") for c in captures) == 6
    query.fill("01070650")
    assert output.inner_text() == "6 rows"
    for cell in page.locator("body>div:visible tbody tr:visible td:nth-child(7)").all_inner_texts():
        assert cell.count("rc30-fixes #") == 2
    query.fill("modes/ipv4/https/cookie/snat")
    assert output.inner_text() == "1 rows"
    for suite, size in (("ltm", 70), ("dns", 52), ("combined", 34), ("asm", 50), ("bound", 24), ("afm", 21), ("firewall", 24)):
        query.fill(f"rc30-{suite}-services")
        assert output.inner_text() == f"{size} rows"
    for suite, size in (("rc32-ltm",24),("rc33-dns",24),("rc34-asm",24),("rc35-afm",24),("rc36-cross",16),("rc38-apm",16)):
        query.fill(suite)
        assert output.inner_text() == f"{size} rows"
    query.fill("Plugin exception quarantined")
    assert output.inner_text() == "1 rows"
    page.get_by_role("button", name="Help inventory").click()
    assert output.inner_text() == f"{topics} rows"
    query.fill("preserve-strict")
    assert "ltm virtual" in page.locator("body>div:visible").inner_text()
    page.get_by_role("button", name="Observations").click()
    assert output.inner_text() == f"{observations} rows"
    assert not errors, errors
    print("Offline coverage report passed")
    browser.close()
