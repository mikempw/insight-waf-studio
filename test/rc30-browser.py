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
