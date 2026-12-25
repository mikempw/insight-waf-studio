"""Run the common service walkthrough against the independent IPv6 receipts."""
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
from runpy import run_path
from threading import Thread

from playwright.sync_api import sync_playwright

shared = run_path(str(Path(__file__).with_name('rc91-gateways-browser.py')))
Assets = shared['Assets']


def exercise(browser, origin, width):
    shared['exercise'](browser, origin, width, ipv6=True)


if __name__ == '__main__':
    with ThreadingHTTPServer(('127.0.0.1', 0), Assets) as server, sync_playwright() as pw:
        Thread(target=server.serve_forever,daemon=True).start()
        try:
            browser=pw.chromium.launch(executable_path=os.environ['BROWSER'])
            for size in (320,1280):
                exercise(browser, f'http://127.0.0.1:{server.server_port}/', size)
            browser.close()
        finally:
            server.shutdown()
