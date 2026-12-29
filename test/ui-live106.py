"""Attended Chrome fixture. Run only under the isolated Studio 1.06 lab supervisor."""
import json
import os
import re
import sys
import time
from http.client import HTTPConnection

# Never emit Playwright wire logs, captured arguments, screenshots or traces.
for name in ("DEBUG", "PWDEBUG", "DEBUG_FILE"):
    os.environ.pop(name, None)

HOST = "192.0.2.50"
SERVICE = "192.0.2.51"
NAME = "/Common/studio_trial_node"
ADDRESS = "192.0.2.167"
CHANGE = f"create ltm node {NAME} address {ADDRESS}"
UNDO = f"delete ltm node {NAME}"
# Only literal proposals exercised on the combined disposable copies.
# The supervisor independently binds the same bytes and recovery order.
FIXTURES = {
    "cache": ("LTM-DNS", "Cache",
              "create ltm dns cache transparent /Common/studio_cache description Regional",
              "delete ltm dns cache transparent /Common/studio_cache"),
    "resolver": ("LTM-DNS", "Resolver",
                 "create ltm dns cache resolver /Common/studio_resolver description Regional",
                 "delete ltm dns cache resolver /Common/studio_resolver"),
    "app": ("APP", "Application service",
            "create sys application service /Common/qa_app template none",
            "delete sys application service /Common/qa_app.app/qa_app"),
    "dos": ("AFM", "DoS profile", "create security dos profile /Common/qa_dos description qa",
            "delete security dos profile /Common/qa_dos"),
    "linked": ("APM", "Access policy",
               "create apm policy access-policy /Common/qa_access type access-policy\n"
               "create apm profile access /Common/qa_ap access-policy /Common/qa_access log-settings add { /Common/default-log-setting }",
               "delete apm profile access /Common/qa_ap\ndelete apm policy access-policy /Common/qa_access"),
    "filter": ("SWG", "URL filter", "create apm url-filter /Common/qa_filter description qa",
               "delete apm url-filter /Common/qa_filter"),
    "bot": ("SECURITY", "Bot defense", "create security bot-defense profile /Common/qa_bot api-access-strict-mitigation disabled",
            "delete security bot-defense profile /Common/qa_bot"),
}
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
STEPS = ["session", "state", "deployment/status", "deployment/review", "deployment/deploy",
         "deployment/rollback", "deployment/status", "logout"]
phase = "setup"


def check(value):
    if not value:
        raise RuntimeError("Unconfirmed")


def walk(port, token, mock=None, fixture=None):
    global phase
    check(fixture is None or fixture in FIXTURES)
    module, task, change, undo = FIXTURES[fixture] if fixture else ("LTM", "Create node", CHANGE, UNDO)
    from playwright.sync_api import sync_playwright, expect
    base = f"http://127.0.0.1:{port}/"
    api = base + "api/"
    errors = []
    sequence = []
    receipt = None
    active = None

    def route_request(route):
        request = route.request
        if request.method == "GET" and request.url.startswith(base) and not request.url.startswith(api):
            route.continue_()
            return
        try:
            index = len(sequence)
            check(request.method == "POST" and index < len(STEPS))
            step = STEPS[index]
            check((step == active or (step == "state" and active == "session")) and request.url == api + step)
            if step == "deployment/review":
                expected = {"change": change}
            elif step in ("deployment/deploy", "deployment/rollback"):
                check(receipt is not None)
                expected = {"receipt": receipt}
            else:
                expected = {}
            check(request.post_data_json == expected)
            sequence.append(step)
            if mock is not None and step.startswith("deployment/"):
                route.fulfill(status=200, json=mock(step, index))
                return
        except Exception:
            errors.append("unexpected request")
            route.abort()
            return
        route.continue_()

    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=CHROME, args=["--no-proxy-server"])
        context = browser.new_context(viewport={"width": 1440, "height": 1050},
                                      service_workers="block", accept_downloads=False)
        context.route("**/*", route_request)
        page = context.new_page()
        page.set_default_timeout(12000)
        page.on("pageerror", lambda _: errors.append("script"))
        page.on("dialog", lambda d: d.accept() if d.type == "confirm" else d.dismiss())
        flow = page.locator("#changeFlow")
        status = page.locator("#applicationDialog")
        panel = flow.locator(".livePlan")

        def click(area, label):
            area.get_by_role("button", name=label, exact=True).click()

        def call(name, trigger):
            nonlocal active
            check(not errors and STEPS[len(sequence)] == name)
            active = name
            with page.expect_response(api + name, timeout=120000) as pending:
                trigger()
            active = None
            response = pending.value
            check(response.ok and not errors)
            return response.json()

        def verify_status(restored):
            click(page, "Deployment status")
            record = call("deployment/status", lambda: click(status, "Check deployment status"))
            check(record["status"] == "AVAILABLE" and record["management"] == HOST and record["service"] == SERVICE)
            delivery = record["delivery"]
            check(delivery["mode"] == "LOCAL" and delivery["state"] == "READY")
            if restored:
                check(delivery["last"]["op"] == "rollback" and delivery["last"]["stage"] == "RESTORED")
                expect(status).to_contain_text("Restoration verified")
            else:
                check(delivery["last"] is None)
            expect(status).to_contain_text("Worker ready")
            expect(status).to_contain_text("No pending deployment on " + HOST)
            click(status, "Back to Studio")

        phase = "sign-in"
        # WSL may forward loopback after the operator starts listening.
        # Only retry an unauthenticated read, never a browser action.
        if mock is None:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                conn = HTTPConnection("127.0.0.1", port, timeout=1)
                try:
                    conn.request("GET", "/readyz")
                    response = conn.getresponse()
                    check(response.status == 200 and json.loads(response.read(4096))["serving"] is True)
                    break
                except OSError:
                    time.sleep(.25)
                finally:
                    conn.close()
            else:
                raise RuntimeError("Controller loopback unavailable")
        page.goto(base)
        expect(page).to_have_title("Insight · BIG-IP Studio 1.06")
        page.click("#access")
        page.locator("#token").fill(token)
        # Studio sends the state request as soon as the session is issued.
        active = "session"
        with page.expect_response(api + "state", timeout=20000) as state:
            page.click("#connect")
        active = None
        check(state.value.ok and state.value.json()["livePlans"] is True)
        expect(page.locator("#access")).to_have_text("Sign out")
        expect(page.locator("#token")).to_have_value("")
        phase = "initial-status"
        verify_status(False)

        phase = "build"
        page.click("#allModules")
        flow.get_by_role("button", name=re.compile("^" + re.escape(module) + " · ")).click()
        flow.get_by_role("combobox", name="Task", exact=True).select_option(label=task)
        if fixture:
            summary = flow.get_by_text("Fixed configuration tested on both VEs", exact=True)
            summary.click()
            example = summary.locator("..")
            check(example.locator("pre").all_inner_texts() == [change, undo])
            click(example, "Add fixed configuration")
            check(flow.locator("#flowContent > pre").all_inner_texts() == [change])
        else:
            flow.get_by_label("Node", exact=True).fill(NAME)
            flow.get_by_label("IPv4 address", exact=True).fill(ADDRESS)
            click(flow, "Add to change plan")
        click(flow, "Continue to dry run")
        flow.get_by_role("combobox", name="Strategy (planning only)", exact=True).select_option(label="Single device")
        click(flow, "Choose targets")
        flow.get_by_label("Planned device names or groups", exact=True).fill(HOST)
        click(flow, "Repository")
        click(flow, "Review plan")
        expect(flow.locator("#flowContent > pre")).to_have_text(change)
        if fixture:
            expect(flow.get_by_role("button", name="Verify offline")).to_have_count(0)
            expect(flow).to_contain_text("only APM, ASM and LTM at nominal level")
        else:
            phase = "offline"
            click(flow, "Verify offline")
            expect(flow.locator("#ruleReport")).to_contain_text("Offline rules passed")
        phase = "review"
        reviewed = call("deployment/review", lambda: click(panel, "Check on enrolled BIG-IP"))
        check(reviewed["status"] == "REVIEWED" and reviewed["change"] == change and reviewed["undo"] == undo)
        check(reviewed["management"] == HOST and reviewed["service"] == SERVICE)
        check(reviewed["delivery"]["state"] == "READY" and reviewed["delivery"]["mode"] == "LOCAL")
        check(not reviewed["probeChanges"])
        check(re.fullmatch("[a-f0-9]{64}", reviewed["receipt"]))
        receipt = reviewed["receipt"]
        expect(panel).to_contain_text("Ready for live approval")
        expect(panel.locator("pre")).to_have_text([change, undo])
        if fixture in ("cache", "resolver", "app", "dos", "linked"):
            expect(panel).to_contain_text("The lab verified recovery separately")

        phase = "deploy"
        applied = call("deployment/deploy", lambda: click(panel, "Approve and deploy to " + HOST))
        check(applied["status"] == "RETAINED" and applied["receipt"] == receipt)
        check(applied["management"] == HOST and applied["service"] == SERVICE)
        check(applied["change"] == change and applied["undo"] == undo)
        expect(panel).to_contain_text("Running configuration changed")
        expect(panel.locator("pre")).to_have_text([change, undo])

        phase = "rollback"
        restored = call("deployment/rollback", lambda: click(panel, "Roll back on " + HOST))
        check(restored["status"] == "RESTORED" and restored["receipt"] == receipt)
        check(restored["management"] == HOST and restored["service"] == SERVICE)
        expect(panel).to_contain_text("Configuration and service restored")
        page.click("#flowClose")
        phase = "restored-status"
        verify_status(True)
        phase = "logout"
        call("logout", lambda: page.click("#access"))
        expect(page.locator("#access")).to_have_text("Sign in")
        check(not errors and sequence == STEPS)
        browser.close()


if __name__ == "__main__":
    try:
        check(len(sys.argv) == 1 and not sys.stdin.isatty())
        data = json.loads(sys.stdin.buffer.readline(512))
        check(set(data) == {"port", "token"} or
              (set(data) == {"port", "token", "fixture"} and data["fixture"] in FIXTURES))
        check(type(data["port"]) is int and 19601 <= data["port"] <= 19606)
        check(re.fullmatch("[a-f0-9]{64}", data["token"]))
        walk(data["port"], data["token"], fixture=data.get("fixture"))
    except Exception:
        print("Browser trial stopped at " + phase, file=sys.stderr)
        sys.exit(1)
