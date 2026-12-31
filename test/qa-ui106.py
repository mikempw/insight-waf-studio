"""Real browser and controller with a disposable home. No VE access or live writes."""
import argparse
from hashlib import sha256
from http.client import HTTPConnection
import os
from pathlib import Path
from queue import Queue
import re
import secrets
import subprocess
import threading
import time
from playwright.sync_api import sync_playwright, expect

launcher = Path(__file__).with_name("qa-ui106-launch.mjs").resolve()


def additional_evidence(node, base):
    """Check the packaged evidence independently of the wizard button logic."""
    check = """
      import {existsSync} from 'node:fs'
      if (existsSync('evidence/additional-106-live.json')) {
        const {additionalSamples} = await import('./public/extended-operations.mjs')
        const {extendedRow} = await import('./lib/scoped-model106.mjs')
        const {requireAdditionalQualification} = await import('./lib/additional-qualification106.mjs')
        if (additionalSamples.length !== 5 || !additionalSamples.every(command =>
            requireAdditionalQualification([extendedRow(command)]) === true)) throw Error('Incomplete stage 7')
        console.log('qualified')
      } else console.log('held')
    """
    output = subprocess.check_output([*node, "--input-type=module", "-e", check], cwd=base,
                                     text=True, timeout=45).strip()
    if output not in ("held", "qualified"):
        raise RuntimeError("Could not confirm packaged stage 7 evidence")
    return output == "qualified"


def module_evidence(node, base):
    # Check the complete packaged transcript, independent of wizard visibility.
    check = """
      import {existsSync} from 'node:fs'
      if (existsSync('evidence/module-106-live.json')) {
        const {moduleSamples} = await import('./public/extended-operations.mjs')
        const {extendedRow} = await import('./lib/scoped-model106.mjs')
        const {requireModuleQualification} = await import('./lib/module-qualification106.mjs')
        if (new Set(moduleSamples).size !== 8 || moduleSamples.length !== 8 ||
            !moduleSamples.every(cmd => requireModuleQualification([extendedRow(cmd)]) === true))
          throw Error('Incomplete module qualification')
        console.log('qualified')
      } else console.log('held')
    """
    output = subprocess.check_output([*node, "--input-type=module", "-e", check], cwd=base,
                                     text=True, timeout=45).strip()
    if output not in ("held", "qualified"):
        raise RuntimeError("Could not confirm packaged module evidence")
    return output == "qualified"


def controller(args):
    port = str(args.port)
    package = args.package
    wsl = os.name == "nt" and args.runtime != "windows"
    if args.runtime == "windows":
        if os.name != "nt":
            raise ValueError("Run the Windows package with Windows Python")
        base = Path(package).resolve()
        node = [str(base / "node.exe")]
        command = [*node, str(launcher), port]
        read_token = lambda path: Path(path).read_text()
    else:
        script = str(launcher)
        if wsl:
            script = subprocess.check_output(["wsl", "-e", "wslpath", "-u", script], text=True).strip()
        prefix = ["wsl", "-e"] if wsl else []
        base = None
        if args.runtime == "linux":
            if not package.startswith("/"):
                raise ValueError("Supply the absolute Linux package path")
            if wsl:
                prefix = ["wsl", "--cd", package, "-e"]
            else:
                base = package
            node = [*prefix, args.node]
            command = [*node, script, port]
            read_token = lambda path: subprocess.check_output([*prefix, "cat", "--", path], text=True)
        else:
            if not re.fullmatch(r"insight-(?:studio-)?controller:[a-zA-Z0-9_.-]+", package):
                raise ValueError("Supply a local Studio controller image tag")
            if wsl and args.wsl_docker_root:
                prefix = ["wsl", "-u", "root", "-e"]
            docker = [*prefix, "docker"]
            name = "studio-ui106-" + secrets.token_hex(6)
            node = [*docker, "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
                    "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", package, "node"]
            command = [*docker, "run", "--rm", "--pull", "never", "--name", name, "--init", "-i",
                       "--network", "host", "--user", "1000:1000", "--cap-drop", "ALL",
                       "--security-opt", "no-new-privileges", "--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777,size=512m",
                       "-v", script + ":/qa/launch.mjs:ro", package, "node", "/qa/launch.mjs", port]
            read_token = lambda path: subprocess.check_output([*docker, "exec", name, "cat", "--", path], text=True)
    additional = additional_evidence(node, base)
    modules = module_evidence(node, base)
    proc = subprocess.Popen(command, cwd=base, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            text=True, encoding="utf-8", errors="replace")
    output = Queue()

    def drain():
        for line in proc.stdout:
            output.put(line.rstrip())
        output.put("EOF")

    threading.Thread(target=drain, daemon=True).start()
    return proc, output, read_token, additional, modules


def sign_in(page, token):
    expect(page).to_have_title("Insight · BIG-IP Studio 1.06")
    page.click("#access")
    expect(page.locator("#token")).to_be_visible()
    try:
        page.locator("#token").fill(token)
    except Exception:
        raise RuntimeError("Could not enter disposable token") from None
    page.click("#connect")
    expect(page.locator("#login")).to_be_hidden()
    expect(page.locator("#access")).to_have_text("Sign out")
    expect(page.locator("#token")).to_have_value("")


def walkthrough(args, token, additional, modules):
    url = "http://127.0.0.1:" + str(args.port) + "/"
    failures = []
    requests = []
    fault = None

    def allow(route):
        nonlocal fault
        req = route.request
        if req.url.startswith(url):
            path = req.url[len(url):]
            if req.method == "GET" and not path.startswith("api/"):
                route.continue_()
                return
            if req.method == "POST" and path in ("api/session", "api/state", "api/logout", "api/deployment/status"):
                requests.append(path)
                if path == "api/deployment/status" and fault:
                    injected, fault = fault, None
                    if injected == "disconnect":
                        route.abort("connectionreset")
                    else:
                        route.fulfill(status=503, json={"error": "Check failed (TEMPORAL_UNAVAILABLE)"})
                    return
                route.continue_()
                return
        failures.append("unexpected request")
        route.abort()

    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv("BROWSER"), args=["--no-proxy-server"])
        page = browser.new_page(viewport={"width": 1440, "height": 1050}, service_workers="block")
        page.set_default_timeout(10000)
        page.on("pageerror", lambda _: failures.append("script error"))
        page.route("**/*", allow)
        page.goto(url)
        sign_in(page, token)
        print("PASS disposable administrator sign-in", flush=True)
        flow = page.locator("#changeFlow")
        app = page.locator("#applicationDialog")

        def click(dialog, label):
            dialog.get_by_role("button", name=label, exact=True).click()

        def shot(name):
            if args.screenshots:
                target = Path(args.screenshots) / (args.runtime + "-" + name + ".png")
                target.parent.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=target, animations="disabled", caret="hide")

        page.click("#configure")
        click(flow, "Try a sample change")
        expect(flow).to_contain_text("Practice only")
        click(flow, "Review change")
        expect(flow).to_contain_text("sample-bigip.conf")
        expect(flow).to_contain_text("modify ltm node /Common/example-node connection-limit 50")
        click(flow, "Verify offline")
        expect(flow).to_contain_text("connection-limit 20")
        shot("node")
        click(flow, "Approval")
        expect(flow.get_by_role("button", name="Export for signed review")).to_have_count(0)
        click(flow, "Approve simulation")
        expect(flow.get_by_role("button", name="Execute changes")).to_be_disabled()
        click(flow, "Finish")
        print("PASS node verification, exact inverse, simulation approval and disabled execution", flush=True)

        page.click("#startApp")
        app.get_by_label("Application name", exact=True).fill("store")
        click(app, "Continue to connectivity")
        app.get_by_label("Virtual server IPv4", exact=True).fill("192.0.2.10")
        app.get_by_label("Backend 1 IPv4", exact=True).fill("192.0.2.21")
        for label in ("security", "delivery", "verify"):
            click(app, "Continue to " + label)
        click(app, "Verify offline")
        expect(app).to_contain_text("SINGLE_BACKEND")
        expect(app.get_by_role("button", name="Review simulation")).to_have_count(0)
        click(app, "Fix redundancy")
        expect(app.get_by_label("Backend 1 IPv4", exact=True)).to_have_value("192.0.2.21")
        app.get_by_label("Backend 2 IPv4", exact=True).fill("192.0.2.22")
        for label in ("security", "delivery", "verify"):
            click(app, "Continue to " + label)
        click(app, "Verify offline")
        expect(app).to_contain_text("Offline review passed")
        expect(app).to_contain_text("Restored in model")
        click(app, "Review simulation")
        expect(app).to_contain_text("Verified rollback")
        expect(app).to_contain_text("delete ltm node /Common/store-node")
        shot("rollback")
        click(app, "Approve simulation")
        expect(app).to_contain_text("Simulation complete")
        click(app, "Finish")
        print("PASS application remediation and modeled rollback", flush=True)

        # Exercise every formerly planning-only task through the shipped UI.
        # The network guard above refuses all device requests in these tests.
        tasks = page.evaluate("""async () => {
          const {catalog,contract}=await import('./change-wizard.mjs')
          return catalog.flatMap(([module,label,...names])=>names
            .filter(task=>!contract(module,task).modelTargets.length)
            .map(task=>[module,label,task,!!contract(module,task).extension]))
        }""")
        assert len(tasks) == 62
        assert len({(module, task) for module, _, task, _ in tasks}) == 62
        assert sum(typed for _, _, _, typed in tasks) == 36
        page.click("#configure")
        if flow.get_by_role("button", name="Clear plan", exact=True).count():
            page.once("dialog", lambda dialog: dialog.accept())
            click(flow, "Clear plan")
        else:
            page.click("#flowClose")
        page.click("#allModules")
        live = {("ltm-dns", "DNS profile"), ("sys", "NTP"), ("sys", "Logging"),
                ("sys-file", "Chain reference"), ("urldb", "Category")}
        schedule = ("urldb", "Database settings")
        if additional:
            live.update({("sys", "DNS resolvers"), schedule, ("cm", "Traffic group"),
                         ("cm", "Device group"), ("auth", "Partition")})
        module_tasks = {("gtm", "Data center"), ("gtm", "DNS pool"), ("gtm", "Wide IP"),
                        ("afm", "Address list"), ("afm", "Rule list"), ("afm", "Firewall policy"),
                        ("avr", "Analytics profile"), ("security", "Logging profile")}
        if modules:
            live.update(module_tasks)
        seen = set()
        # Disabling the update schedule qualifies only that direction. Test
        # the inverse as a fresh proposal too, and require a preview-only hold.
        [schedule_task] = [item for item in tasks if (item[0], item[2]) == schedule and item[3]]
        for index, (module, label, task, typed) in enumerate([*tasks, schedule_task]):
            inverse = index == len(tasks)
            flow.get_by_text(module.upper() + " · " + label, exact=True).click()
            flow.locator("#flowContent select").first.select_option(label=task)
            if typed:
                click(flow, "Use example values")
                flow.get_by_text("Practice inverse and readback checks offline", exact=True).click()
                click(flow, "Run worked example")
                expect(flow).to_contain_text("No command ran, no device was contacted and rollback remains unverified.")
                if args.check_linked_record and module == "apm" and task in ("Access policy", "Access profile"):
                    summary = flow.get_by_text("How both lab VEs restored the linked APM example", exact=True)
                    summary.click()
                    details = summary.locator("..")
                    expect(details.locator("pre")).to_have_count(2)
                    expect(details.locator("pre").last).to_have_text(
                        "delete apm profile access /Common/qa_ap\ndelete apm policy access-policy /Common/qa_access")
                    click(flow, "Check draft against listings")
                    expect(summary).to_have_count(0)
                if args.ve107 and module == "gtm" and task == "DNS listener":
                    summary = flow.get_by_text("Rehearse a separate UDP and TCP DNS service offline", exact=True)
                    summary.click()
                    lab = summary.locator("..")
                    draft = flow.locator(".commandPreview")
                    original = draft.text_content()
                    assert "/Common/studio_dns_udp" in original and "ip-protocol tcp" not in original
                    expect(lab).to_contain_text("Offline model only")
                    expect(lab.get_by_role("button")).to_have_count(3)
                    expect(flow.get_by_text("Add fixed configuration", exact=True)).to_have_count(int(args.udp_files))
                    forward = lab.locator("pre").first.text_content().splitlines()
                    recovery = lab.locator("pre").last.text_content().splitlines()
                    assert len(forward) == len(recovery) == 6
                    assert "ip-protocol udp" in forward[4] and "ip-protocol tcp" in forward[5]
                    assert recovery[:2] == ["delete gtm listener /Common/qa_dns_tcp",
                                           "delete gtm listener /Common/qa_dns_udp"]
                    for stage, title in enumerate(("1. Network", "2. DNS records", "3. UDP and TCP listeners"), 1):
                        click(lab, title)
                        assert lab.locator("pre").first.text_content().splitlines() == forward[:stage*2]
                        assert lab.locator("pre").last.text_content().splitlines() == recovery[-stage*2:]
                        assert draft.text_content() == original
                    expect(lab).to_contain_text("198.18.77.6 port 53")
                    summary.click()
                if args.ve107 and module == "lc" and task == "Link":
                    summary = flow.get_by_text("Why the link needs a data center", exact=True)
                    summary.click()
                    pair = summary.locator("..").locator("pre").text_content()
                    assert pair == ("gtm datacenter /Common/qa_dc { description qa }\n"
                                    "gtm link /Common/qa_link { datacenter /Common/qa_dc router-addresses { 192.0.2.36 } }\n")
                preview = flow.locator(".commandPreview")
                if (module, task) == schedule:
                    status = flow.get_by_label("Automatic downloads (true or false)", exact=True)
                    expect(status).to_have_value("false")
                    if inverse:
                        status.fill("true")
                    expect(preview).to_have_text("modify sys url-db download-schedule urldb status " +
                                                 ("true" if inverse else "false"))
                declaration = (module, task) in {
                    ("ltm", "iRule"), ("irules", "Rule reference"), ("cgnat", "LSN pool"),
                    ("lc", "Link"), ("fps", "Protection profile"), ("cgnat", "Translation settings"),
                    ("pem", "Enforcement policy"),
                }
                save = flow.get_by_role("button", name="Download declaration for offline review", exact=True)
                if declaration and args.ve107:
                    expect(save).to_be_enabled()
                    with page.expect_download() as event:
                        save.click()
                    exported = event.value
                    assert exported.suggested_filename == "studio-review.conf"
                    content = exported.path().read_bytes()
                    assert content == preview.text_content().encode("utf-8")
                    assert content.endswith(b"}\n") and not content.startswith((b"create ", b"modify "))
                    exported.delete()
                    name = flow.locator("#flowContent input").first
                    original_name = name.input_value()
                    name.fill("}")
                    expect(save).to_be_disabled()
                    name.fill(original_name)
                    expect(save).to_be_enabled()
                    assert content == preview.text_content().encode("utf-8")
                elif not declaration or not save.count():
                    expect(preview).to_have_text(re.compile(r"^(?:create|modify) "))
                selected = preview.inner_text()
                click(flow, "Add to change plan")
                click(flow, "Continue to dry run")
                flow.locator("#flowContent select").first.select_option(label="Single device")
                click(flow, "Choose targets")
                flow.get_by_label("Planned device names or groups").fill("192.0.2.21")
                click(flow, "Repository")
                click(flow, "Review plan")
                expect(flow.locator("#flowError")).to_be_empty()
                expect(flow.locator("#flowContent > pre")).to_have_text(selected)
                if modules and (module, task) in module_tasks:
                    expect(flow).to_contain_text("Standalone BIG-IP on TMOS 17.5.1.6 build 0.0.25")
                    expect(flow).to_contain_text("Only AFM, ASM, AVR, GTM and LTM may be active")
                eligible = (module, task) in live and not inverse
                review = flow.get_by_role("button", name="Check on enrolled BIG-IP", exact=True)
                expect(review).to_have_count(int(eligible))
                if eligible:
                    expect(review).to_be_enabled()
                    seen.add((module, task))
                expect(flow.get_by_role("button", name="Approve and deploy", exact=False)).to_have_count(0)
                page.once("dialog", lambda dialog: dialog.accept())
                click(flow, "Clear plan")
                page.click("#allModules")
                continue
            elif module == "vcmp":
                expect(flow).to_contain_text("requires compatible physical hardware")
            elif (module, task) == ("analytics", "Statistics"):
                expect(flow).to_contain_text("384 of 384 requests matched the TMM counters")
                flow.get_by_text("Compare your counter readings", exact=True).click()
                click(flow, "Compare settings")
                expect(flow).to_contain_text("Readings match the supplied traffic limits")
                expect(flow.get_by_role("button", name="Add to change plan", exact=True)).to_have_count(0)
                shot("statistics")
            else:
                if args.ve107 and (module, task) == ("asm", "Policy attachment"):
                    flow.get_by_text("Check WAF release and recovery locally", exact=True).click()
                    click(flow, "Replay recorded WAF examples offline")
                    split = flow.get_by_text("Transparent mode · separate policy and service · blocked", exact=True)
                    expect(split).to_be_visible(timeout=15000)
                    split.click()
                    expect(flow).to_contain_text("Fixture 44 is blocked.")
                    expect(flow).to_contain_text("Direct creation kept the policy transparent on both VEs.")
                    expect(split.locator("..")).to_contain_text("Recorded on disposable copies of both VEs.")
                    expect(split.locator("..")).to_contain_text("No traffic was tested.")
                    expect(split.locator("..")).to_contain_text("Deployment stays blocked.")
                    expect(split.locator("..").locator("pre")).not_to_contain_text("asm policy /Common/")
                flow.get_by_text("Compare settings and review recovery", exact=True).click()
                click(flow, "Compare settings")
                expect(flow).to_contain_text("MCPD acceptance and rollback remain unverified.")
            expect(flow.locator("#flowError")).to_be_empty()
            click(flow, "Back")
        if args.ve107:
            fixed = {("ltm-dns", "Cache"), ("ltm-dns", "Resolver"), ("app", "Application service"),
                     ("afm", "DoS profile"), ("security", "DoS protection"), ("security", "Bot defense"),
                     ("swg", "URL filter"), ("apm", "Access policy"), ("apm", "Access profile")}
            files = set()
            if args.paired_files:
                files = {("ltm", "iRule"), ("irules", "Rule reference"), ("app", "Template")}
                if args.carrier_files:
                    files.update({("cgnat", "LSN pool"), ("cgnat", "Translation settings")})
                if args.fps_files:
                    files.add(("fps", "Protection profile"))
                if args.link_files:
                    files.add(("lc", "Link"))
                if args.request_files:
                    files.add(("apm", "Per-request policy"))
                fixed.update(files)
            attachment = ("irules", "Rule attachment")
            if args.attachment:
                fixed.add(attachment)
            direct = set()
            if args.udp_files:
                direct.add(("gtm", "DNS listener"))
            if args.waft_files:
                direct.add(("asm", "WAF policy"))
            if args.wafgraph_files:
                direct.add(("asm", "Policy attachment"))
            if args.ldap_files:
                direct.add(("apm", "AAA server"))
            if args.wafsig_files:
                direct.add(("asm", "Signature settings"))
            fixed.update(direct)
            proposals = {}
            for module, label, task, _ in tasks:
                if (module, task) not in fixed:
                    continue
                if module == "apm" and task in ("Per-request policy", "AAA server"):
                    flow.get_by_text("Load module inventory from list sys provision", exact=True).click()
                    flow.get_by_placeholder("Paste list sys provision output only").fill(
                        "sys provision apm { level nominal }\nsys provision ltm { level nominal }\n")
                    click(flow, "Read inventory")
                if (module, task) in {("asm", "WAF policy"), ("asm", "Policy attachment"), ("asm", "Signature settings")}:
                    flow.get_by_text("Load module inventory from list sys provision", exact=True).click()
                    flow.get_by_placeholder("Paste list sys provision output only").fill(
                        "sys provision asm { level nominal }\nsys provision ltm { level nominal }\n")
                    click(flow, "Read inventory")
                if (module, task) in {("lc", "Link"), ("gtm", "DNS listener")}:
                    flow.get_by_text("Load module inventory from list sys provision", exact=True).click()
                    flow.get_by_placeholder("Paste list sys provision output only").fill(
                        "sys provision gtm { level nominal }\nsys provision ltm { level nominal }\n"
                        "sys provision lc { level none }\n")
                    click(flow, "Read inventory")
                flow.get_by_text(module.upper() + " · " + label, exact=True).click()
                flow.locator("#flowContent select").first.select_option(label=task)
                summary = flow.get_by_text("Fixed configuration tested on both VEs", exact=True)
                summary.click()
                example = summary.locator("..")
                expect(example.locator("pre")).to_have_count(2)
                change, undo = example.locator("pre").all_inner_texts()
                if (module, task) == ("lc", "Link"):
                    declaration = ("gtm datacenter /Common/qa_dc { description qa }\n"
                                   "gtm link /Common/qa_link { datacenter /Common/qa_dc router-addresses { 192.0.2.36 } }\n")
                    assert example.locator("pre").first.text_content() == declaration
                    assert undo == "delete gtm link /Common/qa_link\ndelete gtm datacenter /Common/qa_dc"
                    expect(example).to_contain_text("GTM automatically saves this change to bigip_gtm.conf")
                    expect(example).to_contain_text("Rollback removes the link before the data center")
                elif (module, task) == ("apm", "Per-request policy"):
                    declaration = example.locator("pre").first.text_content()
                    assert sha256(declaration.encode()).hexdigest() == "cc6dccd158eee67f0b46c7f0a15f9aae91b0d7c19b24bc9dca8e352724e1a5e8"
                    assert sha256(undo.encode()).hexdigest() == "2ebf3f59d6324923ae5552432c209fea8e55f7998e2b9ec2ee292fad2656bef4"
                    expect(example).to_contain_text("Leave it unattached")
                    expect(example).to_contain_text("No authentication, session or request behavior was tested")
                elif (module, task) in files:
                    kind = ("sys application template /Common/qa_template" if module == "app"
                            else "ltm lsn-pool /Common/qa_lsn" if module == "cgnat"
                            else "security anti-fraud profile /Common/qa_fraud" if module == "fps"
                            else "ltm rule /Common/qa_rule")
                    assert change.startswith(kind + " {") and undo == "delete " + kind
                    if module == "fps":
                        assert example.locator("pre").first.text_content() == kind + " { description qa }\n"
                elif (module, task) == attachment:
                    assert change == "modify ltm virtual /Common/qa_vip rules { /Common/qa_rule }"
                    assert undo == "modify ltm virtual /Common/qa_vip rules none"
                    expect(example).to_contain_text("listener must have no rules")
                elif (module, task) == ("asm", "Policy attachment"):
                    declaration = example.locator("pre").first.text_content()
                    assert sha256(declaration.encode()).hexdigest() == "4f7ffb2833054bd6e3ffc3dc3f06e20ff9470f1bd7b39e0ddc1b6cc29070f82e"
                    assert sha256(undo.encode()).hexdigest() == "a848dab907282d2ac1af0bb6760011241b421f3dd4f89219e9992cbf6b8389ac"
                    expect(example).to_contain_text("Studio checks the transparent policy before attaching the service")
                elif (module, task) == ("apm", "AAA server"):
                    declaration = example.locator("pre").first.text_content()
                    assert "Detached LDAP test server /Common/qa_ldap" in declaration
                    assert "admin-encrypted-password" not in declaration
                    assert undo == "delete apm aaa ldap /Common/qa_ldap"
                elif (module, task) == ("asm", "Signature settings"):
                    declaration = example.locator("pre").first.text_content()
                    assert sha256(declaration.encode()).hexdigest() == "e4d336eef243a5eed8b23736c1d746a11c6f67caec7e73dd99495c3a0221fb55"
                    assert undo == "delete asm policy /Common/qa_guard"
                    expect(example).to_contain_text("Your editable WAF draft stays separate")
                else:
                    assert change.startswith("create ") and undo.startswith("delete ")
                proposals[(module, task)] = (change, undo)
                click(example, "Add fixed configuration")
                shown = [change, undo] if (module, task) in files | direct or (module, task) == attachment else [change]
                expect(flow.locator("#flowContent > pre")).to_have_text(shown)
                click(flow, "Continue to dry run")
                flow.locator("#flowContent select").first.select_option(label="Single device")
                click(flow, "Choose targets")
                flow.get_by_label("Planned device names or groups").fill("192.0.2.21")
                click(flow, "Repository")
                click(flow, "Review plan")
                expect(flow.locator("#flowError")).to_be_empty()
                expect(flow.locator("#flowContent > pre")).to_have_text(shown)
                if (module, task) in files:
                    if module == "cgnat":
                        expect(flow).to_contain_text("only CGNAT and LTM")
                        assert ("translation-port-range 4000-5000" in change) == (task == "Translation settings")
                    elif module == "lc":
                        expect(flow).to_contain_text("only GTM and LTM at nominal level")
                        expect(flow).to_contain_text("LC must be unprovisioned (level none)")
                        assert flow.locator("#flowContent > pre").first.text_content() == declaration
                        assert flow.locator("#flowContent > pre").last.text_content() == undo
                    elif module == "fps":
                        expect(flow).to_contain_text("only FPS and LTM at nominal level")
                        assert flow.locator("#flowContent > pre").first.text_content() == kind + " { description qa }\n"
                    elif module == "apm":
                        expect(flow).to_contain_text("only APM and LTM at nominal level")
                        assert flow.locator("#flowContent > pre").first.text_content() == declaration
                        assert flow.locator("#flowContent > pre").last.text_content() == undo
                    else:
                        expect(flow).to_contain_text("only ASM and LTM or only APM and LTM")
                    expect(flow).not_to_contain_text("studio-file107-")
                elif (module, task) == attachment:
                    expect(flow).to_contain_text("only ASM and LTM or only APM and LTM")
                    expect(flow).to_contain_text("Rollback after attachment")
                    expect(flow).to_contain_text("pool /Common/qa_origin")
                elif (module, task) in direct:
                    expect(flow).to_contain_text("Recovery after creation")
                    if (module, task) == ("asm", "Policy attachment"):
                        expect(flow).to_contain_text("only ASM and LTM nominal")
                        expect(flow).to_contain_text("Rollback removes the six new service objects before the policy")
                        assert flow.locator("#flowContent > pre").first.text_content() == declaration
                        assert flow.locator("#flowContent > pre").last.text_content() == undo
                        expect(flow).not_to_contain_text("studio-waf107-attachment")
                    elif (module, task) == ("apm", "AAA server"):
                        expect(flow).to_contain_text("only APM and LTM nominal")
                        assert flow.locator("#flowContent > pre").first.text_content() == declaration
                        assert flow.locator("#flowContent > pre").last.text_content() == undo
                        expect(flow).not_to_contain_text("studio-apm107-ldap")
                    elif (module, task) == ("asm", "Signature settings"):
                        expect(flow).to_contain_text("only ASM and LTM nominal")
                        expect(flow).to_contain_text("Signature 200104718 is enabled with staging off")
                        assert flow.locator("#flowContent > pre").first.text_content() == declaration
                        assert flow.locator("#flowContent > pre").last.text_content() == undo
                        expect(flow).not_to_contain_text("studio-waf107-signature")
                    elif module == "asm":
                        assert change == "create asm policy /Common/qa_guard active policy-type security blocking-mode disabled policy-builder disabled encoding utf-8"
                        assert undo == "delete asm policy /Common/qa_guard"
                        expect(flow).to_contain_text("only ASM and LTM nominal")
                    else:
                        assert sha256(change.encode()).hexdigest() == "cd2053464ce88f26f779b162f9f3e28272c874b426ed01258fa00cd7740bf100"
                        assert undo == "delete gtm listener /Common/studio_dns_udp"
                        expect(flow).to_contain_text("only GTM and LTM nominal")
                else:
                    expect(flow).to_contain_text("only APM, ASM and LTM at nominal level")
                expect(flow.get_by_role("button", name="Check on enrolled BIG-IP", exact=True)).to_be_enabled()
                expect(flow.get_by_role("button", name="Approve and deploy")).to_have_count(0)
                expect(flow.get_by_role("button", name="Verify offline")).to_have_count(0)
                page.once("dialog", lambda dialog: dialog.accept())
                click(flow, "Clear plan")
                page.click("#allModules")
            expected = 7 + (2 if files else 0) + (2 if args.carrier_files else 0) + int(args.fps_files) + int(args.link_files) + int(args.request_files) + int(args.attachment) + len(direct)
            assert set(proposals) == fixed and len(set(proposals.values())) == expected
            assert proposals[("afm", "DoS profile")] == proposals[("security", "DoS protection")]
            assert proposals[("apm", "Access policy")] == proposals[("apm", "Access profile")]
            assert proposals[("apm", "Access policy")][0].count("\n") == 1
            print(f"PASS {len(fixed)} explicit VE selections, {len(set(proposals.values()))} distinct review proposals, no deployments", flush=True)
        page.click("#flowClose")
        assert seen == live, seen.symmetric_difference(live)
        print(f"PASS 62 wizard tasks, 36 typed forms, {len(seen)} eligible standalone actions "
              "and schedule status true held", flush=True)

        click(page, "Deployment status")
        click(app, "Check deployment status")
        deadline = time.monotonic() + 160
        while True:
            expect(app).to_contain_text("Set up live deployment")
            if "Bundled local service · Worker ready" in app.inner_text():
                break
            if "Starting worker" not in app.inner_text() or time.monotonic() >= deadline:
                raise RuntimeError("Bundled worker did not become ready")
            page.wait_for_timeout(1400)
            click(app, "Refresh delivery status")
        shot("worker")
        for reason, guidance in [("disconnect", "Check controller enrollment"), ("unavailable", "Check the Temporal worker")]:
            fault = reason
            click(app, "Refresh delivery status")
            expect(app).to_contain_text("Deployment needs attention")
            expect(app).to_contain_text(guidance)
            assert fault is None
            expect(app.get_by_role("button", name="Enroll this BIG-IP")).to_have_count(0)
            click(app, "Check deployment status")
            expect(app).to_contain_text("Worker ready")
        click(app, "Back to Studio")
        page.on("dialog", lambda d: d.accept())
        page.click("#access")
        expect(page.locator("#access")).to_have_text("Sign in")
        assert requests[0:2] == ["api/session", "api/state"] and requests[-1] == "api/logout"
        assert requests.count("api/deployment/status") >= 5
        assert not failures, failures
        print("PASS worker ready, simulated network reset and service errors, refresh, sign-out", flush=True)
        browser.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", choices=("windows", "linux", "docker"))
    parser.add_argument("package", help="Extracted package directory or local image tag")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--check-linked-record", action="store_true", help="Require the 1.07 APM worked example and draft separation")
    parser.add_argument("--udp-files", action="store_true", help="Require the fixed UDP listener")
    parser.add_argument("--waft-files", action="store_true", help="Require the fixed unattached transparent WAF policy")
    parser.add_argument("--wafgraph-files", action="store_true", help="Require the fixed transparent WAF policy and service attachment")
    parser.add_argument("--ldap-files", action="store_true", help="Require the fixed detached AAA server")
    parser.add_argument("--wafsig-files", action="store_true", help="Require the fixed new signature policy")
    parser.add_argument("--link-files", action="store_true", help="Require the fixed data center and Link Controller link pair")
    parser.add_argument("--request-files", action="store_true", help="Require the fixed detached APM reject-only policy")
    parser.add_argument("--fps-files", action="store_true", help="Require the fixed detached FPS profile selection")
    parser.add_argument("--attachment", action="store_true", help="Require the fixed return-only iRule attachment")
    parser.add_argument("--carrier-files", action="store_true", help="Require both fixed CGNAT pool selections")
    parser.add_argument("--paired-files", action="store_true", help="Also require the paired file selections with --ve107")
    parser.add_argument("--ve107", action="store_true", help="Check all nine fixed VE selections through enrolled review availability")
    parser.add_argument("--node", default="node", help="Node 24 path for Linux")
    parser.add_argument("--wsl-docker-root", action="store_true", help="Use the WSL root Docker client, keeping the container unprivileged")
    parser.add_argument("--screenshots", help="Optional synthetic screenshots directory")
    args = parser.parse_args()
    if args.attachment and not args.ve107:
        parser.error("--attachment requires --ve107")
    if (args.udp_files or args.waft_files or args.wafgraph_files or args.wafsig_files or args.ldap_files) and not args.ve107:
        parser.error("--udp-files, --waft-files, --wafgraph-files and --wafsig-files or --ldap-files require --ve107")
    if args.link_files and not args.paired_files:
        parser.error("--link-files requires --paired-files")
    if args.request_files and not args.paired_files:
        parser.error("--request-files requires --paired-files")
    if args.fps_files and not args.paired_files:
        parser.error("--fps-files requires --paired-files")
    if args.carrier_files and not args.paired_files:
        parser.error("--carrier-files requires --paired-files")
    if args.paired_files and not args.ve107:
        parser.error("--paired-files requires --ve107")
    if not 18000 <= args.port <= 60000 or not __debug__:
        parser.error("Use a dedicated port between 18000 and 60000 and enable Python assertions")
    proc, lines, read_token, additional, modules = controller(args)
    try:
        line = lines.get(timeout=35)
        prefix = "Sign in with the local Studio token from "
        if not line.startswith(prefix):
            raise RuntimeError("Controller did not start")
        path = line[len(prefix):]
        if not re.search(r"[/\\]studio-ui106-[a-zA-Z0-9]+[/\\]private[/\\]\.insight-studio-controller[/\\]operator\.token$", path):
            raise RuntimeError("Controller did not select a disposable home")
        if "http://localhost:" + str(args.port) + " " not in lines.get(timeout=25):
            raise RuntimeError("Controller did not bind the test port")
        token = read_token(path).strip()
        if not re.fullmatch(r"[a-f0-9]{64}", token):
            raise RuntimeError("Invalid disposable controller token")
        # WSL can start forwarding loopback ports just after the Linux socket
        # begins listening. Retry only this read-only readiness probe.
        for attempt in range(40):
            check = HTTPConnection("127.0.0.1", args.port, timeout=1)
            try:
                check.request("GET", "/readyz")
                if check.getresponse().status == 200:
                    break
            except OSError:
                pass
            finally:
                check.close()
            time.sleep(.25)
        else:
            raise RuntimeError("Disposable controller loopback port unavailable")
        walkthrough(args, token, additional, modules)
    finally:
        if proc.poll() is None:
            proc.stdin.write("STOP\n")
            proc.stdin.close()
        outcome = proc.wait(timeout=60)
        if outcome != 0:
            raise RuntimeError("Controller failed to start or cleanly shut down, exit " + str(outcome))
        print("PASS disposable controller shutdown and cleanup", flush=True)


if __name__ == "__main__":
    main()
