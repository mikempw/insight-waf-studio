"""Mock only the deployment endpoints of a disposable Windows controller.

Run with the path to the extracted Insight Studio folder. Requires Chrome,
Playwright and the qa-ui106 launcher. Does not enroll a BIG-IP.
"""
import importlib.util
from pathlib import Path
import re
import sys
from types import SimpleNamespace


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


driver = load("ui-live106")
launcher = load("qa-ui106")
args = SimpleNamespace(runtime="windows", port=19631, package=sys.argv[1])
receipt = "a" * 64
controller = {"management": driver.HOST, "service": driver.SERVICE, "probeChanges": False}
plan = {**controller, "change": driver.CHANGE, "undo": driver.UNDO, "receipt": receipt}
ready = {"mode": "LOCAL", "state": "READY", "last": None}


def mock(step, index):
    if step == "deployment/status":
        delivery = dict(ready)
        if index == 6:
            delivery["last"] = {"op": "rollback", "stage": "RESTORED", "created": 1000000}
        return {**controller, "status": "AVAILABLE", "delivery": delivery}
    if step == "deployment/review":
        return {**plan, "status": "REVIEWED", "risks": [], "delivery": ready}
    if step == "deployment/deploy":
        return {**plan, "status": "RETAINED"}
    if step == "deployment/rollback":
        return {**controller, "status": "RESTORED", "receipt": receipt}
    raise RuntimeError("Invalid test action")


def test_browser():
    proc, lines, read_token = launcher.controller(args)
    try:
        line = lines.get(timeout=35)
        prefix = "Sign in with the local Studio token from "
        driver.check(line.startswith(prefix))
        path = line[len(prefix):]
        driver.check(re.search(r"[/\\]studio-ui106-[a-zA-Z0-9]+[/\\]private[/\\]\.insight-studio-controller[/\\]operator\.token$", path))
        driver.check("http://localhost:" + str(args.port) + " " in lines.get(timeout=25))
        token = read_token(path).strip()
        driver.check(re.fullmatch(r"[a-f0-9]{64}", token))
        driver.walk(args.port, token, mock)
    finally:
        if proc.poll() is None:
            proc.stdin.write("STOP\n")
            proc.stdin.close()
        driver.check(proc.wait(timeout=60) == 0)


try:
    test_browser()
except Exception as error:
    frame = error.__traceback__
    location = None
    while frame:
        if frame.tb_frame.f_code.co_filename == driver.__file__:
            location = frame.tb_lineno
        frame = frame.tb_next
    print("Synthetic browser trial stopped at", driver.phase, "line", location, file=sys.stderr)
    sys.exit(1)
print("PASS Chrome walkthrough with synthetic deployment endpoints and fresh profile")
