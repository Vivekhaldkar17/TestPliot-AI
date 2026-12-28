import base64, json
from datetime import datetime
from urllib.parse import urljoin
from playwright.sync_api import sync_playwright
from scanner import make_guard
from store import db

CHECKS = {"load": ("Page loads successfully", "Critical", "HTTP status below 400"),
          "console": ("No JavaScript errors", "High", "Console has no errors"),
          "mobile": ("Fits a 375px screen", "Medium", "No horizontal scrolling"),
          "email": ("Negative: invalid email is rejected", "Medium", "Field is marked invalid"),
          "required": ("Edge: empty required field is rejected", "Medium", "Field is marked invalid"),
          "notfound": ("Negative: unknown address returns an error", "Low", "HTTP 404 or 410")}

def build(pages):
    cases = []
    for p in pages:
        for kind, (title, priority, expected) in CHECKS.items():
            cases.append(dict(id=f"TC-{len(cases)+1:03}", kind=kind, url=p["url"], description=title,
                              priority=priority, expected=expected, status="Not run", detail="", shot=""))
    return cases

def check(page, case):
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: m.type == "error" and "BLOCKED_BY_CLIENT" not in m.text and errors.append(m.text))
    if case["kind"] == "mobile":
        page.set_viewport_size({"width": 375, "height": 740})
    r = page.goto(case["url"], timeout=20000)
    page.wait_for_timeout(500)
    if case["kind"] == "load":
        return not r or r.status < 400, f"Status {r.status if r else 'unknown'}"
    if case["kind"] == "console":
        return not errors, errors[0][:250] if errors else "No errors"
    if case["kind"] == "mobile":
        width = page.evaluate("document.documentElement.scrollWidth")
        return width <= 380, f"Page width {width}px"
    if case["kind"] == "notfound":
        r = page.goto(urljoin(case["url"], "/testpilot-missing-page-check"), timeout=20000)
        return bool(r) and r.status in (404, 410), f"Status {r.status if r else 'unknown'}"
    if case["kind"] == "required":
        field = page.locator("input[required]:not([type=checkbox]):not([type=radio]):not([type=file]):visible:enabled, textarea[required]:visible:enabled").first
        if not field.count():
            return None, "No required text field on this page"
        field.fill("")
        return not field.evaluate("e=>e.checkValidity()"), "Left the field empty"
    field = page.locator("input[type=email]:visible:enabled").first
    if not field.count():
        return None, "No email field on this page"
    field.fill("not-an-email")
    return not field.evaluate("e=>e.checkValidity()"), "Entered not-an-email"

def execute(run_id):
    data = json.loads(db("select data from runs where id=?", (run_id,))[0][0])
    def save():
        db("update runs set data=? where id=?", (json.dumps(data), run_id))
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            data["log"] = []
            for case in data["plan"]:
                ctx = browser.new_context(service_workers="block")
                make_guard(ctx)
                page = ctx.new_page()
                try:
                    ok, case["detail"] = check(page, case)
                    case["status"] = "Skipped" if ok is None else "Passed" if ok else "Failed"
                except Exception as e:
                    case["status"], case["detail"] = "Failed", str(e)[:250]
                if case["status"] == "Failed":
                    try:
                        case["shot"] = base64.b64encode(page.screenshot(type="jpeg", quality=50)).decode()
                    except Exception:
                        pass
                ctx.close()
                data["log"].append(f"{datetime.now():%H:%M:%S} {case['id']} {case['status']}: {case['detail']}")
                save()
        data["execution"] = "done"
    except Exception as e:
        data["execution"] = "failed: " + str(e)[:200]
    save()
