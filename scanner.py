import base64, hashlib, json
from urllib.parse import urldefrag, urljoin, urlparse
from playwright.sync_api import sync_playwright
from security import findings, safe, safe_status
from store import db

RISKY = ("delete", "remove", "pay", "buy", "order", "logout", "log out", "sign out", "send", "submit", "confirm", "reset")

def make_guard(ctx):
    def guard(route):
        # Read-only testing: block every request that could change data.
        if route.request.method in ("GET", "HEAD", "OPTIONS"):
            try:
                if not safe(route.request.url):
                    return route.abort("blockedbyclient")
                r = route.fetch(max_redirects=0)
                if 300 <= r.status < 400 and "location" in r.headers:
                    safe_status(ctx, urljoin(route.request.url, r.headers["location"]))
                route.fulfill(response=r)
            except Exception:
                route.abort("blockedbyclient")
        else:
            route.abort("blockedbyclient")
    ctx.route("**/*", guard)
    ctx.route_web_socket("**/*", lambda ws: ws.close())

def scan(run_id, start, max_pages):
    res = {"pages": [], "bugs": {}, "tests": 0, "failed": 0, "error": ""}
    host = urlparse(start).netloc
    created = json.loads(db("select data from runs where id=?", (run_id,))[0][0]).get("created", "")

    def save(status):
        res.setdefault("created", created)
        db("update runs set status=?, data=? where id=?", (status, json.dumps(res), run_id))

    def bug(page, url, title, sev, actual, expected, fix, steps, category="Functional", confidence="Confirmed"):
        bid = "BUG-" + hashlib.sha1(f"{url}|{title}|{actual}".encode()).hexdigest()[:8]
        if bid in res["bugs"]:
            return
        try:
            shot = base64.b64encode(page.screenshot(type="jpeg", quality=50)).decode()
        except Exception:
            shot = ""
        res["bugs"][bid] = dict(id=bid, url=url, title=title, severity=sev, actual=actual,
            expected=expected, fix=fix, steps=steps, shot=shot, category=category,
            confidence="Suspected" if "may " in title or "no visible effect" in title else confidence)

    def check(ok):
        res["tests"] += 1
        res["failed"] += not ok
        return ok

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            ctx = browser.new_context(service_workers="block")
            make_guard(ctx)
            queue, seen, links = [start], set(), {}
            while queue and len(res["pages"]) < max_pages:
                url = queue.pop(0)
                if url in seen:
                    continue
                seen.add(url)
                page = ctx.new_page()
                page.set_default_timeout(8000)
                errors = []
                page.on("console", lambda m: m.type == "error" and "BLOCKED_BY_CLIENT" not in m.text and errors.append(m.text))
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.on("dialog", lambda d: d.dismiss())
                try:
                    r = page.goto(url, wait_until="load", timeout=20000)
                    page.wait_for_timeout(800)
                except Exception as e:
                    check(False)
                    bug(page, url, "Page fails to load", "Critical", str(e)[:200], "Page loads", "Check server, DNS and redirects.", [f"Open {url}"])
                    page.close()
                    continue
                if urlparse(page.url).netloc != host:
                    page.close()
                    continue
                res["pages"].append({"url": url, "title": page.title(), "fields": page.locator("input,textarea,select").count(), "buttons": page.locator("button").count()})
                if not check(not r or r.status < 400):
                    bug(page, url, f"HTTP {r.status} response", "Critical" if r.status >= 500 else "High",
                        f"Server returned {r.status}", "Status below 400", "Fix the route or the link pointing to it.", [f"Open {url}"])
                if r:
                    for ok, title, sev, actual, fix, conf in findings(page.url, r.headers, page.content(), ctx.cookies(), len(res["pages"]) == 1):
                        if not check(ok):
                            bug(page, url, title, sev, actual, "Secure configuration", fix, [f"Open {url}", "Inspect the response and page source"], "Security", conf)
                if not check(not errors):
                    bug(page, url, "JavaScript console error", "Medium", errors[0][:250], "No console errors",
                        "Trace the error in browser developer tools.", [f"Open {url}", "Open the console"])
                for href in page.eval_on_selector_all("a[href]", "a=>a.map(x=>x.href)"):
                    href = urldefrag(href)[0]
                    if urlparse(href).netloc == host and urlparse(href).scheme in ("http", "https") \
                            and not any(w in href.lower() for w in RISKY):
                        links.setdefault(href, url)
                        queue.append(href)
                # Form validation, checked in the browser without submitting.
                for sel, value, label in (("input[type=email]", "not-an-email", "Invalid email accepted"),
                                          ("input[required],textarea[required]", "", "Empty required field accepted")):
                    for el in page.query_selector_all(sel)[:5]:
                        if not el.is_editable() or el.get_attribute("type") in ("checkbox", "radio", "file"):
                            continue
                        el.fill(value)
                        if not check(not el.evaluate("e=>e.checkValidity()")):
                            bug(page, url, label, "Medium", f"Field accepts '{value}'", "Field is marked invalid",
                                "Add client and server validation.", [f"Open {url}", f"Enter '{value}' in the field"])
                page.set_viewport_size({"width": 375, "height": 740})
                wide = page.evaluate("document.documentElement.scrollWidth")
                if not check(wide <= 380):
                    bug(page, url, "Horizontal overflow on mobile", "Low", f"Page is {wide}px wide at 375px",
                        "No sideways scrolling", "Use fluid widths and max-width:100%.", [f"Open {url} at 375px width"])
                page.set_viewport_size({"width": 1280, "height": 720})
                # Buttons outside forms: click each on a fresh load and look for any effect.
                buttons = "button:not(form button):visible:enabled"
                for i in range(min(page.locator(buttons).count(), 6)):
                    try:
                        page.goto(url)
                        b = page.locator(buttons).nth(i)
                        name = b.inner_text().strip()
                        if not name or any(w in name.lower() for w in RISKY):
                            continue
                        b.hover()
                        page.wait_for_timeout(500)
                        page.evaluate("window.__m=0;new MutationObserver(()=>__m++).observe(document,{subtree:true,childList:true,attributes:true,characterData:true})")
                        page.wait_for_timeout(1000)
                        if page.evaluate("window.__m"):
                            continue  # page changes by itself, so a click result would be unreliable
                        seen_fx = []
                        for ev in ("request", "popup", "dialog", "download", "filechooser"):
                            page.on(ev, seen_fx.append)
                        state = "[location.href,scrollX,scrollY,[...document.querySelectorAll('input')].map(x=>x.checked+x.value).join()]"
                        before = page.evaluate(state)
                        b.click()
                        page.wait_for_timeout(2000)
                        ok = bool(seen_fx) or page.evaluate(state) != before or page.evaluate("window.__m||0") > 0
                        for ev in ("request", "popup", "dialog", "download", "filechooser"):
                            page.remove_listener(ev, seen_fx.append)
                        if not check(ok):
                            bug(page, url, f"Button '{name[:40]}' had no visible effect", "Low", "No change detected within 2 seconds",
                                "Visible response to the click", "Verify manually, then check the click handler.", [f"Open {url}", f"Click '{name[:40]}'"])
                    except Exception:
                        pass
                page.close()
                save("running")
            page = ctx.new_page()
            for href, source in [(h, s) for h, s in links.items() if h not in seen][:40]:
                try:
                    code = safe_status(ctx, href)
                except ValueError:
                    continue
                except Exception:
                    code = 0
                if not check(0 < code < 400):
                    page.goto(source)
                    bug(page, source, "Broken link", "High", f"{href} returned {code or 'no response'}",
                        "Link resolves", "Update or remove the link.", [f"Open {source}", f"Follow {href}"])
            browser.close()
        save("done")
    except Exception as e:
        res["error"] = str(e)[:500]
        save("failed")

