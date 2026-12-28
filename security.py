import ipaddress, os, re, socket
from urllib.parse import urljoin, urlparse

def safe(url):
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return False
    if os.getenv("ALLOW_PRIVATE") == "1":
        return True
    try:
        return all(ipaddress.ip_address(i[4][0]).is_global for i in socket.getaddrinfo(u.hostname, None))
    except (OSError, ValueError):
        return False

def safe_status(ctx, url):
    """Follow redirects one hop at a time, validating every target."""
    for _ in range(6):
        if not safe(url):
            raise ValueError("Blocked address")
        r = ctx.request.get(url, max_redirects=0, timeout=10000)
        if not (300 <= r.status < 400 and "location" in r.headers):
            return r.status
        url = urljoin(url, r.headers["location"])
    raise ValueError("Too many redirects")

HEADERS = {"content-security-policy": "Medium", "x-content-type-options": "Low", "x-frame-options": "Low", "referrer-policy": "Low"}
SECRET = re.compile(r"AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{32,}|-----BEGIN [A-Z ]*PRIVATE KEY-----")

def findings(url, headers, html, cookies, first):
    """Passive checks on what was already received. Returns (ok, title, severity, evidence, fix, confidence)."""
    out = [(not SECRET.search(html), "Possible secret in page source", "Critical", "A key-like pattern was found (value hidden)",
            "Remove it from the page and rotate the key.", "Suspected")]
    if first:
        https = url.startswith("https:")
        out.append((https, "Site not served over HTTPS", "High", "Page URL uses HTTP", "Serve over HTTPS and redirect HTTP.", "Confirmed"))
        wanted = dict(HEADERS, **({"strict-transport-security": "Medium"} if https else {}))
        for name, sev in wanted.items():
            ok = name in headers or (name == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", ""))
            out.append((ok, f"Missing {name} header", sev, "Header absent from the response", f"Set the {name} header.", "Confirmed"))
        for c in cookies:
            ok = c["httpOnly"] and (c["secure"] or not https)
            out.append((ok, f"Cookie '{c['name'][:30]}' lacks protective flags", "Low", "HttpOnly or Secure is not set",
                        "Set HttpOnly and Secure unless scripts need the cookie.", "Suspected"))
    return out
