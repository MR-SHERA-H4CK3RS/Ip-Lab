"""IP Awareness Lab: shows a visitor the address this server observes."""
import hashlib
import hmac
import ipaddress
import json
import logging
import secrets
import threading
import time
import urllib.request
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from flask import (Flask, abort, jsonify, redirect, render_template_string,
                   request, send_from_directory, session)
from werkzeug.middleware.proxy_fix import ProxyFix

import config

ROOT = Path(__file__).resolve().parent
app = Flask(__name__, static_folder=None)
app.config.update(
    SECRET_KEY=config.SECRET_KEY, MAX_CONTENT_LENGTH=4096,
    SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=config.COOKIE_SECURE,
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_ip(value):
    """Return a validated address object, or None. Never guesses."""
    try:
        ip = ipaddress.ip_address((value or "").strip().split("%")[0])
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def classify(ip):
    if ip.is_loopback:
        return "Loopback (this device)"
    if ip.is_link_local:
        return "Link-local"
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return "Carrier-grade NAT (shared)"
    if ip.is_global:
        return "Public"
    if ip.is_private:
        return "Private or special-use"
    return "Reserved"


# ---------- trusted proxy verification ----------
_tunnels = {"expires": 0.0, "hosts": set()}


def ngrok_hosts():
    """Ask the LOCAL ngrok agent which HTTPS hosts forward to our port."""
    if time.monotonic() < _tunnels["expires"]:
        return _tunnels["hosts"]
    hosts = set()
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(config.NGROK_API_URL, timeout=2) as reply:
            for tunnel in json.load(reply)["tunnels"]:
                public = urlsplit(tunnel["public_url"])
                addr = tunnel["config"]["addr"]
                target = urlsplit(addr if "//" in addr else "//" + addr)
                if (public.scheme == "https" and target.port == config.PORT
                        and target.hostname in ("localhost", "127.0.0.1")):
                    hosts.add(public.netloc.lower())
    except (OSError, ValueError, KeyError, TypeError):
        hosts = set()
    _tunnels.update(hosts=hosts, expires=time.monotonic() + (15 if hosts else 3))
    return hosts


class TrustedProxy:
    """Apply ProxyFix to a request only after every trust check passes."""

    def __init__(self, wsgi_app):
        self.direct = wsgi_app
        self.proxied = ProxyFix(wsgi_app, x_for=1, x_proto=1)

    def __call__(self, environ, start_response):
        reason = self.check(environ)
        environ["iplab.verified"] = reason is None
        environ["iplab.reason"] = reason or ""
        handler = self.proxied if reason is None else self.direct
        return handler(environ, start_response)

    def check(self, environ):
        """Return None if trusted, else why it is not."""
        if config.TRUSTED_PROXY_COUNT != 1:
            return "Proxy trust is disabled."
        peer = parse_ip(environ.get("REMOTE_ADDR"))
        if not peer or not peer.is_loopback:
            return "The request did not come from a local proxy agent."
        forwarded = environ.get("HTTP_X_FORWARDED_FOR", "")
        if not parse_ip(forwarded.split(",")[-1]):
            return "No valid forwarded address was supplied."
        if environ.get("HTTP_X_FORWARDED_PROTO") != "https":
            return "The forwarded protocol is not HTTPS."
        if environ.get("HTTP_HOST", "").lower() not in ngrok_hosts():
            return "The host does not match a tunnel reported by the local ngrok agent."
        return None


app.wsgi_app = TrustedProxy(app.wsgi_app)

# ---------- in-memory throttling and metrics (no IP addresses kept) ----------
lock = threading.Lock()
rate_key = secrets.token_bytes(32)
hits = {}
counts = Counter()
events = deque(maxlen=50)
admin_sessions = {}


def limited(bucket, limit, window=60):
    # Keys are keyed hashes held in RAM only, and expire after the window.
    digest = hmac.new(rate_key, (request.remote_addr or "?").encode(), hashlib.sha256).digest()
    cutoff = time.monotonic() - window
    with lock:
        for key in [k for k, q in hits.items() if q[-1] < cutoff]:
            del hits[key]
        if len(hits) >= 5000 and (bucket, digest) not in hits:
            return True
        queue = hits.setdefault((bucket, digest), deque())
        while queue and queue[0] < cutoff:
            queue.popleft()
        if len(queue) >= limit:
            return True
        queue.append(time.monotonic())
    return False


def record(outcome):
    with lock:
        counts[outcome] += 1
        events.appendleft((now(), outcome))


@app.after_request
def secure_headers(response):
    response.headers.update({
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; "
                                   "base-uri 'none'; form-action 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
        "Cache-Control": "no-store",
    })
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=86400"
    return response


# ---------- public routes ----------
@app.get("/")
def index():
    return send_from_directory(ROOT, "index.html")


@app.get("/style.css")
def css():
    return send_from_directory(ROOT, "style.css")


@app.get("/script.js")
def js():
    return send_from_directory(ROOT, "script.js")


@app.get("/api/detect")
def detect():
    if limited("detect", 30):
        return jsonify(status="error", message="Too many requests. Wait a minute."), 429
    verified = request.environ["iplab.verified"]
    ip = parse_ip(request.remote_addr)
    base = {"timestamp": now(), "protocol": request.scheme.upper(),
            "proxy_verified": verified}
    if ip is None:
        record("unavailable")
        return jsonify(**base, status="unavailable",
                       message="The client address could not be determined."), 503
    if verified:
        source = "Client address forwarded by the verified local ngrok agent"
        explanation = ("ngrok accepted the connection and added the address it saw to "
                       "X-Forwarded-For. This server checked the agent's tunnel first.")
    else:
        source = "Direct TCP peer address"
        explanation = ("This is the other end of the connection to the server. "
                       "Forwarding headers were ignored. " + request.environ["iplab.reason"])
        if config.TRUSTED_PROXY_COUNT:
            explanation += " It may be a proxy, not your own address."
    record("success")
    return jsonify(**base, status="success", ip=str(ip), version=f"IPv{ip.version}",
                   classification=classify(ip), is_public=ip.is_global,
                   source=source, explanation=explanation)


# ---------- admin ----------
ADMIN_PAGE = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Lab admin</title><link rel="stylesheet" href="/style.css"><main>
<h1>Lab admin</h1>{% if error %}<p role="alert">{{ error }}</p>{% endif %}
{% if not enabled %}<p>Admin is disabled. Set ADMIN_PASSWORD (10+ characters) and restart.</p>
{% elif not authed %}<form method="post" action="/admin/login" class="panel">
<input type="hidden" name="csrf" value="{{ csrf }}">
<label>Username <input name="username" autocomplete="username" required></label>
<label>Password <input name="password" type="password" autocomplete="current-password" required></label>
<button>Log in</button></form>
{% else %}<section class="panel"><p>Detected: {{ counts['success'] }}.
Unavailable: {{ counts['unavailable'] }}.</p><h2>Recent events (UTC)</h2>
<ul>{% for when, what in events %}<li>{{ when }} {{ what }}</li>
{% else %}<li>No events yet.</li>{% endfor %}</ul></section>
{% for action, label in [('clear','Clear metrics'),('logout','Log out')] %}
<form method="post" action="/admin/{{ action }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<button>{{ label }}</button></form>{% endfor %}{% endif %}</main></html>"""


def is_admin():
    return admin_sessions.get(session.get("sid"), 0) > time.time()


def admin_page(error=None, code=200):
    session.setdefault("csrf", secrets.token_urlsafe(32))
    with lock:
        snapshot = (Counter(counts), list(events))
    return render_template_string(
        ADMIN_PAGE, error=error, csrf=session["csrf"], authed=is_admin(),
        enabled=len(config.ADMIN_PASSWORD) >= 10,
        counts=snapshot[0], events=snapshot[1]), code


def check_csrf():
    expected = session.get("csrf", "")
    if not expected or not hmac.compare_digest(
            expected.encode(), request.form.get("csrf", "").encode()):
        abort(400)


def require_admin():
    if not is_admin():
        abort(401)
    check_csrf()


@app.get("/admin")
def admin():
    return admin_page()


@app.post("/admin/login")
def login():
    if limited("login", 5, 300):
        return admin_page("Too many attempts. Wait 5 minutes.", 429)
    check_csrf()
    user_ok = hmac.compare_digest(request.form.get("username", "").encode(),
                                  config.ADMIN_USERNAME.encode())
    pass_ok = hmac.compare_digest(request.form.get("password", "").encode(),
                                  config.ADMIN_PASSWORD.encode())
    if not (len(config.ADMIN_PASSWORD) >= 10 and user_ok and pass_ok):
        return admin_page("Login failed.", 401)
    session.clear()
    session.permanent = True
    session["sid"] = secrets.token_urlsafe(32)
    admin_sessions[session["sid"]] = time.time() + 1800
    return redirect("/admin", 303)


@app.get("/admin/metrics")
def metrics():
    if not is_admin():
        abort(401)
    with lock:
        return jsonify(counts=dict(counts), events=list(events))


@app.post("/admin/clear")
def clear():
    require_admin()
    with lock:
        counts.clear()
        events.clear()
    return redirect("/admin", 303)


@app.post("/admin/logout")
def logout():
    require_admin()
    admin_sessions.pop(session.get("sid"), None)
    session.clear()
    return redirect("/admin", 303)


if __name__ == "__main__":
    from waitress import serve

    logging.basicConfig(level=logging.WARNING)
    mode = "ngrok proxy (verified per request)" if config.TRUSTED_PROXY_COUNT else "direct"
    print(f"IP Awareness Lab on http://{config.HOST}:{config.PORT}  mode: {mode}")
    # Waitress writes no access log. Header filtering is done by TrustedProxy.
    serve(app, host=config.HOST, port=config.PORT, clear_untrusted_proxy_headers=False)
