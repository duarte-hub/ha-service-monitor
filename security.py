"""Access control and input validation for Farol."""
import hmac
import ipaddress
import logging
import os
import re
import secrets
import threading
import time
from urllib.parse import urlsplit

from flask import Response, jsonify, request

log = logging.getLogger("farol")

SYNC_HEADER = "X-Farol-Sync-Key"
_SYNC_PATHS = {"/api/sync/export", "/api/sync/import"}
_PUBLIC_PATHS = {"/api/health"}          # Docker healthcheck and peer failover
_LOCAL_SUFFIXES = (".local", ".lan", ".home.arpa", ".internal")
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

_FAIL_LIMIT = 10        # failed logins per client…
_FAIL_WINDOW = 300      # …in this many seconds
_failures: dict = {}
_failures_lock = threading.Lock()

ALERT_MODES = {"default", "push_critical", "push_normal", "email", "none"}


# ── Validators ───────────────────────────────────────────────────────────────
def is_ipv4(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def is_host(value) -> bool:
    """IPv4 address or hostname. Never starts with '-', so it can't become a CLI option."""
    return (isinstance(value, str)
            and re.fullmatch(r"[A-Za-z0-9_]([A-Za-z0-9_.-]{0,252})", value) is not None)


def is_scan_network(value) -> bool:
    """A single IPv4 address or a CIDR no larger than /16."""
    if not isinstance(value, str) or not re.fullmatch(r"[0-9./]+", value):
        return False
    try:
        return ipaddress.IPv4Network(value, strict=False).prefixlen >= 16
    except ValueError:
        return False


def is_port_spec(value) -> bool:
    """nmap port list such as '22,80,8000-8100' (empty disables the port scan)."""
    if not isinstance(value, str):
        return False
    spec = value.strip()
    if not spec:
        return True
    if not re.fullmatch(r"\d{1,5}(-\d{1,5})?(\s*,\s*\d{1,5}(-\d{1,5})?)*", spec):
        return False
    return all(1 <= int(n) <= 65535 for n in re.findall(r"\d+", spec))


def is_port_number(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535


def is_http_url(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parts = urlsplit(value)
        return parts.scheme in ("http", "https") and bool(parts.hostname)
    except ValueError:
        return False


def clean_device_fields(data: dict) -> tuple[dict, list]:
    """Return (valid user-editable device fields, names of rejected fields)."""
    clean, bad = {}, []
    checks = {
        "name":       lambda v: isinstance(v, str) and len(v) <= 100,
        "monitored":  lambda v: isinstance(v, bool),
        "ports":      lambda v: isinstance(v, list) and len(v) <= 200 and all(map(is_port_number, v)),
        "alert_mode": lambda v: v in ALERT_MODES,
    }
    for key, check in checks.items():
        if key in data:
            try:
                ok = check(data[key])
            except TypeError:
                ok = False
            if ok:
                clean[key] = data[key]
            else:
                bad.append(key)
    return clean, bad


# ── Request guards ───────────────────────────────────────────────────────────
def host_allowed(host_header: str, extra: set) -> bool:
    """Reject unknown public hostnames, which is how DNS rebinding reaches LAN apps."""
    try:
        host = (urlsplit("//" + host_header).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return "." not in host or host.endswith(_LOCAL_SUFFIXES) or host in extra


def _same_origin() -> bool:
    """Block state-changing requests that a browser sends on behalf of another site."""
    site = request.headers.get("Sec-Fetch-Site")
    if site:
        return site in ("same-origin", "none")
    origin = request.headers.get("Origin")
    if origin:
        return urlsplit(origin).netloc.lower() == request.host.lower()
    return True  # not a browser (curl, scripts); these have no ambient credentials


def _matches(supplied: str, expected: str) -> bool:
    return hmac.compare_digest(supplied.encode(), expected.encode())


def _throttled(client: str) -> bool:
    cutoff = time.monotonic() - _FAIL_WINDOW
    with _failures_lock:
        recent = [t for t in _failures.get(client, []) if t > cutoff]
        if recent:
            _failures[client] = recent
        else:
            _failures.pop(client, None)
        return len(recent) >= _FAIL_LIMIT


def _record_failure(client: str) -> None:
    with _failures_lock:
        _failures.setdefault(client, []).append(time.monotonic())


def load_password(data_dir: str) -> str:
    """FAROL_PASSWORD if set, otherwise a random password kept in the data directory."""
    password = os.environ.get("FAROL_PASSWORD", "")
    if password:
        return password
    path = os.path.join(data_dir, "auth_password")
    try:
        with open(path) as fh:
            password = fh.read().strip()
        if password:
            print(f"Farol login: password is stored in {path}", flush=True)
            return password
    except FileNotFoundError:
        pass
    password = secrets.token_urlsafe(18)
    try:
        os.makedirs(data_dir, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(password + "\n")
        where = f"saved to {path}"
    except OSError as e:
        where = f"NOT saved ({e}); it will change on restart"
    # print(), not log(): keeps the password out of the in-app log viewer
    print(f"Farol login: generated password {password} ({where})", flush=True)
    return password


def init_app(app, data_dir: str, get_sync_key) -> None:
    username = os.environ.get("FAROL_USERNAME", "admin")
    password = load_password(data_dir)
    extra_hosts = {h.strip().lower() for h in os.environ.get("ALLOWED_HOSTS", "").split(",") if h.strip()}
    app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

    @app.before_request
    def _guard():
        if request.path in _PUBLIC_PATHS:
            return None
        if not host_allowed(request.host, extra_hosts):
            log.warning("Rejected request for unknown host %r", request.host)
            return Response("Unknown hostname. Add it to the ALLOWED_HOSTS environment variable.", 403)
        client = request.remote_addr or "?"
        if _throttled(client):
            return Response("Too many failed attempts. Try again in a few minutes.", 429)

        # Instance-to-instance sync uses its own key, never the browser login
        if request.path in _SYNC_PATHS:
            key, supplied = get_sync_key(), request.headers.get(SYNC_HEADER, "")
            if key and supplied and _matches(supplied, key):
                return None
            if supplied:
                _record_failure(client)
            return jsonify({"ok": False, "error": "Missing or wrong sync key"}), 401

        auth = request.authorization
        if not (auth and auth.type == "basic"
                and _matches(auth.username or "", username)
                and _matches(auth.password or "", password)):
            if auth:
                _record_failure(client)
            return Response("Login required", 401, {"WWW-Authenticate": 'Basic realm="Farol"'})
        if request.method not in _SAFE_METHODS and not _same_origin():
            return jsonify({"ok": False, "error": "Cross-site request blocked"}), 403
        return None

    @app.after_request
    def _headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if request.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
