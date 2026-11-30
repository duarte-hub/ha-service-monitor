"""Access control and input validation for Farol."""
import hmac
import ipaddress
import logging
import os
import re
import threading
import time
from urllib.parse import urlsplit

from flask import Response, jsonify, request

log = logging.getLogger("farol")

SYNC_HEADER = "X-Farol-Sync-Key"
_SYNC_PATHS = {"/api/sync/export", "/api/sync/import", "/api/sync/fingerprint"}
_PUBLIC_PATHS = {"/api/health"}          # Docker healthcheck and peer failover
_LOCAL_SUFFIXES = (".local", ".lan", ".home.arpa", ".internal")
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

_FAIL_LIMIT = 10        # wrong sync keys per client…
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


def origin_of(url) -> str:
    """'scheme://host[:port]' for an http(s) URL, or '' if it isn't safe to put in a header."""
    if not is_http_url(url):
        return ""
    parts = urlsplit(url.strip())
    origin = f"{parts.scheme}://{parts.netloc.rsplit('@', 1)[-1]}".lower()
    return origin if re.fullmatch(r"https?://[a-z0-9_.\-\[\]:]+", origin) else ""


def frame_policy(urls) -> str:
    """CSP naming who may show Farol in a frame: itself plus the given addresses."""
    origins = dict.fromkeys(filter(None, map(origin_of, urls)))
    return " ".join(["frame-ancestors", "'self'", *origins])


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
    return True  # not a browser (curl, scripts), so no other website is involved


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


def init_app(app, get_sync_key, get_ha_url) -> None:
    # Home Assistant addresses allowed to embed Farol, besides the configured HA_URL
    extra_frames = ["http://homeassistant.local:8123",
                    *os.environ.get("FRAME_ANCESTORS", "").replace(",", " ").split()]
    extra_hosts = {h.strip().lower() for h in os.environ.get("ALLOWED_HOSTS", "").split(",") if h.strip()}
    app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

    @app.before_request
    def _guard():
        if request.path in _PUBLIC_PATHS:
            return None
        if not host_allowed(request.host, extra_hosts):
            log.warning("Rejected request for unknown host %r", request.host)
            return Response("Unknown hostname. Add it to the ALLOWED_HOSTS environment variable.", 403)

        # Instance-to-instance sync is authenticated by its own shared key
        if request.path in _SYNC_PATHS:
            client = request.remote_addr or "?"
            if _throttled(client):
                return Response("Too many failed attempts. Try again in a few minutes.", 429)
            key, supplied = get_sync_key(), request.headers.get(SYNC_HEADER, "")
            if key and supplied and _matches(supplied, key):
                return None
            if supplied:
                _record_failure(client)
            return jsonify({"ok": False, "error": "Missing or wrong sync key"}), 401

        if request.method not in _SAFE_METHODS and not _same_origin():
            return jsonify({"ok": False, "error": "Cross-site request blocked"}), 403
        return None

    @app.after_request
    def _headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        # Not X-Frame-Options: it can't name another origin, so it would block HA
        response.headers.setdefault("Content-Security-Policy", frame_policy([get_ha_url(), *extra_frames]))
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if request.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
