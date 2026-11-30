"""Client list from an Aruba Instant virtual controller (local REST API, port 4343).

The API is off by default: enable it on the virtual controller with
`allow-rest-api` followed by `commit apply`.

Instant uses a self-signed certificate, so it can't be verified the usual way.
Instead its fingerprint is pinned on first use, and the password is only ever
sent to a server presenting that same certificate.
"""
import hashlib
import re
import socket
import ssl
import time
from urllib.parse import quote

import requests
from requests.adapters import HTTPAdapter

PORT = 4343
_TIMEOUT = 15          # connecting
_READ_TIMEOUT = 90     # a busy controller can take well over 15 s to answer
_BUSY_RETRIES = 8      # it serves one API request at a time
_BUSY_WAIT = 5
_REFUSED_RETRIES = 2


class InstantError(Exception):
    """A message that is safe to show and log (never contains the password or session ID)."""


class _PinnedAdapter(HTTPAdapter):
    def __init__(self, fingerprint: str):
        self._fingerprint = fingerprint
        super().__init__()

    def init_poolmanager(self, *args, **kwargs):
        kwargs["assert_fingerprint"] = self._fingerprint   # checked before anything is sent
        super().init_poolmanager(*args, **kwargs)


def _reason(reply: dict, sid: str) -> str:
    """The controller's own explanation, with the session ID removed."""
    parts = []
    for key, value in reply.items():
        if key.lower() in ("status", "status-code", "message", "error message", "error", "command output") \
                and str(value).strip():
            parts.append(f"{key}: {' '.join(str(value).split())}")
    return "; ".join(parts).replace(sid, "…")[:220] or "no reason given"


def server_fingerprint(host: str, port: int) -> str:
    try:
        pem = ssl.get_server_certificate((host, port), timeout=_TIMEOUT)
    except (OSError, ssl.SSLError):
        raise InstantError(f"Can't reach the virtual controller on port {port}") from None
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def parse_table(text: str) -> list[dict]:
    """Parse a fixed-width CLI table: a header line, a line of dash groups, then rows."""
    lines = text.splitlines()
    for i in range(1, len(lines)):
        starts = [m.start() for m in re.finditer(r"-+", lines[i])]
        if len(starts) < 2 or set(lines[i]) - {"-", " "}:
            continue   # a single dash group is just a title underline
        spans = list(zip(starts, starts[1:] + [None]))
        names = [lines[i - 1][a:b].strip() for a, b in spans]
        rows = []
        for line in lines[i + 1:]:
            if not line.strip() or re.match(r"\s*(Number of|Info timestamp)", line):
                break
            rows.append({n: line[a:b].strip() for n, (a, b) in zip(names, spans)})
        return rows
    return []


def _number(value: str):
    m = re.match(r"\s*(\d+)", value or "")
    return int(m.group(1)) if m else None


def parse_clients(text: str) -> list[dict]:
    clients = []
    for row in parse_table(text):
        mac = row.get("MAC Address", "").lower().replace("-", ":")
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            continue
        ip = row.get("IP Address", "")
        clients.append({
            "mac":   mac,
            "ip":    ip if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", ip) else "",
            "name":  row.get("Name", ""),
            "ssid":  row.get("ESSID", ""),
            "ap":    row.get("Access Point", ""),
            "snr":   _number(row.get("Signal", "")),
            "speed": _number(row.get("Speed (mbps)", "")),
        })
    return clients


def parse_aps(text: str) -> list[dict]:
    aps = []
    for row in parse_table(text):
        name = row.get("Name", "").rstrip("*").strip()   # '*' marks the controller
        if name:
            aps.append({"name": name, "ip": row.get("IP Address", "").rstrip("*").strip()})
    return aps


def fetch(host: str, username: str, password: str, fingerprint: str = "", port: int = PORT) -> dict:
    """Log in, read `show clients` and `show aps`, log out."""
    fingerprint = fingerprint or server_fingerprint(host, port)
    base = f"https://{host}:{port}"
    session = requests.Session()
    session.trust_env = False          # never send controller traffic through a proxy
    session.verify = False             # replaced by the fingerprint check in the adapter
    session.mount("https://", _PinnedAdapter(fingerprint))

    def _call(step: str, method: str, url: str, **kwargs) -> dict:
        try:
            for attempt in range(_BUSY_RETRIES + 1):
                resp = session.request(method, url, timeout=(_TIMEOUT, _READ_TIMEOUT),
                                       allow_redirects=False, **kwargs)
                busy = resp.status_code == 503 and "request is in progress" in resp.text
                if not busy or attempt == _BUSY_RETRIES:
                    break
                time.sleep(_BUSY_WAIT)
            if busy:
                raise InstantError(f"The controller stayed busy with another API request ({step}). "
                                   "If something else uses its API, such as a second Farol, stop one.")
            if resp.status_code != 200:
                raise InstantError(f"Controller returned HTTP {resp.status_code}. Is the REST API enabled?")
            return resp.json()
        except requests.exceptions.SSLError:
            raise InstantError("The controller's certificate has changed or TLS failed. If you replaced "
                               "the controller or its certificate, re-enter the password.") from None
        except requests.exceptions.ReadTimeout:
            raise InstantError(f"The controller didn't answer '{step}' within {_READ_TIMEOUT} s") from None
        except requests.RequestException as e:
            # The class name only: the text can contain the URL with the session ID
            raise InstantError(f"Connection to port {port} failed during '{step}' ({type(e).__name__})") from None
        except ValueError:
            raise InstantError("Unexpected reply. Is the REST API enabled (allow-rest-api)?") from None

    login = _call("login", "POST",f"{base}/rest/login", json={"user": username, "passwd": password})
    sid = login.get("sid")
    if not sid:
        raise InstantError("Login rejected. Check the user name and password, and that allow-rest-api is on.")
    try:
        try:
            address = socket.gethostbyname(host)
        except OSError:
            address = host

        def _show(command: str) -> str:
            # The API wants spaces as %20, so build the query string by hand
            for attempt in range(_REFUSED_RETRIES + 1):
                reply = _call(command, "GET", f"{base}/rest/show-cmd?iap_ip_addr={quote(address)}"
                                              f"&cmd={quote(command)}&sid={quote(str(sid))}")
                if str(reply.get("Status", "")).lower() == "success":
                    return reply.get("Command output", "")
                if attempt < _REFUSED_RETRIES:   # refusals have been seen to come and go
                    time.sleep(_BUSY_WAIT)
            raise InstantError(f"The controller refused '{command}' ({_reason(reply, str(sid))})")

        client_text = _show("show clients")
        clients = parse_clients(client_text)
        count = re.search(r"Number of Clients\s*:\s*(\d+)", client_text)
        if count and int(count.group(1)) and not clients:
            raise InstantError("Connected, but couldn't read the client table in this firmware's format")
        # The client list is what matters; losing the AP list must not throw it away
        aps_error = ""
        try:
            aps = parse_aps(_show("show aps"))
        except InstantError as e:
            aps, aps_error = [], str(e)
        return {"clients": clients, "aps": aps, "aps_error": aps_error, "fingerprint": fingerprint}
    finally:
        try:   # Instant allows few sessions, so always release ours
            _call("logout", "POST", f"{base}/rest/logout", json={"sid": sid})
        except InstantError:
            pass
