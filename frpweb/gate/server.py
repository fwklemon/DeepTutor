#!/usr/bin/env python3
"""Shared-key gate for DeepTutor behind frp.

This service is the *only* authority behind the frpweb nginx edge. It listens
on loopback and answers exactly four paths:

``/auth``    nginx ``auth_request`` target — 200 when the session cookie is a
             valid signed token, 401 otherwise.
``/login``   form POST target — constant-time key check, then Set-Cookie.
``/logout``  clears the cookie.
``/deny``    builds the login redirect for a failed ``/auth``, percent-encoding
             the original URI so query strings survive the round trip.

Sessions are stateless signed tokens (``<exp>.<hmac>``), so no session state has
to survive a container restart and there is nothing to replicate.

Stdlib only — the container ships nginx plus a bare ``python3``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# --------------------------------------------------------------------------
# Configuration (all from the environment; see frpweb/.env.example)
# --------------------------------------------------------------------------

GATE_KEY = (os.environ.get("FRPWEB_KEY") or "").strip()
COOKIE_NAME = (os.environ.get("FRPWEB_COOKIE_NAME") or "dt_gate").strip()
LOGIN_PATH = (os.environ.get("FRPWEB_LOGIN_PATH") or "/__gate/").strip()
LISTEN_HOST = (os.environ.get("FRPWEB_GATE_HOST") or "127.0.0.1").strip()
LISTEN_PORT = int(os.environ.get("FRPWEB_GATE_PORT") or 9000)

COOKIE_SECURE = (os.environ.get("FRPWEB_COOKIE_SECURE") or "").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}

try:
    SESSION_HOURS = float(os.environ.get("FRPWEB_SESSION_HOURS") or 168)
except ValueError:
    SESSION_HOURS = 168.0

# The login POST is a handful of bytes; anything larger is not our form.
MAX_BODY_BYTES = 8 * 1024

# --------------------------------------------------------------------------
# Session tokens
# --------------------------------------------------------------------------

_SECRET_CACHE: bytes | None = None


def _secret() -> bytes:
    """Signing key for session tokens.

    Prefer an explicit ``FRPWEB_SESSION_SECRET``; otherwise derive one from the
    access key so a single-value ``.env`` still yields a per-deployment secret.
    """
    global _SECRET_CACHE
    if _SECRET_CACHE is None:
        explicit = (os.environ.get("FRPWEB_SESSION_SECRET") or "").strip()
        if explicit:
            _SECRET_CACHE = explicit.encode("utf-8")
        else:
            _SECRET_CACHE = hashlib.sha256(
                b"deeptutor-frpweb-session-v1:" + GATE_KEY.encode("utf-8")
            ).digest()
    return _SECRET_CACHE


def _sign(payload: str) -> str:
    digest = hmac.new(_secret(), payload.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def issue_token() -> tuple[str, int]:
    expires_at = int(time.time() + SESSION_HOURS * 3600)
    payload = str(expires_at)
    return f"{payload}.{_sign(payload)}", expires_at


def token_is_valid(token: str | None) -> bool:
    if not token:
        return False
    payload, _, signature = token.partition(".")
    if not payload or not signature:
        return False
    try:
        expires_at = int(payload)
    except ValueError:
        return False
    if expires_at <= int(time.time()):
        return False
    # compare_digest on equal-length base64 strings is constant time.
    return hmac.compare_digest(signature, _sign(payload))


def safe_next(raw: str | None) -> str:
    """Only ever redirect back into this site.

    Rejects absolute URLs, protocol-relative ``//host``, and the gate's own
    pages (which would loop).
    """
    value = (raw or "").strip()
    if not value.startswith("/") or value.startswith("//") or value.startswith("/\\"):
        return "/"
    if "\r" in value or "\n" in value:
        return "/"
    if value == LOGIN_PATH or value.startswith("/__gate"):
        return "/"
    return value


# --------------------------------------------------------------------------
# Brute-force damping
# --------------------------------------------------------------------------

_FAILURES: dict[str, tuple[int, float]] = {}
_FAILURES_LOCK = threading.Lock()
_FAILURE_WINDOW_SECONDS = 300.0
_MAX_TRACKED_CLIENTS = 4096


def register_failure(client: str) -> None:
    """Count a bad key and sleep proportionally.

    Deliberately slows an attacker down instead of locking the owner out — a
    shared key has no second factor to fall back on.
    """
    now = time.time()
    with _FAILURES_LOCK:
        if len(_FAILURES) > _MAX_TRACKED_CLIENTS:
            for key, (_, last) in list(_FAILURES.items()):
                if now - last > _FAILURE_WINDOW_SECONDS:
                    del _FAILURES[key]
        count, last = _FAILURES.get(client, (0, now))
        if now - last > _FAILURE_WINDOW_SECONDS:
            count = 0
        count += 1
        _FAILURES[client] = (count, now)
    time.sleep(min(0.5 * count, 5.0))


def clear_failures(client: str) -> None:
    with _FAILURES_LOCK:
        _FAILURES.pop(client, None)


# --------------------------------------------------------------------------
# HTTP handler
# --------------------------------------------------------------------------


class GateHandler(BaseHTTPRequestHandler):
    server_version = "frpweb-gate"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # -- helpers ---------------------------------------------------------

    def client_id(self) -> str:
        # nginx overwrites X-Real-IP with the peer address, and only nginx can
        # reach this process, so the header is trustworthy here.
        forwarded = self.headers.get("X-Real-IP")
        if forwarded:
            return forwarded.strip()
        return self.client_address[0]

    def _cookie_token(self) -> str | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        for chunk in raw.split(";"):
            name, _, value = chunk.strip().partition("=")
            if name == COOKIE_NAME:
                return value
        return None

    def _respond(
        self,
        status: int,
        body: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _redirect(self, location: str, extra: dict[str, str] | None = None) -> None:
        headers = {"Location": location, "Cache-Control": "no-store"}
        headers.update(extra or {})
        self._respond(302, headers=headers)

    def _drain_body(self) -> None:
        """Consume a request body we are not going to look at.

        HTTP/1.1 keep-alive means any unread bytes are parsed as the *next*
        request on the connection, which shows up as a mystery 414. If the body
        is larger than we are willing to read, close the connection instead.
        """
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return
        remaining = min(length, MAX_BODY_BYTES)
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                break
            remaining -= len(chunk)
        if length > MAX_BODY_BYTES:
            self.close_connection = True

    def _read_form(self) -> dict[str, str] | None:
        """Parse a urlencoded body, or None when it is larger than our form."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if length <= 0 or length > MAX_BODY_BYTES:
            self._drain_body()
            return None
        raw = self.rfile.read(length)
        parsed = urllib.parse.parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
        return {key: values[0] for key, values in parsed.items() if values}

    # -- routes ----------------------------------------------------------

    def _route(self, method: str) -> None:
        """Every method lands here.

        nginx reaches `/deny` with the *original* method (a failed POST is
        denied as a POST), so method-specific handlers are the wrong shape.
        """
        path = urllib.parse.urlsplit(self.path).path

        if path == "/auth":
            if token_is_valid(self._cookie_token()):
                self._respond(200, headers={"Cache-Control": "no-store"})
            else:
                self._respond(401, headers={"Cache-Control": "no-store"})
            return

        if path == "/healthz":
            self._respond(200, b"ok", {"Content-Type": "text/plain; charset=utf-8"})
            return

        if path == "/deny":
            self._drain_body()
            target = urllib.parse.quote(
                safe_next(self.headers.get("X-Original-URI")), safe=""
            )
            self._redirect(f"{LOGIN_PATH}?next={target}")
            return

        if path == "/logout":
            self._drain_body()
            self._redirect(LOGIN_PATH, {"Set-Cookie": self._clear_cookie()})
            return

        if path == "/login":
            if method != "POST":
                self._drain_body()
                self._respond(
                    405,
                    b"method not allowed",
                    {
                        "Content-Type": "text/plain; charset=utf-8",
                        "Allow": "POST",
                    },
                )
                return
            self._handle_login()
            return

        self._drain_body()
        self._respond(404, b"not found", {"Content-Type": "text/plain; charset=utf-8"})

    def _handle_login(self) -> None:
        form = self._read_form()
        if form is None:
            self._respond(
                413,
                b"payload too large",
                {"Content-Type": "text/plain; charset=utf-8"},
            )
            return

        target = safe_next(form.get("next"))
        client = self.client_id()

        supplied = (form.get("key") or "").encode("utf-8")
        # compare_digest needs equal-length inputs to stay constant time.
        if not hmac.compare_digest(supplied, GATE_KEY.encode("utf-8")):
            register_failure(client)
            self._redirect(
                f"{LOGIN_PATH}?error=1&next={urllib.parse.quote(target, safe='')}"
            )
            return

        clear_failures(client)
        token, expires_at = issue_token()
        self._redirect(target, {"Set-Cookie": self._cookie(token, expires_at)})

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._route("GET")

    def do_HEAD(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._route("HEAD")

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._route("POST")

    def do_PUT(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._route("PUT")

    def do_PATCH(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._route("PATCH")

    def do_DELETE(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._route("DELETE")

    def do_OPTIONS(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._route("OPTIONS")

    # -- cookies ---------------------------------------------------------

    def _cookie_attributes(self) -> str:
        max_age = int(SESSION_HOURS * 3600)
        attrs = (
            f"Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax"
        )
        if COOKIE_SECURE:
            attrs += "; Secure"
        return attrs

    def _cookie(self, token: str, expires_at: int) -> str:
        stamp = time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(expires_at))
        return f"{COOKIE_NAME}={token}; Expires={stamp}; {self._cookie_attributes()}"

    def _clear_cookie(self) -> str:
        return (
            f"{COOKIE_NAME}=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; "
            f"{self._cookie_attributes()}"
        )

    # -- logging ---------------------------------------------------------

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        # Never log the request body (the key lives there) and keep the noisy
        # per-request /auth probe out of the log entirely.
        path = urllib.parse.urlsplit(self.path).path
        if path in {"/auth", "/healthz"}:
            return
        sys.stderr.write(
            "%s - [%s] %s\n"
            % (self.client_id(), self.log_date_time_string(), fmt % args)
        )


def main() -> int:
    if not GATE_KEY:
        sys.stderr.write(
            "frpweb gate: FRPWEB_KEY is empty — refusing to serve. "
            "Set it in frpweb/.env.\n"
        )
        return 2

    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), GateHandler)
    server.daemon_threads = True
    sys.stderr.write(
        f"frpweb gate: listening on {LISTEN_HOST}:{LISTEN_PORT} "
        f"(session {SESSION_HOURS:g}h, secure cookie: {COOKIE_SECURE})\n"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
