"""Serving the review desk to one browser on this machine (M15, decision 0022).

It listens on 127.0.0.1 only and answers only under that name, so a site that points its own name here
gets nothing. The opening link works once and gives the browser a session cookie. A form is accepted
only from this page: right origin, session, and a token that is in the page and nowhere else. No GET
changes anything. Headers forbid scripts, framing and loading anything from elsewhere.

Cookies are shared between ports on one host, so another web server on this laptop that the person
visits is sent the session cookie. It still lacks the form token and the PIN.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from anumati.review import Desk, Refused
from anumati.review_html import CSS, Pages

MAX_FORM = 4096
STYLE = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
HEADERS = {
    "Content-Security-Policy": f"default-src 'none'; style-src 'sha256-{STYLE}'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Referrer-Policy": "same-origin",  # not no-referrer: browsers then send forms with the origin "null", which is refused here
}
_GRANT = re.compile(r"/(request|grant)/([0-9a-f]{64})(/revoke)?\Z")
_RUN = re.compile(r"/run/([0-9]{1,4})(?:/receipt/([0-9]{1,9}))?\Z")


def _same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8", "replace"), b.encode())


class Web(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, desk: Desk, about: str, log: Path, port: int = 0) -> None:
        self.desk, self.pages, self.log = desk, Pages(desk, about), log
        self.key: str | None = secrets.token_urlsafe(32)  # for the opening link; gone once used
        self.session: str | None = None
        self.opening = threading.Lock()
        self.token = secrets.token_urlsafe(32)
        super().__init__(("127.0.0.1", port), Handler)
        self.origin = f"http://127.0.0.1:{self.server_address[1]}"
        self.cookie = f"anumati_{self.server_address[1]}"

    @property
    def link(self) -> str:
        return f"{self.origin}/open/{self.key}"


class Handler(BaseHTTPRequestHandler):
    server: Web
    timeout = 15

    def version_string(self) -> str:
        return "anumati"

    def log_message(self, format: str, *args: Any) -> None:
        pass  # the default log would hold the opening link

    def answer(self, status: int, page: str, **headers: str) -> None:
        data = page.encode()
        self.send_response(status)
        for k, v in HEADERS.items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        path = getattr(self, "path", "")
        path = "(odd)" if not self.plain(path) else "/open/..." if path.startswith("/open") else path.partition("?")[0][:120]
        with self.server.log.open("a") as f:
            f.write(json.dumps({"at_us": self.server.desk.now_us(), "method": self.command, "path": path, "status": int(status)}) + "\n")

    @staticmethod
    def plain(path: str) -> bool:
        """An address on this desk. Not a whole URL, which could carry the opening link past the log's check."""
        return path.startswith("/") and not path.startswith("//")

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """The library's own refusals, with this desk's headers."""
        self.request_version = "HTTP/1.0" if self.request_version == "HTTP/0.9" else self.request_version
        self.refuse(code, "Refused", "That is not something this desk does. Nothing was changed.")

    def refuse(self, status: int, title: str, text: str) -> None:
        self.close_connection = True
        self.answer(status, self.server.pages.page(title, f"<h1>{title}</h1><p>{text}</p>", nav=False))

    def go(self, where: str, **headers: str) -> None:
        self.answer(HTTPStatus.SEE_OTHER, "", Location=where, **headers)

    def host_ok(self) -> bool:
        if not self.plain(self.path):
            self.refuse(400, "Refused", "That is not an address on this desk. Nothing was changed.")
            return False
        if self.headers.get_all("Host") == [self.server.origin.removeprefix("http://")]:
            return True
        self.refuse(421, "Wrong address", "This desk answers only at the address it printed when it started.")
        return False

    def session_ok(self) -> bool:
        want = self.server.session
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if want and name == self.server.cookie and _same(value, want):
                return True
        self.refuse(403, "Not open in this browser", "Use the link the desk printed when it started. It works once.")
        return False

    # ---- reading: changes nothing

    def do_GET(self) -> None:
        if not self.host_ok():
            return
        url, s = urlsplit(self.path), self.server
        if url.path.startswith("/open/"):
            key = url.path.removeprefix("/open/")
            if s.key and _same(key, s.key):
                return self.answer(200, s.pages.open())
            return self.refuse(403, "This link has been used", "Each link opens the desk once. Start the desk again for a new one.")
        if not self.session_ok():
            return
        try:
            page = self.read(url.path, parse_qs(url.query, max_num_fields=8))
        except Exception as e:  # a file nobody foresaw: say so, and offer no button
            return self.answer(500, s.pages.page("Cannot be shown", f"<h1>This cannot be shown</h1><p>Something in it could not be read ({type(e).__name__}). Do not approve what you cannot read.</p>", nav=False))
        if page is None:
            return self.answer(404, s.pages.message("There is nothing here", "It may have been decided, or its file may have changed."))
        self.answer(200, page)

    def read(self, path: str, q: dict[str, list[str]]) -> str | None:
        desk, pages, token = self.server.desk, self.server.pages, self.server.token
        if path in ("/", "/grants", "/runs"):
            return {"/": pages.decide, "/grants": pages.grants, "/runs": pages.runs}[path]()
        if m := _GRANT.match(path):
            kind, h, revoke = m.groups()
            if kind == "request":
                found = next((r for r in desk.requests() if r.hash == h), None)
                return pages.request(found, token) if found and not revoke else pages.grant(h) if h in desk.registry.grants and not revoke else None
            if h not in desk.registry.grants:
                return None
            return pages.revoke(h, token) if revoke and desk.state(h)[0] in ("active", "early") else pages.grant(h)
        if m := _RUN.match(path):
            i, runs = int(m[1]), desk.runs()
            if i >= len(runs):
                return None
            if m[2] is None:
                start = q.get("start", ["0"])[0]
                return pages.run(i, runs[i], q.get("only", ["all"])[0], int(start) if start.isascii() and start.isdigit() and len(start) < 10 else 0)
            return pages.receipt(i, runs[i], int(m[2])) if int(m[2]) < len(runs[i].receipts) else None
        return None

    # ---- acting

    def do_POST(self) -> None:
        s = self.server
        if not self.host_ok():
            return
        if self.headers.get_all("Origin") != [s.origin] and s.desk.weaken != "any-origin":
            return self.refuse(403, "Refused", "That did not come from this desk. Nothing was changed.")
        length = self.headers.get("Content-Length") or ""
        if (not (length.isascii() and length.isdigit() and len(length) < 6 and int(length) <= MAX_FORM) or "Transfer-Encoding" in self.headers
                or self.headers.get_content_type() != "application/x-www-form-urlencoded"):
            return self.refuse(400, "Refused", "That is not one of this desk's forms. Nothing was changed.")
        try:
            fields = parse_qs(self.rfile.read(int(length)).decode("ascii"), keep_blank_values=True, strict_parsing=True, max_num_fields=4)
            form = {k: v[0] for k, v in fields.items() if len(v) == 1}
        except ValueError:
            return self.refuse(400, "Refused", "That form cannot be read. Nothing was changed.")
        if self.path.startswith("/open/"):
            with s.opening:
                key, s.key = s.key, None if s.key and _same(self.path.removeprefix("/open/"), s.key) else s.key
                used = key is not None and s.key is None
                if used:
                    s.session = secrets.token_urlsafe(32)
            if not used:
                return self.refuse(403, "This link has been used", "Each link opens the desk once. Start the desk again for a new one.")
            return self.go("/", Set_Cookie=f"{s.cookie}={s.session}; HttpOnly; SameSite=Strict; Path=/")
        if not self.session_ok():
            return
        if not _same(form.get("token", ""), s.token) and s.desk.weaken != "any-origin":
            return self.refuse(403, "Refused", "That form is not from this desk's page. Nothing was changed.")
        h = form.get("grant", "")
        if self.path not in ("/approve", "/reject", "/revoke") or not re.fullmatch(r"[0-9a-f]{64}", h):
            return self.answer(404, s.pages.message("There is nothing here", "Nothing was changed."))
        try:
            if self.path == "/approve":
                self.go(f"/grant/{s.desk.approve(h, form.get('pin', ''))}")
            elif self.path == "/reject":
                s.desk.reject(h)
                self.go("/")
            else:
                s.desk.revoke(h)
                self.go(f"/grant/{h}")
        except Refused as e:
            back = f"/grant/{h}" if h in s.desk.registry.grants else f"/request/{h}" if any(r.hash == h for r in s.desk.requests()) else "/"
            self.answer(409, s.pages.refusal(e.reason, back))
