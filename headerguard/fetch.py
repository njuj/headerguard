"""One GET request (following redirects) plus a TLS handshake. Nothing else is sent."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import __version__
from .model import Snapshot

USER_AGENT = f"headerguard/{__version__} (+https://github.com/njuj/headerguard)"
MAX_BODY = 2 << 20      # the page's HTML is read for the content checks and --fix; more is not needed
FETCH_TIMEOUTS = 3      # a whole fetch (redirects, body, TLS handshake) gets this many --timeout periods


class FetchError(RuntimeError):
    pass


class _RedirectRecorder(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.chain: list[str] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme.lower() not in ("http", "https"):
            fp.close()
            raise FetchError(f"{req.full_url}: redirect to {newurl} not followed (only http and https)")
        self.chain.append(req.full_url)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _Budget:
    """What every connection of one fetch shares: the time left and the kind of address it started at."""

    def __init__(self, timeout: float):
        self.timeout = timeout
        self.total = FETCH_TIMEOUTS * timeout
        self.end = time.monotonic() + self.total
        self.public: bool | None = None
        self.last_read_capped = False   # the socket may time out a clock tick before monotonic() reaches end

        budget = self

        class Paced:
            # a server sending one byte just inside each read timeout would otherwise never time out
            def recv_into(self, *args, **kwargs):
                self.settimeout(budget.left())
                return super().recv_into(*args, **kwargs)

        self.socket_class = type("PacedSocket", (Paced, socket.socket), {})
        self.ssl_class = type("PacedSSLSocket", (Paced, ssl.SSLSocket), {})

    @property
    def spent(self) -> bool:
        return time.monotonic() >= self.end

    def left(self) -> float:
        left = self.end - time.monotonic()
        if left <= 0:
            raise TimeoutError(f"no complete answer within {self.total:g}s")
        self.last_read_capped = left < self.timeout
        return min(self.timeout, left)

    def connect(self, address, timeout=None, *args, **kwargs) -> socket.socket:
        sock = socket.create_connection(address, self.left(), *args, **kwargs)
        peer = sock.getpeername()[0]
        public = ipaddress.ip_address(peer).is_global
        if self.public is None:
            self.public = public
        elif self.public and not public:
            sock.close()
            raise FetchError(f"redirect from a public address to {address[0]} ({peer}) not followed")
        paced = self.socket_class(sock.family, sock.type, sock.proto, fileno=sock.detach())
        paced.settimeout(self.left())
        return paced


def normalize(url: str) -> str:
    return url if "://" in url else "https://" + url


class _CertificateRejected(Exception):
    pass


def fetch(url: str, timeout: float = 10) -> Snapshot:
    """Fetch with full certificate verification. If the certificate is rejected, still grade the
    headers over an unverified connection and record the TLS failure, which caps the grade at F."""
    url = normalize(url)
    try:
        scheme = urlsplit(url).scheme.lower()
    except ValueError as e:
        raise FetchError(f"{url}: {e}") from None
    if scheme not in ("http", "https"):
        raise FetchError(f"{url}: only http:// and https:// URLs are checked")
    budget = _Budget(timeout)
    try:
        return _get(url, budget, verify=True)
    except _CertificateRejected as e:
        snap = _get(url, budget, verify=False)
        snap.tls = {"error": str(e)}
        return snap


def _opener(budget: _Budget, verify: bool, recorder: _RedirectRecorder) -> urllib.request.OpenerDirector:
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.sslsocket_class = budget.ssl_class

    def connection(cls):
        def make(host, **kwargs):
            conn = cls(host, **kwargs)
            conn._create_connection = budget.connect
            return conn
        return make

    class HTTP(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(connection(http.client.HTTPConnection), req)

    class HTTPS(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(connection(http.client.HTTPSConnection), req, context=context)

    return urllib.request.build_opener(recorder, HTTP, HTTPS)


def _get(url: str, budget: _Budget, verify: bool) -> Snapshot:
    recorder = _RedirectRecorder()
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        response = _opener(budget, verify, recorder).open(request, timeout=budget.timeout)
    except urllib.error.HTTPError as e:
        if 300 <= e.code < 400 and e.headers.get("Location"):   # a loop, or a scheme urllib refuses
            e.close()
            raise FetchError(f"{url}: redirect not followed: {str(e.reason).splitlines()[0]}") from None
        response = e  # 4xx/5xx pages still carry the security headers we care about
    except urllib.error.URLError as e:
        if verify and isinstance(e.reason, ssl.SSLCertVerificationError):
            raise _CertificateRejected(e.reason.verify_message or str(e.reason)) from None
        raise FetchError(f"{url}: {_timed_out(budget) or e.reason}") from None
    except TimeoutError:
        raise FetchError(f"{url}: {_timed_out(budget) or f'timed out after {budget.timeout}s'}") from None
    except (OSError, http.client.HTTPException, ValueError) as e:
        raise FetchError(f"{url}: {_timed_out(budget) or e}") from None

    with response:
        final, status, headers = response.geturl(), response.getcode(), list(response.headers.items())
        body = ""
        encoded = (response.headers.get("Content-Encoding") or "identity").strip().lower() != "identity"
        if "html" in (response.headers.get("Content-Type") or "").lower() and not encoded:
            try:
                raw = response.read(MAX_BODY)
            except (OSError, ValueError, http.client.HTTPException) as e:
                if budget.spent or isinstance(e, TimeoutError) and budget.last_read_capped:
                    raise FetchError(f"{url}: no complete answer within {budget.total:g}s") from None
                raw = b""
            charset = response.headers.get_content_charset() or "utf-8"
            try:
                body = raw.decode(charset, errors="replace")
            except LookupError:
                body = raw.decode("utf-8", errors="replace")

    tls = None
    if verify and final.lower().startswith("https://"):
        try:
            tls = tls_info(final, budget.timeout, budget)
        except (OSError, ssl.SSLError, ValueError):
            tls = None
    return Snapshot(requested=url, url=final, status=status, headers=headers, redirects=recorder.chain, tls=tls, body=body)


def _timed_out(budget: _Budget) -> str:
    return f"no complete answer within {budget.total:g}s" if budget.spent else ""


def tls_info(url: str, timeout: float, budget: _Budget | None = None) -> dict:
    budget = budget or _Budget(timeout)
    parts = urlsplit(url)
    host, port = parts.hostname, parts.port or 443
    context = ssl.create_default_context()
    with budget.connect((host, port)) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cert, version = tls.getpeercert(), tls.version()
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    issuer = dict(item[0] for item in cert.get("issuer", ())).get("organizationName", "?")
    return {
        "version": version,
        "expires": expires.date().isoformat(),
        "days_left": (expires - datetime.now(timezone.utc)).days,
        "issuer": issuer,
    }
