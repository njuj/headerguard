"""Hostile servers and pages: everything here runs against a local socket server or in-memory snapshots.

The servers answer with hand-written bytes (slow drips, broken status lines, redirects to ftp:// and loops),
so nothing leaves 127.0.0.1.
"""

import gzip
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest import mock

from headerguard import cli, fix
from headerguard import page as html
from headerguard.checks import run_checks
from headerguard.fetch import FetchError, fetch
from headerguard.model import FAIL, PASS, WARN, Snapshot, clean

from test_headerguard import TLS_OK

STRICT = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'"


class Server:
    """Answers every connection on 127.0.0.1 with `handler(conn)` after reading the request."""

    def __init__(self, handler, context=None):
        self.handler, self.context = handler, context
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def url(self, path="/", scheme="http"):
        return f"{scheme}://127.0.0.1:{self.port}{path}"

    def _loop(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._answer, args=(conn,), daemon=True).start()

    def _answer(self, conn):
        try:
            if self.context:
                conn = self.context.wrap_socket(conn, server_side=True)
            conn.recv(65536)
            self.handler(conn)
        except OSError:
            pass
        finally:
            conn.close()

    def close(self):
        self.sock.close()


def head(extra=b"", status=b"200 OK", ctype=b"text/html"):
    return b"HTTP/1.1 " + status + b"\r\nContent-Type: " + ctype + b"\r\nConnection: close\r\n" + extra + b"\r\n"


def answer(data):
    return lambda conn: conn.sendall(data)


def page_snap(body="", headers=()):
    return Snapshot(requested="https://example.com/", url="https://example.com/", status=200,
                    headers=list(headers), tls=TLS_OK, body=body)


def by_id(s):
    return {c.id: c for c in run_checks(s)}


class HostileServers(unittest.TestCase):
    def serve(self, handler, **kw):
        server = Server(handler, **kw)
        self.addCleanup(server.close)
        return server

    def test_slow_drip_is_cut_after_three_timeouts(self):
        def drip(conn):
            conn.sendall(head())
            for _ in range(40):       # 8 s in all, each byte well inside the 0.5 s read timeout
                time.sleep(0.2)
                conn.sendall(b"a")
        server = self.serve(drip)
        start = time.monotonic()
        with self.assertRaisesRegex(FetchError, "no complete answer within 1.5s"):
            fetch(server.url(), timeout=0.5)
        self.assertLess(time.monotonic() - start, 4)

    def test_broken_answers_are_fetch_errors_not_tracebacks(self):
        answers = {"more than 100 headers": head(b"".join(b"X-%d: 1\r\n" % i for i in range(150))),
                   "65536 bytes": head(b"X-Long: " + b"a" * 70000 + b"\r\n"),
                   "abc": b"HTTP/1.1 abc OK\r\n\r\n",
                   "without response": b""}
        for message, data in answers.items():
            with self.subTest(message):
                with self.assertRaisesRegex(FetchError, message):
                    fetch(self.serve(answer(data)).url(), timeout=2)

    def test_broken_chunked_body_still_grades_the_headers(self):
        server = self.serve(answer(head(b"Transfer-Encoding: chunked\r\nX-Content-Type-Options: nosniff\r\n")
                                   + b"zz\r\n<p>\r\n"))
        snap = fetch(server.url(), timeout=2)
        self.assertEqual((snap.get("X-Content-Type-Options"), snap.body), ("nosniff", ""))

    def test_redirect_to_ftp_is_not_followed(self):
        ftp = socket.socket()
        ftp.bind(("127.0.0.1", 0))
        ftp.listen(1)
        ftp.settimeout(0.5)
        self.addCleanup(ftp.close)
        location = b"Location: ftp://127.0.0.1:%d/x.html\r\n" % ftp.getsockname()[1]
        server = self.serve(answer(head(location, status=b"302 Found")))
        with self.assertRaisesRegex(FetchError, "only http and https"):
            fetch(server.url(), timeout=2)
        self.assertRaises(socket.timeout, ftp.accept)

    def test_redirect_loop_and_redirect_to_file_are_errors_not_grades(self):
        for location in (b"/", b"file:///etc/passwd"):
            with self.subTest(location):
                server = self.serve(answer(head(b"Location: " + location + b"\r\n", status=b"302 Found")))
                with self.assertRaisesRegex(FetchError, "redirect not followed"):
                    fetch(server.url(), timeout=2)

    def test_only_http_urls_are_fetched(self):
        for url in ("file:///etc/passwd", "ftp://127.0.0.1/", "https://[::1", "example.com:abc"):
            with self.subTest(url):
                self.assertRaises(FetchError, fetch, url, 2)

    def test_redirect_from_a_public_address_to_a_private_one_is_refused(self):
        inner = self.serve(answer(head() + b"<p>internal"))
        outer = self.serve(answer(head(b"Location: %s\r\n" % inner.url("/admin").encode(), status=b"302 Found")))
        # both servers are on 127.0.0.1: the first answer is made to look public
        public, private = SimpleNamespace(is_global=True), SimpleNamespace(is_global=False)
        with mock.patch("headerguard.fetch.ipaddress.ip_address", side_effect=[public, private]), \
                self.assertRaisesRegex(FetchError, "redirect from a public address"):
            fetch(outer.url(), timeout=2)
        self.assertEqual(fetch(outer.url(), timeout=2).url, inner.url("/admin"))   # private to private is fine

    def test_compressed_body_is_not_read_as_html(self):
        body = gzip.compress(b'<script src="https://cdn.example.net/a.js"></script>')
        server = self.serve(answer(head(b"Content-Encoding: gzip\r\n") + body))
        snap = fetch(server.url(), timeout=2)
        self.assertEqual(snap.body, "")
        self.assertNotIn("sri", by_id(snap))

    @unittest.skipUnless(shutil.which("openssl"), "needs the openssl command to make a test certificate")
    def test_rejected_certificate_still_grades_the_headers(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        key, cert = os.path.join(folder, "key.pem"), os.path.join(folder, "cert.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                        "-days", "2", "-subj", "/CN=127.0.0.1"], capture_output=True, check=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server = self.serve(answer(head(b"X-Frame-Options: DENY\r\n") + b"<p>"), context=context)
        report = cli.audit(server.url(scheme="https"), 3)
        checks = {c["id"]: c for c in report["checks"]}
        self.assertEqual((report["grade"], checks["tls"]["status"]), ("F", FAIL))
        self.assertRegex(report["tls"]["error"], "self.signed")   # OpenSSL 1.1 writes "self signed"
        self.assertEqual(checks["framing"]["status"], PASS)


HOSTILE_PAGE = """<script src='https://a";return 200 pwned;#.example/x.js'></script>
<script src="https://a$host.example/x.js"></script>
<script src="https://a{http.request.host}.example/x.js"></script>
<script src="https://a%{HTTP_COOKIE}e.example/x.js"></script>
<script src="https://evil.example script-src */x.js"></script>
<script src="https://user:secret@cdn.example/x.js"></script>
<img src="https://a\\b.example/x.png">"""


SETS_HEADER = {"nginx": "add_header ", "apache": "Header always set ", "caddy": "\t", "headers": "  "}


class GeneratedConfig(unittest.TestCase):
    def test_urls_from_a_hostile_page_never_reach_the_config(self):
        s = page_snap(HOSTILE_PAGE, [("Server", "nginx/1.25.3")])
        expected = len(fix.recommend(s)[0])
        for server in fix.SERVERS:
            with self.subTest(server):
                out = fix.render(s, server)
                csp = next(line for line in out.splitlines() if "Content-Security-Policy" in line)
                self.assertIn("script-src 'self' https://cdn.example;", csp)
                for bad in ("pwned", "$", "{http", "%{", "evil", "secret", "\\"):
                    self.assertNotIn(bad, csp)
                header_lines = [ln for ln in out.splitlines() if ln.startswith(SETS_HEADER[server])
                                and not ln.startswith("\t-")]
                self.assertEqual(len(header_lines), expected)

    def test_folded_cookie_cannot_add_a_config_line(self):
        s = page_snap("<p>", [("Set-Cookie", 'sid\r\n add_header X-Injected "1" always;\r\n =1; Path=/')])
        for server in fix.SERVERS:
            with self.subTest(server):
                lines = fix.render(s, server).splitlines()
                self.assertFalse([ln for ln in lines if "X-Injected" in ln and not ln.startswith("# note:")])

    def test_one_malformed_url_does_not_end_the_page(self):
        for bad in ('<img src="https://[x/a.png">', '<base href="https://[x/">'):
            with self.subTest(bad):
                p = html.read(bad + '<script src="https://cdn.example/a.js"></script>', "https://example.com/")
                self.assertEqual([r.url for r in p.resources], ["https://cdn.example/a.js"])

    def test_idn_host_is_written_as_punycode(self):
        p = html.read('<script src="https://b\u00fccher.example/a.js"></script>', "https://example.com/")
        self.assertEqual(p.resources[0].url, "https://xn--bcher-kva.example/a.js")

    def test_unclosed_tags_take_linear_time(self):
        start = time.monotonic()
        for body in ("<a " * 100_000, "</" * 150_000, "<?" * 150_000):
            html.read(body, "https://example.com/")
        self.assertLess(time.monotonic() - start, 5)


class Grading(unittest.TestCase):
    def test_hsts_with_thousands_of_digits_is_graded(self):
        c = by_id(page_snap(headers=[("Strict-Transport-Security", "max-age=1" + "0" * 5000 + "; includeSubDomains")]))
        self.assertEqual(c["hsts"].status, PASS)

    def test_hsts_that_disables_itself_counts_as_missing(self):
        for value, detail in (("max-age=0; includeSubDomains", "max-age=0"), ("includeSubDomains", "no max-age")):
            with self.subTest(value):
                c = by_id(page_snap(headers=[("Strict-Transport-Security", value)]))["hsts"]
                self.assertEqual((c.status, c.penalty), (FAIL, 15))
                self.assertIn(detail, c.detail)

    def test_empty_or_unknown_integrity_is_not_pinned(self):
        for value, status in (("", WARN), ("md5-abc", WARN), ("sha384-abc", PASS), ("SHA512-abc", PASS)):
            with self.subTest(value):
                body = f'<script src="https://cdn.example/x.js" integrity="{value}"></script>'
                self.assertEqual(by_id(page_snap(body))["sri"].status, status)

    def test_csp_in_a_meta_tag_counts_but_not_for_framing(self):
        meta = f'<meta http-equiv="Content-Security-Policy" content="{STRICT}; frame-ancestors \'none\'">'
        checks = by_id(page_snap(f"<head>{meta}</head><p>hi"))
        self.assertEqual(checks["csp"].status, PASS)
        self.assertIn("<meta>", checks["csp"].detail)
        self.assertEqual(checks["framing"].status, FAIL)
        for ignored in (f"<body><p>hi</p>{meta}", f"<head><noscript>{meta}</noscript></head>",
                        f"<head><template>{meta}</template></head>"):
            with self.subTest(ignored):
                self.assertEqual(by_id(page_snap(ignored))["csp"].status, FAIL)

    def test_every_csp_header_is_enforced(self):
        two = [("Content-Security-Policy", "frame-ancestors 'self'"), ("Content-Security-Policy", STRICT)]
        joined = [("Content-Security-Policy", "frame-ancestors 'self', " + STRICT)]
        for headers in (two, joined):
            with self.subTest(len(headers)):
                checks = by_id(page_snap(headers=headers))
                self.assertEqual((checks["csp"].status, checks["framing"].detail), (PASS, "CSP frame-ancestors 'self'"))
        weak = by_id(page_snap(headers=[("Content-Security-Policy", "script-src * 'unsafe-inline'"),
                                        ("Content-Security-Policy", "script-src 'unsafe-eval' 'self'")]))["csp"]
        self.assertEqual(weak.detail, "object-src is not 'none', no base-uri")   # each script weakness is closed
        open_ = by_id(page_snap(headers=[("Content-Security-Policy", "frame-ancestors 'self'"),
                                         ("Content-Security-Policy", "default-src *; script-src https: 'unsafe-eval'")]))
        self.assertEqual(open_["csp"].detail, "scripts allow 'unsafe-eval', wildcard script source, "
                                              "object-src is not 'none', no base-uri")

    def test_upgrade_insecure_requests_covers_mixed_content(self):
        body = '<script src="http://cdn.example/a.js"></script>'
        headers = [("Content-Security-Policy", STRICT + "; upgrade-insecure-requests")]
        self.assertEqual(by_id(page_snap(body, headers))["mixed"].status, PASS)
        self.assertEqual(by_id(page_snap(body, [("Content-Security-Policy", STRICT)]))["mixed"].status, FAIL)


class Output(unittest.TestCase):
    def test_text_report_escapes_control_and_bidi_characters(self):
        s = page_snap('<script src="https://\u202ecdn.example/a.js"></script>',
                      [("Server", "\x1b]0;owned\x07nginx/1\x1b[8m"), ("Cross-Origin-Opener-Policy", "same-origin\x1b[2J")])
        out = io.StringIO()
        with mock.patch("headerguard.cli.fetch", return_value=s), redirect_stdout(out):
            cli.main(["example.com", "--no-color"])
        text = out.getvalue()
        for raw in ("\x1b", "\x07", "\u202e"):
            self.assertNotIn(raw, text)
        self.assertIn("\\x1b]0;owned\\x07nginx/1", text)
        out = io.StringIO()
        with mock.patch("headerguard.cli.fetch", return_value=s), redirect_stdout(out):
            cli.main(["example.com", "--json"])
        self.assertNotIn("\x1b", out.getvalue())
        leaks = next(c for c in json.loads(out.getvalue())["reports"][0]["checks"] if c["id"] == "leaks")
        self.assertIn("\x1b]0;owned", leaks["detail"])

    def test_error_message_is_escaped(self):
        err = io.StringIO()
        with mock.patch("headerguard.cli.fetch", side_effect=FetchError("x: \x1b[2Jgone")), redirect_stderr(err):
            self.assertEqual(cli.main(["example.com"]), 2)
        self.assertNotIn("\x1b", err.getvalue())

    def test_clean_keeps_ordinary_text(self):
        ordinary = "max-age 31536000, preload \u00b7 \u2714 \u0639\u0631\u0628\u064a"
        self.assertEqual(clean(ordinary), ordinary)
        self.assertEqual(clean("a\nb\u2066"), "a\\x0ab\\u2066")
        self.assertEqual(clean("git\u200bhub.com\ufeff"), "git\\u200bhub.com\\ufeff")


class SourceHygiene(unittest.TestCase):
    def test_no_bidi_or_invisible_characters_in_the_source(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for folder in ("headerguard", "tests"):
            for name in os.listdir(os.path.join(root, folder)):
                if name.endswith(".py"):
                    with open(os.path.join(root, folder, name), encoding="utf-8") as f:
                        text = f.read()
                    with self.subTest(name):
                        self.assertEqual(clean(text.replace("\r", "").replace("\n", "").replace("\t", "")),
                                         text.replace("\r", "").replace("\n", "").replace("\t", ""))


if __name__ == "__main__":
    unittest.main()
