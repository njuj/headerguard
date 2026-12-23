"""Terminal output escapes by Unicode category, not by a list (TT-3).

Synthetic inputs only: snapshots built in memory (headers, a page and a URL holding hostile text) handed to the CLI
in place of a fetch. Nothing is fetched. Each test fails before this change, which escaped a fixed list: tag
characters (U+E0000-E007F) and other format characters outside it reached the terminal and the --fix config
comments raw."""

import io
import json
import tempfile
import unicodedata
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from headerguard import cli
from headerguard.model import Snapshot, clean
from test_headerguard import TLS_OK

UNSAFE = {"Cc", "Cf", "Zl", "Zp", "Cs", "Cn"}
LONE = b"\xff".decode("utf-8", "surrogateescape")        # what a non-UTF-8 byte becomes under surrogateescape
# (raw, as printed)
HOSTILE = [
    ("\x1b[31mred", r"\x1b[31mred"),                     # CSI colour
    ("\x1b[10;5Hmoved", r"\x1b[10;5Hmoved"),             # CSI cursor move
    ("\x1b[2J\x1b[H", r"\x1b[2J\x1b[H"),                 # clear screen, cursor home
    ("\x1b]0;owned\x07", r"\x1b]0;owned\x07"),           # OSC 0 title, BEL terminator
    ("\x1b]52;c;ZXZpbA==\x1b\\", r"\x1b]52;c;ZXZpbA==\x1b" "\\"),   # OSC 52 clipboard, ST terminator
    ("\x9b2J", r"\x9b2J"),                               # C1 CSI
    ("ok\rFAKE", r"ok\x0dFAKE"),                         # carriage return overwrites the line
    ("abc\x08\x08\x08xyz", r"abc\x08\x08\x08xyz"),       # backspace
    ("\u202etxt.exe", r"\u202etxt.exe"),                 # right-to-left override
    ("\u2066\u2067\u2068\u2069", r"\u2066\u2067\u2068\u2069"),   # bidi isolates
    ("a\u2028b\u2029c", r"a\u2028b\u2029c"),             # line and paragraph separators
    ("a\u200bb\ufeffc", r"a\u200bb\ufeffc"),             # zero-width space, BOM
    ("x\U000e0041\U000e007f", r"x\U000e0041\U000e007f"),  # tag characters: invisible text
    ("a\U0001d173b", r"a\U0001d173b"),                   # musical format character
    ("lone" + LONE, r"lone\udcff"),                      # lone surrogate
    ("a\u2065b", r"a\u2065b"),                           # unassigned, inside the bidi block
    ("a\u0378\U00050000b", r"a\u0378\U00050000b"),        # unassigned in Unicode 15.0, 16.0 and 17.0
]
ORDINARY = ["plain ascii ~!@#$%^&*()", "\u0645\u0642\u0647\u0649 \u4e2d\u6587 caf\u00e9 e\u0301", "tab\tkept",
            "\U0001f600 emoji", "\u00a0nbsp and \u3000ideographic space"]


def raw_unsafe(text: str, allowed: str = "\n") -> list[str]:
    return sorted({f"U+{ord(c):04X}" for c in text if unicodedata.category(c) in UNSAFE and c not in allowed})




class Escaper(unittest.TestCase):
    def test_every_control_format_and_separator_character_is_escaped(self):
        bad = [f"U+{n:04X}" for n in range(0x110000)
               if unicodedata.category(chr(n)) in UNSAFE and raw_unsafe(clean(chr(n)), "")]
        self.assertEqual(bad, [])

    def test_hostile_sequences_print_as_escapes_and_ordinary_text_is_unchanged(self):
        for raw, shown in HOSTILE:
            with self.subTest(shown=shown):
                self.assertEqual(clean(f"<{raw}>"), f"<{shown}>")
        self.assertEqual(clean("a\tb\nc"), r"a\x09b\x0ac")
        for text in ORDINARY[:2] + ORDINARY[3:] + ["private use \ue000\U000f0000"]:
            self.assertEqual(clean(text), text)


BAD = "".join(raw for raw, _ in HOSTILE)
SHOWN = "".join(s for _, s in HOSTILE)


def snapshot():
    return Snapshot(requested="https://example.com/", url="https://example.com/p" + BAD, status=200,
                    headers=[("Server", "nginx/1" + BAD), ("X-Powered-By", "php" + BAD),
                             ("Set-Cookie", "sid" + BAD + "=1; Path=/")],
                    tls=TLS_OK, body="<html><body>hi</body></html>")


def run(*argv):
    out = io.StringIO()
    with mock.patch("headerguard.cli.fetch", return_value=snapshot()), redirect_stdout(out):
        code = cli.main(["example.com", *argv])
    return code, out.getvalue()


class Report(unittest.TestCase):
    def test_text_report_escapes_every_server_value_and_json_keeps_them(self):
        code, out = run("--no-color")
        self.assertEqual(raw_unsafe(out), [])
        self.assertIn("https://example.com/p" + SHOWN, out)
        self.assertIn("nginx/1" + SHOWN, out)
        code, out = run("--json")
        report = json.loads(out)["reports"][0]
        self.assertEqual(report["url"], "https://example.com/p" + BAD)

    def test_fix_config_comments_are_escaped(self):
        for server in ("nginx", "apache", "caddy", "headers"):
            with self.subTest(server=server):
                code, out = run("--no-color", "--fix", server)
                self.assertEqual(raw_unsafe(out, "\n\t"), [])
                self.assertIn("https://example.com/p" + SHOWN, out)


class UnexpectedError(unittest.TestCase):
    def test_the_traceback_of_an_unexpected_error_is_escaped(self):
        bad = "".join(raw for raw, _ in HOSTILE)
        shown = "".join(s for _, s in HOSTILE)
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as d, mock.patch("headerguard.cli.fetch", side_effect=RuntimeError("boom " + bad)), \
                redirect_stderr(err):
            code = cli.main(["example.com"])
        err = err.getvalue()
        self.assertEqual(code, 2)                    # the tool's own error code: 1 means findings
        self.assertTrue(err.startswith("Traceback (most recent call last):"))
        self.assertIn("\nRuntimeError: boom " + shown + "\n", err)
        self.assertEqual(raw_unsafe(err), [])


class UsageError(unittest.TestCase):
    def test_the_argument_argparse_quotes_back_is_escaped(self):
        # argparse repeats an unknown option in its error; a file name can start with - (tool * in a folder)
        import contextlib, io
        from headerguard.cli import build_parser
        bad = "--x" + "".join(raw for raw, _ in HOSTILE)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as e:
            build_parser().parse_args(["x", bad])
        self.assertEqual(e.exception.code, 2)
        self.assertIn("unrecognized arguments: ", err.getvalue())
        self.assertIn("--x" + "".join(s for _, s in HOSTILE), err.getvalue())
        self.assertEqual(raw_unsafe(err.getvalue()), [])


if __name__ == "__main__":
    unittest.main()
