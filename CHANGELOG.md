# Changelog

## Unreleased

### Changed
- **Breaking for scripts that read the exit code:** an unexpected error ended with Python's exit code 1, which reads
  as "below `--min-grade`". It now exits `2`, the error code, with the traceback (escaped) on stderr.

### Security
- Text from the server or the page (header values, cookie names, URLs, error messages) is escaped for the terminal
  by Unicode category, not by a list of ranges: every control (Cc), format (Cf: bidi marks, zero-width and tag
  characters, U+00AD, U+061C), line or paragraph separator (Zl, Zp), lone surrogate (Cs) and code point unassigned
  in the running Python's Unicode (Cn) is shown as `\xNN`, `\uNNNN` or `\UNNNNNNNN`. Before, among others, tag
  characters, lone surrogates and unassigned code points reached the terminal raw. Private-use characters stay as
  they are; JSON output is unchanged.
- An unexpected error (a bug) printed Python's traceback raw, and a traceback can quote the input. Every line of it
  is now escaped the same way.
- A usage error repeated the offending argument raw (`unrecognized arguments: ...`), and a file name can start with
  `-`. The message is now escaped; argparse's wording and exit code 2 are unchanged.

## 0.3.1

### Output
- Text output: each check line starts with its status word (`pass`, `warn`, `fail`, `info`) instead of a
  symbol. JSON output is unchanged.

## 0.3.0

### Security
- Slow servers: `--timeout` was a limit per read, so a server sending one byte just inside it could hold the
  run without bound (30 bytes at one per second held it 30 s with `--timeout 2`). Each read now waits only for
  what is left of three timeouts for the whole fetch, redirects and TLS handshake included (6 s in that case).
- Redirects: a redirect to `ftp://` was followed (the FTP server got a connection), and a redirect loop or a
  redirect to `file:` was graded as if the 302 were the page. Only `http` and `https` are followed now; the rest
  is a fetch error. A fetch that started at a public address may not continue to a private, loopback or
  link-local one; the address checked is the one connected to. `file://` and `ftp://` URLs given on the command
  line are refused instead of read.
- Tracebacks instead of a fetch error: more than 100 headers, a header line over 64 KB, a broken status line, a
  server that closes without answering, a broken chunked body, `example.com:abc`, `https://[::1`. All are now
  fetch errors (exit code 2); a broken chunked body still grades the headers.
- Generated config: page URLs went into the CSP as they were, so a page could write
  `";return 200 pwned;`, `$host`, `{placeholder}`, `%{VAR}e`, spaces or `user:password` into the nginx,
  Apache, Caddy and `_headers` output. A URL now reaches the CSP only through a scheme and a host that is a
  plain DNS name or IP address (punycode for internationalised names, credentials dropped). A folded
  `Set-Cookie` wrote a live `add_header X-Injected "1" always;` line into the nginx output through the cookie
  note; notes are now escaped. CI loads the output into real nginx, Apache and Caddy and compares the headers
  they send, for the test page and for one built to break out of it.
- HTML: `HTMLParser.close()` is quadratic on unclosed tags in Python 3.12: 2 MB of `<a `, `</`, `<!` or `<?`
  repeated took over 120 s each. The parser is no longer closed (a browser drops a tag left open at the end
  too); 2 MB of `<a ` takes about 1 s. One malformed URL (`https://[x`) ended the parse and hid every
  resource after it; it is now skipped. With `--fix` the page was parsed three times; it is parsed once.
- HSTS with a 5,000-digit `max-age` crashed with `ValueError` (Python's 4,300-digit limit).
- Terminal: escape sequences and bidi overrides from headers, cookie names and page URLs reached the text
  report (`Server: ESC]0;...BEL` retitles the terminal). Control, bidi and zero-width characters
  (`git\u200bhub.com` prints as `github.com`) are now escaped in the report, the `--fix` comments and error
  messages.

### Grading
- A CSP in a `<meta http-equiv>` tag in `<head>` counts (it was graded as missing, -20); one inside
  `<noscript>` or `<template>` does not, and `frame-ancestors` is still taken from headers only, as browsers do.
- Every enforced policy counts: a second `Content-Security-Policy` header and comma-separated policies in one
  header were ignored or misread. A weakness is reported only when no policy closes it.
- `upgrade-insecure-requests` makes the browser fetch `http://` subresources over `https://`, so mixed content
  passes when the CSP has it (it was -10 or -3).
- `max-age=0` and an HSTS header without `max-age` are graded as missing (-15); they were "short" (-8).
- `integrity=""` or a hash browsers do not support (`md5-`) no longer counts as pinned for SRI.
- A gzip body (sent without being asked for) was graded as HTML; the page checks are now skipped for it.

On a corpus of 3,000 snapshots built from the test fixtures, with one header of each name, 35 grades changed,
all from `upgrade-insecure-requests`, and the `--fix` output was identical. With several CSP headers mixed in,
every changed case had two or more CSP policies or `upgrade-insecure-requests`.

### Output
- No new JSON keys; the JSON output already escaped control characters. Text details from servers and pages
  are escaped (`\x1b`, `\u202e`).
- Fetch errors are one line on stderr, exit code 2, as before; there are more of them (see above).

### Known limitations
- Only the first CSP `<meta>` in `<head>` is read.
- CSP policies are combined per weakness, not by evaluating every source list against every request.
- The public-to-private redirect rule sees the proxy's address when a proxy is configured.
- The slowest 2 MB pages measured (`<` repeated, or tags nested 400,000 deep) take 3 to 7 s to parse on
  Python 3.12 and about 3 s on 3.15.
- The `headers` output (Netlify, Cloudflare Pages) is not checked against a real host.
