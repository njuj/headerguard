"""Load the config that --fix writes into real nginx, Apache and Caddy, and check what they send.

    python tests/config_in_servers.py

Two pages go through it: the test page with inline scripts and handlers, and a hostile one whose URLs and
folded Set-Cookie are built to break out of the quoted header value. For each server the --fix output is
put into a minimal config, checked with the server's own config test, served on a local port, and the
headers of one GET are compared with the ones headerguard meant to set. Needs nginx, apache2 (Debian
module paths) and caddy on PATH; CI installs them on Ubuntu.
"""
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
from headerguard import fix                         # noqa: E402
from test_hardening import HOSTILE_PAGE, page_snap  # noqa: E402
from test_page_fix import PAGE                      # noqa: E402

PAGES = {
    "test page": page_snap(PAGE, [("Server", "nginx/1.25.3")]),
    "hostile page": page_snap(HOSTILE_PAGE, [("Server", "Apache/2.4.41"),
                                             ("Set-Cookie", 'sid\r\n add_header X-Injected "1" always;\r\n =1')]),
}

NGINX = """daemon off;
pid {d}/nginx.pid;
error_log {d}/error.log;
events {{}}
http {{
    access_log off;
    client_body_temp_path {d}/body;
    proxy_temp_path {d}/proxy;
    fastcgi_temp_path {d}/fastcgi;
    uwsgi_temp_path {d}/uwsgi;
    scgi_temp_path {d}/scgi;
    server {{
        listen 127.0.0.1:{port};
{fix}
        location / {{ return 200 "ok"; }}
    }}
}}
"""
APACHE = """ServerRoot {d}
ServerName 127.0.0.1
Listen 127.0.0.1:{port}
PidFile {d}/httpd.pid
ErrorLog {d}/error.log
DefaultRuntimeDir {d}
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule headers_module /usr/lib/apache2/modules/mod_headers.so
DocumentRoot {d}
{fix}
"""
CADDY = """{{
	admin off
	auto_https off
}}
http://127.0.0.1:{port} {{
{fix}
	respond "ok"
}}
"""
SERVERS = {   # template, config test, run
    "nginx": (NGINX, ["nginx", "-t", "-p", "{d}", "-e", "{d}/error.log", "-c", "{conf}"],
              ["nginx", "-p", "{d}", "-e", "{d}/error.log", "-c", "{conf}"]),
    "apache": (APACHE, ["apache2", "-t", "-f", "{conf}"], ["apache2", "-DFOREGROUND", "-f", "{conf}"]),
    "caddy": (CADDY, ["caddy", "validate", "--adapter", "caddyfile", "--config", "{conf}"],
              ["caddy", "run", "--adapter", "caddyfile", "--config", "{conf}"]),
}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def answer_headers(port: int):
    deadline = time.monotonic() + 15
    while True:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                return r.headers
        except urllib.error.HTTPError as e:     # a 403/404 still carries "always" headers
            return e.headers
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)


def check(server: str, s) -> list[str]:
    template, test, run = SERVERS[server]
    if not shutil.which(test[0]):
        return [f"{test[0]} is not installed"]
    d = tempfile.mkdtemp(prefix=f"hg-{server}-")
    port, conf = free_port(), str(Path(d) / "server.conf")
    Path(conf).write_text(template.format(d=d, port=port, fix=fix.render(s, server)), encoding="utf-8")
    def fill(argv):
        return [a.format(d=d, conf=conf) for a in argv]

    tested = subprocess.run(fill(test), capture_output=True, text=True)
    if tested.returncode:
        return [f"config test failed: {(tested.stderr or tested.stdout).strip()[-400:]}"]
    proc = subprocess.Popen(fill(run), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        got = answer_headers(port)
    finally:
        proc.terminate()
        proc.wait(10)
        shutil.rmtree(d, ignore_errors=True)
    problems = [f"{name}: sent {got.get_all(name)!r}, meant {value!r}"
                for name, value in fix.recommend(s)[0] if got.get_all(name) != [value]]
    problems += [f"unexpected header {name}" for name in got.keys() if "injected" in name.lower()]
    return problems


def main() -> int:
    failed = False
    for server in SERVERS:
        for label, s in PAGES.items():
            problems = check(server, s)
            failed |= bool(problems)
            print(f"{server:7} {label:13} {'ok' if not problems else 'FAILED'}")
            for p in problems:
                print(f"        {p}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
