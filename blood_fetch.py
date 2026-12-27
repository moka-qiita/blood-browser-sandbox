#!/usr/bin/env python3
"""Fetch a public page with Blood Browser inside a bubblewrap sandbox.

Blood Browser (https://github.com/context-dot-dev/blood-browser) is a small
headless browser that has not had a security audit; its README says not to
open untrusted pages on a machine with secrets. This sandbox wrapper is the harness-side guardrail
for using it for public-page retrieval anyway:

- The browser runs in a bubblewrap box: fresh empty HOME, cleared
  environment, only an output directory writable, no host filesystem.
- The box has its own network namespace. Its only egress is a Unix socket
  bind-mounted in, served by an allowlist CONNECT proxy that stays outside
  the box. By default only the target URL's host is allowed.
- If an upstream proxy is configured (https_proxy), its credentials are
  added by the outside proxy and never enter the box.
- https only, no userinfo, no IP-literal hosts, no cookies/headers/insecure
  flags. Output is checked for symlinks and never followed.

This does not make Blood Browser audited or safe for authenticated use.
See README.md for the threat model and non-goals.
"""
import argparse
import base64
import hashlib
import ipaddress
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import urllib.parse

MODES = ("markdown", "text", "html", "screenshot", "links", "metadata")
FORBIDDEN_EXTRA = (
    "--cookie", "-b", "--header", "-H", "--insecure", "--proxy",
    "-A", "--user-agent", "--script", "--actions", "--spec",
)


def validate_url(url):
    """Return the lowercase host, or raise ValueError with the reason."""
    u = urllib.parse.urlparse(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError("url must be https with a host")
    if u.username or u.password:
        raise ValueError("url must not contain userinfo")
    if u.port not in (None, 443):
        raise ValueError("only port 443 is allowed")
    try:
        ipaddress.ip_address(u.hostname)
    except ValueError:
        pass
    else:
        raise ValueError("IP-literal hosts are not allowed")
    return u.hostname.lower()


def is_public_ip(ip):
    addr = ipaddress.ip_address(ip)
    return not (
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr.is_multicast or addr.is_reserved or addr.is_unspecified
    )


class AllowlistProxy:
    """CONNECT proxy on a Unix socket; only allowlisted hosts, port 443."""

    def __init__(self, sock_path, allow, upstream_url=None):
        self.sock_path = sock_path
        self.allow = {h.lower() for h in allow}
        self.upstream = urllib.parse.urlparse(upstream_url) if upstream_url else None
        self.log = []

    def _connect_upstream(self, host):
        if self.upstream and self.upstream.hostname:
            up = socket.create_connection(
                (self.upstream.hostname, self.upstream.port or 3128), timeout=15
            )
            auth = ""
            if self.upstream.username:
                cred = "{}:{}".format(
                    urllib.parse.unquote(self.upstream.username),
                    urllib.parse.unquote(self.upstream.password or ""),
                )
                auth = "Proxy-Authorization: Basic " + base64.b64encode(
                    cred.encode()
                ).decode() + "\r\n"
            up.sendall(
                f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n{auth}\r\n".encode()
            )
            resp = b""
            while b"\r\n\r\n" not in resp and len(resp) < 16384:
                chunk = up.recv(4096)
                if not chunk:
                    break
                resp += chunk
            if b" 200" not in resp.split(b"\r\n", 1)[0]:
                up.close()
                raise OSError("upstream proxy refused CONNECT")
            return up
        # Direct mode: resolve outside the box and refuse non-public IPs,
        # so an allowlisted name cannot be rebound to a LAN/localhost target.
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
        last_err = None
        for family, socktype, proto, _, sockaddr in infos:
            if not is_public_ip(sockaddr[0]):
                last_err = OSError(f"{host} resolves to non-public {sockaddr[0]}")
                continue
            try:
                return socket.create_connection(sockaddr, timeout=15)
            except OSError as e:
                last_err = e
        raise last_err or OSError(f"cannot connect to {host}:443")

    @staticmethod
    def _relay(a, b):
        try:
            while True:
                r, _, _ = select.select([a, b], [], [], 30)
                if not r:
                    break
                for src in r:
                    data = src.recv(65536)
                    if not data:
                        return
                    (b if src is a else a).sendall(data)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.close()
                except OSError:
                    pass

    def _handle(self, client):
        try:
            req = b""
            while b"\r\n\r\n" not in req and len(req) < 16384:
                chunk = client.recv(4096)
                if not chunk:
                    client.close()
                    return
                req += chunk
            parts = req.split(b"\r\n", 1)[0].decode("latin1").split(" ")
            if len(parts) != 3 or parts[0] != "CONNECT":
                client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                client.close()
                return
            host, _, port = parts[1].rpartition(":")
            if host.lower() not in self.allow or port != "443":
                self.log.append(f"deny {host}:{port}")
                client.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                client.close()
                return
            self.log.append(f"allow {host}:{port}")
            upstream = self._connect_upstream(host)
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self._relay(client, upstream)
        except OSError as e:
            self.log.append(f"error {type(e).__name__}: {e}")
            try:
                client.close()
            except OSError:
                pass

    def serve_forever(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        srv = socket.socket(socket.AF_UNIX)
        srv.bind(self.sock_path)
        os.chmod(self.sock_path, 0o600)
        srv.listen(16)
        while True:
            client, _ = srv.accept()
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_bwrap_cmd(binary, run_dir, mode, url, outfile, settle_ms, extra):
    inner = (
        "socat TCP-LISTEN:18099,bind=127.0.0.1,fork,reuseaddr "
        "UNIX-CONNECT:/proxy/proxy.sock 2>/dev/null & "
        "spid=$!; "
        "i=0; while ! socat -T1 - TCP:127.0.0.1:18099 </dev/null >/dev/null 2>&1; "
        "do i=$((i+1)); test $i -lt 30 || break; sleep 0.1; done; "
        '/work/blood-browser "$@" --proxy http://127.0.0.1:18099 '
        f"--settle-ms {int(settle_ms)} -j 1; "
        "rc=$?; kill $spid 2>/dev/null; exit $rc"
    )
    return [
        "bwrap",
        "--unshare-all", "--die-with-parent", "--clearenv",
        "--setenv", "HOME", "/home/sandbox",
        "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "LANG", "C.UTF-8",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf",
        "--ro-bind", "/etc/hosts", "/etc/hosts",
        "--ro-bind", "/etc/ssl", "/etc/ssl",
        "--tmpfs", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--dir", "/work",
        "--ro-bind", binary, "/work/blood-browser",
        "--bind", os.path.join(run_dir, "out"), "/work/out",
        "--bind", os.path.join(run_dir, "home"), "/home/sandbox",
        "--bind", os.path.join(run_dir, "proxy"), "/proxy",
        "--chdir", "/work/out",
        "/bin/sh", "-c", inner, "sh", mode, url, "-o", outfile, *extra,
    ]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("mode", choices=MODES)
    ap.add_argument("url")
    ap.add_argument("-o", "--output", required=True, help="output filename (no directories)")
    ap.add_argument("--allow", action="append", default=[],
                    help="extra host to allow (repeatable), e.g. a CDN host")
    ap.add_argument("--binary", default=os.environ.get("BLOOD_BROWSER_BIN", "blood-browser"),
                    help="path to the blood-browser binary")
    ap.add_argument("--sha256", default=os.environ.get("BLOOD_BROWSER_SHA256"),
                    help="expected sha256 of the binary; checked before every run")
    ap.add_argument("--settle-ms", type=int, default=1000)
    ap.add_argument("--timeout", type=int, default=45)
    ap.add_argument("--keep-run", action="store_true", help="keep the sandbox run directory")
    # Extra blood-browser options go after a literal -- ; split them off
    # first so argparse does not swallow wrapper options like -o.
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" in argv:
        cut = argv.index("--")
        argv, extra = argv[:cut], argv[cut + 1:]
    else:
        extra = []
    args = ap.parse_args(argv)
    for a in extra:
        if any(a == f or a.startswith(f + "=") for f in FORBIDDEN_EXTRA):
            ap.error(f"option not allowed in sandboxed fetch: {a}")
    if os.path.basename(args.output) != args.output or args.output.startswith("."):
        ap.error("output must be a plain filename")
    try:
        host = validate_url(args.url)
    except ValueError as e:
        ap.error(str(e))
    binary = shutil.which(args.binary) or args.binary
    if not os.path.isfile(binary):
        ap.error(f"blood-browser binary not found: {args.binary}")
    binary = os.path.abspath(binary)
    if args.sha256 and sha256_of(binary) != args.sha256.lower():
        print("error: binary sha256 mismatch; refusing to run", file=sys.stderr)
        return 1
    for tool in ("bwrap", "socat"):
        if not shutil.which(tool):
            ap.error(f"required tool not found: {tool}")

    run_dir = tempfile.mkdtemp(prefix="blood-fetch-")
    try:
        for sub in ("home", "out", "proxy"):
            os.makedirs(os.path.join(run_dir, sub))
        upstream = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
        proxy = AllowlistProxy(
            os.path.join(run_dir, "proxy", "proxy.sock"),
            [host, *args.allow],
            upstream,
        )
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        for _ in range(50):
            if os.path.exists(proxy.sock_path):
                break
            threading.Event().wait(0.1)
        cmd = build_bwrap_cmd(binary, run_dir, args.mode, args.url,
                              args.output, args.settle_ms, extra)
        try:
            proc = subprocess.run(cmd, timeout=args.timeout)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            print(f"error: timed out after {args.timeout}s", file=sys.stderr)
            rc = 124
        for line in proxy.log:
            print(f"proxy: {line}", file=sys.stderr)
        out_path = os.path.join(run_dir, "out", args.output)
        links = [
            os.path.join(root, name)
            for root, dirs, files in os.walk(os.path.join(run_dir, "out"))
            for name in dirs + files
            if os.path.islink(os.path.join(root, name))
        ]
        if links:
            print(f"warning: symlinks in output, not followed: {links}", file=sys.stderr)
        if rc == 0:
            if os.path.islink(out_path) or not os.path.isfile(out_path):
                print("error: expected output file missing or a symlink", file=sys.stderr)
                return 1
            shutil.copyfile(out_path, args.output)
            print(f"wrote {args.output} ({os.path.getsize(args.output)} bytes)",
                  file=sys.stderr)
        return rc
    finally:
        if args.keep_run:
            print(f"run dir kept: {run_dir}", file=sys.stderr)
        else:
            shutil.rmtree(run_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
