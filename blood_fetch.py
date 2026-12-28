#!/usr/bin/env python3
"""Fetch a public page with Blood Browser inside a bubblewrap sandbox.

Blood Browser (https://github.com/context-dot-dev/blood-browser) is a small
headless browser that has not had a security audit; its README says not to
open untrusted pages on a machine with secrets. This sandbox wrapper is the harness-side
guardrail for using it for public-page retrieval anyway:

- The browser runs in a bubblewrap box: fresh empty HOME, cleared
  environment, only the output directory, a fresh HOME and a size-capped tmpfs writable, no host filesystem.
- The box has its own network namespace. Its only egress is a Unix socket
  bind-mounted in, served by an allowlist CONNECT proxy that stays outside
  the box. By default only the target URL's host is allowed.
- If an http:// upstream proxy is configured (https_proxy), its credentials
  are added by the outside proxy and never enter the box. https:// upstream
  proxies are rejected fail-closed.
- https only, no userinfo, no IP-literal hosts, allowlisted display/format
  flags only. Output symlinks are never followed and output/tmpfs/process
  resources are bounded.

This does not make Blood Browser audited or safe for authenticated use.
See README.md for the threat model and non-goals.
"""
import argparse
import base64
import collections
import hashlib
import ipaddress
import os
import re
import select
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

MODES = ("markdown", "text", "html", "screenshot", "links", "metadata")
# Verified against upstream Blood Browser v0.1.6 (--help across all 6 modes).
ALLOWED_EXTRA_FLAGS = frozenset({"--full-page", "--no-js"})
ALLOWED_EXTRA_VALUE_FLAGS = frozenset({
    "--width", "--height", "--viewport", "--scale",
    "--selector", "--format", "--quality",
})

MAX_OUTPUT_BYTES = 64 * 1024 * 1024
MAX_TMPFS_BYTES = 64 * 1024 * 1024
MAX_FSIZE_BLOCKS = MAX_OUTPUT_BYTES // 512
MAX_VMEM_KIB = 1024 * 1024  # 1 GiB (verified against Blood Browser v0.1.6)
MAX_NOFILE = 256
MAX_PROXY_CONNS = 16
PROXY_HEADER_TIMEOUT = 10.0
PROXY_LOG_MAXLEN = 200
PROXY_LOG_ENTRY_MAXLEN = 256

_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

_HOST_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_STATUS_200_RE = re.compile(rb"HTTP/1\.[01] 200(?: [^\r\n]*)?")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$", re.ASCII)

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_NAT64_WK_NET = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")


def validate_hostname(host):
    """Return the lowercase RFC1123 hostname, or raise ValueError."""
    if not isinstance(host, str) or not host or len(host) > 253 or not host.isascii():
        raise ValueError("invalid hostname")
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in host) or "\\" in host:
        raise ValueError("hostname contains disallowed characters")
    if host.startswith(".") or host.endswith("."):
        raise ValueError("hostname must not have leading or trailing dot")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("IP-literal hosts are not allowed")
    try:
        socket.inet_aton(host)
    except OSError:
        pass
    else:
        raise ValueError("numeric IPv4 hosts are not allowed")
    if not _HOST_RE.fullmatch(host):
        raise ValueError(f"invalid hostname: {host!r}")
    return host.lower()


def validate_url(url):
    """Return the lowercase host, or raise ValueError with the reason."""
    if not isinstance(url, str) or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in url) or "\\" in url:
        raise ValueError("url contains disallowed characters")
    u = urllib.parse.urlparse(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError("url must be https with a host")
    if "@" in u.netloc or u.username is not None or u.password is not None:
        raise ValueError("url must not contain userinfo")
    if u.port not in (None, 443):
        raise ValueError("only port 443 is allowed")
    return validate_hostname(u.hostname)


def _validate_extra_value(flag, value):
    if not value:
        raise ValueError(f"missing value for option: {flag}")
    if value.startswith("-"):
        raise ValueError(f"option value must not start with '-': {value}")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise ValueError(f"control character not allowed in option value: {flag}")
    if flag != "--selector" and any(c.isspace() for c in value):
        raise ValueError(f"whitespace not allowed in option value: {flag}")


def validate_extra_args(extra):
    """Validate extra blood-browser options against the v0.1.6 display allowlist."""
    validated = []
    i = 0
    while i < len(extra):
        arg = extra[i]
        if not arg or any(ord(c) < 0x20 or ord(c) == 0x7F for c in arg):
            raise ValueError(f"option not allowed in sandboxed fetch: {arg!r}")
        if arg == "--":
            raise ValueError("extra '--' separator is not allowed")
        if arg in ALLOWED_EXTRA_FLAGS:
            validated.append(arg)
            i += 1
            continue
        if "=" in arg:
            flag, value = arg.split("=", 1)
            if flag in ALLOWED_EXTRA_VALUE_FLAGS:
                _validate_extra_value(flag, value)
                validated.append(arg)
                i += 1
                continue
            raise ValueError(f"option not allowed in sandboxed fetch: {arg}")
        if arg in ALLOWED_EXTRA_VALUE_FLAGS:
            if i + 1 >= len(extra):
                raise ValueError(f"missing value for option: {arg}")
            val = extra[i + 1]
            _validate_extra_value(arg, val)
            validated.extend((arg, val))
            i += 2
            continue
        raise ValueError(f"option not allowed in sandboxed fetch: {arg}")
    return validated


def is_public_ip(ip):
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address):
        if addr in _NAT64_WK_NET or addr in _NAT64_LOCAL_NET:
            return False
        # Embedded-IPv4 forms are never a legitimate CONNECT target here;
        # reject outright (ipaddress classification of these varies by
        # Python version).
        if addr.ipv4_mapped is not None or addr.sixtofour is not None or addr.teredo is not None:
            return False
    else:
        if addr in _CGNAT_NET:
            return False
    return bool(
        addr.is_global
        and not (
            addr.is_private or addr.is_loopback or addr.is_link_local
            or addr.is_multicast or addr.is_reserved or addr.is_unspecified
        )
    )


def copy_output_safely(src_path, dst_path, max_bytes=MAX_OUTPUT_BYTES):
    """Copy a regular output file safely without following symlinks on either end."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    src_fd = os.open(src_path, flags)
    try:
        st = os.fstat(src_fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("output source is not a regular file")
        if st.st_size > max_bytes:
            raise OSError(f"output file exceeds {max_bytes} byte limit")
        try:
            dst_st = os.lstat(dst_path)
        except FileNotFoundError:
            dst_st = None
        if dst_st is not None:
            if stat.S_ISLNK(dst_st.st_mode):
                raise OSError("refusing to overwrite destination symlink")
            if not stat.S_ISREG(dst_st.st_mode):
                raise OSError("refusing to overwrite non-regular destination")
        dst_dir = os.path.dirname(os.path.abspath(dst_path)) or "."
        tmp_fd, tmp_path = tempfile.mkstemp(prefix=".blood-fetch-", dir=dst_dir)
        total = 0
        try:
            with os.fdopen(tmp_fd, "wb") as dst_f:
                while True:
                    chunk = os.read(src_fd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise OSError(f"output file exceeds {max_bytes} byte limit")
                    dst_f.write(chunk)
            os.chmod(tmp_path, 0o644)
            os.replace(tmp_path, dst_path)
            return total
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
    finally:
        os.close(src_fd)


class AllowlistProxy:
    """CONNECT proxy on a Unix socket; only allowlisted hosts, port 443."""

    def __init__(self, sock_path, allow, upstream_url=None,
                 max_conns=MAX_PROXY_CONNS, header_timeout=PROXY_HEADER_TIMEOUT):
        self.sock_path = sock_path
        self.allow = {validate_hostname(h) for h in allow}
        self.upstream = None
        if upstream_url:
            u = urllib.parse.urlparse(upstream_url)
            if u.scheme.lower() != "http" or not u.hostname:
                raise ValueError(
                    "only http:// upstream proxy is supported; https:// upstream proxies are rejected"
                )
            self.upstream = u
        self._sem = threading.BoundedSemaphore(max_conns)
        self.header_timeout = header_timeout
        self._log_lock = threading.Lock()
        self.log = collections.deque(maxlen=PROXY_LOG_MAXLEN)
        self._srv = None

    def _append_log(self, msg):
        text = _ANSI_ESCAPE_RE.sub("", str(msg))
        text = _CTRL_CHAR_RE.sub("", text)[:PROXY_LOG_ENTRY_MAXLEN]
        with self._log_lock:
            self.log.append(text)

    def _connect_upstream(self, host):
        sock, _ = self._connect_upstream_with_leftover(host)
        return sock

    def _connect_upstream_with_leftover(self, host):
        host = validate_hostname(host)
        if self.upstream and self.upstream.hostname:
            up = socket.create_connection(
                (self.upstream.hostname, self.upstream.port or 3128), timeout=15
            )
            try:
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
                    chunk = up.recv(min(4096, 16384 - len(resp)))
                    if not chunk:
                        break
                    resp += chunk
                if b"\r\n\r\n" not in resp:
                    raise OSError("upstream proxy sent invalid CONNECT response")
                header, _, leftover = resp.partition(b"\r\n\r\n")
                status_line = header.split(b"\r\n", 1)[0]
                if not _STATUS_200_RE.fullmatch(status_line):
                    raise OSError("upstream proxy refused CONNECT")
                return up, leftover
            except BaseException:
                try:
                    up.close()
                except OSError:
                    pass
                raise
        # Direct mode: resolve outside the box and refuse non-public IPs,
        # so an allowlisted name cannot be rebound to a LAN/localhost target.
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
        last_err = None
        for family, socktype, proto, _, sockaddr in infos:
            if not is_public_ip(sockaddr[0]):
                last_err = OSError(f"{host} resolves to non-public {sockaddr[0]}")
                continue
            sock = socket.socket(family, socktype, proto)
            try:
                sock.settimeout(15)
                sock.connect(sockaddr)
                return sock, b""
            except OSError as e:
                sock.close()
                last_err = e
            except BaseException:
                sock.close()
                raise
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

    def _handle_with_release(self, client):
        try:
            self._handle(client)
        finally:
            self._sem.release()

    def _handle(self, client):
        try:
            req = b""
            deadline = time.monotonic() + self.header_timeout
            while b"\r\n\r\n" not in req and len(req) < 16384:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._append_log("deny header-timeout")
                    client.sendall(b"HTTP/1.1 408 Request Timeout\r\n\r\n")
                    client.close()
                    return
                client.settimeout(remaining)
                try:
                    chunk = client.recv(min(4096, 16384 - len(req)))
                except socket.timeout:
                    self._append_log("deny header-timeout")
                    client.sendall(b"HTTP/1.1 408 Request Timeout\r\n\r\n")
                    client.close()
                    return
                if not chunk:
                    client.close()
                    return
                req += chunk
            if b"\r\n\r\n" not in req:
                self._append_log("deny oversized-header")
                client.sendall(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                client.close()
                return
            header, _, leftover = req.partition(b"\r\n\r\n")
            parts = header.split(b"\r\n", 1)[0].decode("latin1").split(" ")
            if len(parts) != 3 or parts[0] != "CONNECT":
                client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                client.close()
                return
            raw_host, _, port = parts[1].rpartition(":")
            try:
                host = validate_hostname(raw_host)
            except ValueError:
                self._append_log("deny invalid-host")
                client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                client.close()
                return
            if not _PORT_RE.fullmatch(port) or int(port) > 65535:
                self._append_log("deny invalid-port")
                client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                client.close()
                return
            if host not in self.allow or port != "443":
                self._append_log(f"deny {host}:{port}")
                client.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                client.close()
                return
            self._append_log(f"allow {host}:{port}")
            upstream, up_leftover = self._connect_upstream_with_leftover(host)
            try:
                client.settimeout(None)
                upstream.settimeout(None)
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if up_leftover:
                    client.sendall(up_leftover)
                if leftover:
                    upstream.sendall(leftover)
            except BaseException:
                try:
                    upstream.close()
                except OSError:
                    pass
                raise
            self._relay(client, upstream)
        except OSError as e:
            self._append_log(f"error {type(e).__name__}: {e}")
            try:
                client.close()
            except OSError:
                pass

    def bind(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        srv = socket.socket(socket.AF_UNIX)
        try:
            srv.bind(self.sock_path)
            os.chmod(self.sock_path, 0o600)
            srv.listen(16)
        except OSError:
            srv.close()
            raise
        self._srv = srv
        return srv

    def serve_forever(self):
        srv = self._srv if self._srv is not None else self.bind()
        while True:
            client, _ = srv.accept()
            if not self._sem.acquire(blocking=False):
                self._append_log("deny concurrency-limit")
                try:
                    client.sendall(b"HTTP/1.1 503 Service Unavailable\r\n\r\n")
                except OSError:
                    pass
                try:
                    client.close()
                except OSError:
                    pass
                continue
            threading.Thread(
                target=self._handle_with_release, args=(client,), daemon=True
            ).start()


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_bwrap_cmd(binary, run_dir, mode, url, outfile, settle_ms, extra, timeout=45):
    cpu_limit = max(1, int(timeout))
    inner = (
        f"socat TCP-LISTEN:18099,bind=127.0.0.1,fork,reuseaddr,max-children={MAX_PROXY_CONNS} "
        "UNIX-CONNECT:/proxy/proxy.sock 2>/dev/null & "
        "spid=$!; "
        "i=0; while ! socat -T1 - TCP:127.0.0.1:18099 </dev/null >/dev/null 2>&1; "
        "do i=$((i+1)); test $i -lt 30 || break; sleep 0.1; done; "
        'mode=$1; url=$2; out=$3; shift 3; '
        f"(ulimit -c 0 && ulimit -f {MAX_FSIZE_BLOCKS} && ulimit -t {cpu_limit} "
        f"&& ulimit -n {MAX_NOFILE} && ulimit -v {MAX_VMEM_KIB} && "
        'exec /work/blood-browser "$mode" "$url" -o "$out" '
        f'--proxy http://127.0.0.1:18099 --settle-ms {int(settle_ms)} -j 1 "$@"); '
        "rc=$?; kill $spid 2>/dev/null; exit $rc"
    )
    return [
        "bwrap",
        "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
        "--setenv", "HOME", "/home/sandbox",
        "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "LANG", "C.UTF-8",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin",
        "--ro-bind", "/etc/ssl/certs", "/etc/ssl/certs",
        "--size", "4096", "--tmpfs", "/proc", "--remount-ro", "/proc",
        "--dev", "/dev",
        "--size", str(MAX_TMPFS_BYTES), "--tmpfs", "/tmp",
        "--dir", "/work",
        "--ro-bind", binary, "/work/blood-browser",
        "--bind", os.path.join(run_dir, "out"), "/work/out",
        "--bind", os.path.join(run_dir, "home"), "/home/sandbox",
        "--ro-bind", os.path.join(run_dir, "proxy"), "/proxy",
        "--remount-ro", "/dev",
        "--remount-ro", "/",
        "--chdir", "/work/out",
        "/bin/sh", "-c", inner, "sh", mode, url, outfile, *extra,
    ]


def _cleanup_run_dir(run_dir):
    """Remove run_dir without following symlinks, restoring directory modes first."""
    stack = [run_dir]
    while stack:
        current = stack.pop()
        try:
            st = os.lstat(current)
            if not stat.S_ISDIR(st.st_mode):
                continue
            if (st.st_mode & 0o700) != 0o700:
                os.chmod(current, 0o700)
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                    except OSError:
                        pass
        except OSError:
            pass
    shutil.rmtree(run_dir, ignore_errors=True)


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
    try:
        extra = validate_extra_args(extra)
    except ValueError as e:
        ap.error(str(e))
    if os.path.basename(args.output) != args.output or args.output.startswith((".", "-")):
        ap.error("output must be a plain filename")
    try:
        host = validate_url(args.url)
        allow_hosts = [host] + [validate_hostname(h) for h in args.allow]
    except ValueError as e:
        ap.error(str(e))
    binary = shutil.which(args.binary) or args.binary
    if not os.path.isfile(binary):
        ap.error(f"blood-browser binary not found: {args.binary}")
    binary = os.path.abspath(binary)
    if args.sha256 is not None:
        if not _SHA256_RE.fullmatch(args.sha256):
            ap.error("--sha256 must be a 64-character hex digest")
        if sha256_of(binary) != args.sha256.lower():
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
        try:
            proxy = AllowlistProxy(
                os.path.join(run_dir, "proxy", "proxy.sock"),
                allow_hosts,
                upstream,
            )
        except ValueError as e:
            ap.error(str(e))
        try:
            proxy.bind()
        except OSError as e:
            print(
                f"error: failed to bind proxy socket {proxy.sock_path!r} ({e}); "
                "if the path is too long, set a shorter TMPDIR",
                file=sys.stderr,
            )
            return 1
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        cmd = build_bwrap_cmd(binary, run_dir, args.mode, args.url,
                              args.output, args.settle_ms, extra, timeout=args.timeout)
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
            try:
                written = copy_output_safely(out_path, args.output)
            except OSError as e:
                print(f"error: {e}", file=sys.stderr)
                return 1
            print(f"wrote {args.output} ({written} bytes)", file=sys.stderr)
        return rc
    finally:
        if args.keep_run:
            print(f"run dir kept: {run_dir}", file=sys.stderr)
        else:
            _cleanup_run_dir(run_dir)


if __name__ == "__main__":
    sys.exit(main())
