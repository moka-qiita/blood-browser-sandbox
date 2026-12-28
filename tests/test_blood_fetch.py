import collections
import hashlib
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import blood_fetch
from blood_fetch import AllowlistProxy, build_bwrap_cmd, is_public_ip, main, sha256_of, validate_url


def _connect_unix(sock_path, timeout=5.0, deadline=2.0):
    """Connect to a proxy Unix socket, retrying while listen() is not ready.

    The socket file appears at bind() time, before listen(), so an immediate
    connect can be refused on a loaded CI runner. Retry briefly instead of
    treating that startup race as a test failure.
    """
    end = time.monotonic() + deadline
    while True:
        client = socket.socket(socket.AF_UNIX)
        client.settimeout(timeout)
        try:
            client.connect(sock_path)
            return client
        except (ConnectionRefusedError, FileNotFoundError):
            client.close()
            if time.monotonic() >= end:
                raise
            time.sleep(0.02)


class TestBaselineCompatibility(unittest.TestCase):
    """Preserves all 17 original assertions without external dependencies."""

    def test_validate_url_accepts_https(self):
        self.assertEqual(validate_url("https://example.com/path?q=1"), "example.com")
        self.assertEqual(validate_url("https://EXAMPLE.com:443/"), "example.com")

    def test_validate_url_rejects_original_cases(self):
        bad_urls = [
            "http://example.com/",
            "https://user:pass@example.com/",
            "https://example.com:8443/",
            "https://127.0.0.1/admin",
            "https://[::1]/",
            "file:///etc/passwd",
            "https://",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    validate_url(url)

    def test_is_public_ip_original_cases(self):
        cases = [
            ("93.184.216.34", True),
            ("8.8.8.8", True),
            ("127.0.0.1", False),
            ("10.0.0.1", False),
            ("192.168.1.1", False),
            ("169.254.1.1", False),
            ("::1", False),
            ("fe80::1", False),
        ]
        for ip, expected in cases:
            with self.subTest(ip=ip):
                self.assertIs(is_public_ip(ip), expected)


class TestH01NewSession(unittest.TestCase):
    def test_bwrap_cmd_includes_new_session(self):
        cmd = build_bwrap_cmd(
            "/usr/bin/true", "/tmp/run", "markdown",
            "https://example.com/", "out.md", 1000, [],
        )
        self.assertIn("--new-session", cmd)


class TestH02ExtraAllowlist(unittest.TestCase):
    def test_validate_extra_args_accepts_v016_display_flags(self):
        self.assertTrue(hasattr(blood_fetch, "validate_extra_args"))
        extra = [
            "--full-page",
            "--no-js",
            "--width", "1280",
            "--height=720",
            "--viewport", "1280x720",
            "--scale", "2",
            "--selector", "main article",
            "--format", "png",
            "--quality=85",
        ]
        self.assertEqual(blood_fetch.validate_extra_args(extra), extra)

    def test_validate_extra_args_rejects_dangerous_and_unknown(self):
        self.assertTrue(hasattr(blood_fetch, "validate_extra_args"))
        bad_cases = [
            ["-bfoo"],
            ["-HX-Test:1"],
            ["-Aevil"],
            ["--"],
            ["--no-proxy", "*"],
            ["--cookie-file", "/tmp/c.json"],
            ["--wait-function", "1"],
            ["-o", "other.txt"],
            ["-oother.txt"],
            ["https://evil.example/"],
            ["-j", "8"],
            ["--timeout", "999"],
            ["--settle-ms", "999999"],
            ["--width"],
            ["--width", "--insecure"],
            ["--full-page=1"],
            ["--width", "100\n--insecure"],
        ]
        for extra in bad_cases:
            with self.subTest(extra=extra):
                with self.assertRaises(ValueError):
                    blood_fetch.validate_extra_args(extra)

    def test_required_options_precede_extra_in_bwrap_cmd(self):
        cmd = build_bwrap_cmd(
            "/usr/bin/true", "/tmp/run", "markdown",
            "https://example.com/", "out.md", 1000, ["--full-page"],
        )
        inner = cmd[cmd.index("-c") + 1]
        proxy_pos = inner.index("--proxy http://127.0.0.1:18099")
        extra_pos = inner.index('"$@"')
        self.assertLess(proxy_pos, extra_pos)


class TestH03SafeOutputCopy(unittest.TestCase):
    def test_copy_output_safely_rejects_destination_symlink_and_dir(self):
        self.assertTrue(hasattr(blood_fetch, "copy_output_safely"))
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "src.md")
            with open(src, "wb") as f:
                f.write(b"new content")

            # Existing symlink destination must not be followed
            victim = os.path.join(td, "victim.txt")
            with open(victim, "wb") as f:
                f.write(b"keep-me")
            link_dst = os.path.join(td, "dst_link.md")
            os.symlink(victim, link_dst)
            with self.assertRaises(OSError):
                blood_fetch.copy_output_safely(src, link_dst)
            with open(victim, "rb") as f:
                self.assertEqual(f.read(), b"keep-me")

            # Dangling symlink destination must be rejected
            dangling_target = os.path.join(td, "missing.txt")
            dangling_dst = os.path.join(td, "dangling.md")
            os.symlink(dangling_target, dangling_dst)
            with self.assertRaises(OSError):
                blood_fetch.copy_output_safely(src, dangling_dst)
            self.assertFalse(os.path.exists(dangling_target))

            # Directory destination must be rejected
            dir_dst = os.path.join(td, "out_dir")
            os.mkdir(dir_dst)
            with self.assertRaises(OSError):
                blood_fetch.copy_output_safely(src, dir_dst)

            # Source symlink must be rejected
            src_link = os.path.join(td, "src_link.md")
            os.symlink(src, src_link)
            reg_dst = os.path.join(td, "regular.md")
            with self.assertRaises(OSError):
                blood_fetch.copy_output_safely(src_link, reg_dst)

            # Overwriting an existing regular file remains allowed
            with open(reg_dst, "wb") as f:
                f.write(b"old content")
            written = blood_fetch.copy_output_safely(src, reg_dst)
            self.assertEqual(written, len(b"new content"))
            with open(reg_dst, "rb") as f:
                self.assertEqual(f.read(), b"new content")
            self.assertFalse(os.path.islink(reg_dst))


class TestH04UpstreamProxyFailClosed(unittest.TestCase):
    def test_rejects_https_and_invalid_upstream_proxy(self):
        bad_upstreams = [
            "https://proxy.example.com:8443",
            "https://user:pass@proxy.example.com:8443",
            "socks5://proxy.example.com:1080",
            "http://",
        ]
        for upstream in bad_upstreams:
            with self.subTest(upstream=upstream):
                with self.assertRaises(ValueError):
                    AllowlistProxy("/tmp/test.sock", ["example.com"], upstream_url=upstream)

    def test_accepts_http_upstream_proxy(self):
        proxy = AllowlistProxy(
            "/tmp/test.sock", ["example.com"],
            upstream_url="http://user:pass@proxy.example.com:3128",
        )
        self.assertEqual(proxy.upstream.scheme, "http")
        self.assertEqual(proxy.upstream.hostname, "proxy.example.com")


class TestH05HostnameAndRelatedValidation(unittest.TestCase):
    def test_validate_hostname_and_url_m04(self):
        self.assertTrue(hasattr(blood_fetch, "validate_hostname"))
        self.assertEqual(blood_fetch.validate_hostname("CDN.Example.COM"), "cdn.example.com")

        bad_hosts = [
            "",
            "example.com.",
            ".example.com",
            "exam..ple.com",
            "example.com\r\nX-Injected: 1",
            "example.com/path",
            "example.com:443",
            "127.0.0.1",
            "::1",
            "2130706433",
            "0x7f000001",
            "0177.0.0.1",
            "127.1",
            "bad_host.example.com",
            "a" * 64 + ".com",
        ]
        for host in bad_hosts:
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    blood_fetch.validate_hostname(host)

        bad_urls = [
            "https://2130706433/",
            "https://0x7f000001/",
            "https://0177.0.0.1/",
            "https://127.1/",
            "https://example.com./",
            "https://@example.com/",
            "https://:@example.com/",
            "https://example.com/a\r\nb",
            "https://example.com\\@evil.com/",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    validate_url(url)

    def test_proxy_rejects_invalid_allow_host(self):
        with self.assertRaises(ValueError):
            AllowlistProxy("/tmp/test.sock", ["example.com\r\nX-Test: 1"])
        with self.assertRaises(ValueError):
            AllowlistProxy("/tmp/test.sock", ["127.0.0.1"])

    def test_upstream_status_200_strict_m05(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        responses = [
            b"HTTP/1.1 403 Forbidden 200\r\n\r\n",
            b"HTTP/1.1 2000 Weird\r\n\r\n",
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
        ]

        def fake_upstream():
            for payload in responses:
                conn, _ = srv.accept()
                conn.recv(4096)
                conn.sendall(payload)
                conn.close()

        t = threading.Thread(target=fake_upstream, daemon=True)
        t.start()
        try:
            proxy = AllowlistProxy(
                "/tmp/test.sock", ["example.com"],
                upstream_url=f"http://127.0.0.1:{port}",
            )
            with self.assertRaises(OSError):
                proxy._connect_upstream("example.com")
            with self.assertRaises(OSError):
                proxy._connect_upstream("example.com")
            sock = proxy._connect_upstream("example.com")
            sock.close()
        finally:
            t.join(timeout=2)
            srv.close()

    def test_sha256_empty_or_invalid_rejected_m10(self):
        with tempfile.TemporaryDirectory() as td:
            fake_bin = os.path.join(td, "fake-browser")
            with open(fake_bin, "wb") as f:
                f.write(b"#!/bin/sh\nexit 0\n")
            os.chmod(fake_bin, 0o755)

            for bad_sha in ("", "not-a-hex-digest", "deadbeef"):
                with self.subTest(sha256=bad_sha):
                    with self.assertRaises(SystemExit) as cm:
                        blood_fetch.main([
                            "markdown", "https://example.com/",
                            "-o", "out.md",
                            "--binary", fake_bin,
                            "--sha256", bad_sha,
                        ])
                    self.assertNotEqual(cm.exception.code, 0)


class TestH06NonPublicIPs(unittest.TestCase):
    def test_rejects_cgnat_nat64_and_mapped_non_public(self):
        cases = [
            ("100.64.0.0", False),
            ("100.64.0.1", False),
            ("100.100.100.200", False),
            ("100.127.255.255", False),
            ("64:ff9b::93.184.216.34", False),
            ("64:ff9b::127.0.0.1", False),
            ("64:ff9b:1::10.0.0.1", False),
            ("::ffff:127.0.0.1", False),
            ("::ffff:100.64.0.1", False),
            ("::ffff:93.184.216.34", False),
            ("2002:7f00:0001::1", False),
            ("2002:6440:0001::1", False),
            ("2606:2800:220:1:248:1893:25c8:1946", True),
        ]
        for ip, expected in cases:
            with self.subTest(ip=ip):
                self.assertIs(is_public_ip(ip), expected)


class TestH07ResourceLimits(unittest.TestCase):
    def test_tmpfs_size_and_subshell_ulimit_no_preexec_fn(self):
        cmd = build_bwrap_cmd(
            "/usr/bin/true", "/tmp/run", "markdown",
            "https://example.com/", "out.md", 1000, [], timeout=30,
        )
        tmpfs_idx = cmd.index("/tmp")
        self.assertEqual(cmd[tmpfs_idx - 3 : tmpfs_idx + 1],
                         ["--size", str(blood_fetch.MAX_TMPFS_BYTES), "--tmpfs", "/tmp"])

        inner = cmd[cmd.index("-c") + 1]
        self.assertIn("ulimit -c 0", inner)
        self.assertIn(f"ulimit -f {blood_fetch.MAX_FSIZE_BLOCKS}", inner)
        self.assertIn("ulimit -t 30", inner)
        self.assertIn(f"ulimit -n {blood_fetch.MAX_NOFILE}", inner)
        self.assertIn(f"ulimit -v {blood_fetch.MAX_VMEM_KIB}", inner)
        # Ensure ulimit runs after socat is started
        self.assertLess(inner.index("spid=$!"), inner.index("ulimit -c 0"))

    def test_copy_output_safely_enforces_max_bytes(self):
        self.assertTrue(hasattr(blood_fetch, "copy_output_safely"))
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "big.bin")
            dst = os.path.join(td, "out.bin")
            with open(src, "wb") as f:
                f.write(b"x" * 2048)
            with self.assertRaises(OSError):
                blood_fetch.copy_output_safely(src, dst, max_bytes=1024)
            self.assertFalse(os.path.exists(dst))


class TestH08ProxyDoS(unittest.TestCase):
    def test_socat_has_max_children(self):
        cmd = build_bwrap_cmd(
            "/usr/bin/true", "/tmp/run", "markdown",
            "https://example.com/", "out.md", 1000, [],
        )
        inner = cmd[cmd.index("-c") + 1]
        self.assertIn("max-children=", inner)

    def test_proxy_header_timeout_returns_408(self):
        proxy = AllowlistProxy("/tmp/test.sock", ["example.com"], header_timeout=0.15)
        c_sock, s_sock = socket.socketpair()
        try:
            t = threading.Thread(target=proxy._handle, args=(s_sock,), daemon=True)
            t.start()
            c_sock.sendall(b"CONNECT example.com:443 HTTP/1.1\r\n")
            c_sock.settimeout(2.0)
            resp = c_sock.recv(4096)
            self.assertIn(b"408", resp)
            t.join(timeout=2.0)
        finally:
            c_sock.close()

    def test_proxy_concurrency_cap_returns_503(self):
        with tempfile.TemporaryDirectory() as td:
            sock_path = os.path.join(td, "proxy.sock")
            proxy = AllowlistProxy(
                sock_path, ["example.com"], max_conns=1, header_timeout=2.0,
            )
            t = threading.Thread(target=proxy.serve_forever, daemon=True)
            t.start()
            for _ in range(50):
                if os.path.exists(sock_path):
                    break
                time.sleep(0.02)

            c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                c1 = _connect_unix(sock_path)
                c1.sendall(b"CONNECT example.com:443")
                time.sleep(0.05)

                c2 = _connect_unix(sock_path)
                c2.settimeout(1.0)
                resp = c2.recv(4096)
                self.assertIn(b"503", resp)
            finally:
                c1.close()
                c2.close()

    def test_proxy_log_is_bounded(self):
        proxy = AllowlistProxy("/tmp/test.sock", ["example.com"])
        self.assertIsInstance(proxy.log, collections.deque)
        self.assertIsNotNone(proxy.log.maxlen)
        self.assertLessEqual(proxy.log.maxlen, 500)


class TestProxy(unittest.TestCase):
    def _start_proxy(self, allow, upstream_url=None):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        sock_path = os.path.join(tmp, "proxy.sock")
        proxy = AllowlistProxy(sock_path, allow, upstream_url)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        for _ in range(100):
            if os.path.exists(sock_path):
                break
            threading.Event().wait(0.02)
        return proxy, sock_path

    def _connect(self, sock_path, target):
        client = socket.socket(socket.AF_UNIX)
        client.settimeout(5)
        client = _connect_unix(sock_path)
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        return client

    def test_denies_non_allowlisted_host(self):
        _, sock_path = self._start_proxy(["example.com"])
        client = self._connect(sock_path, "evil.example:443")
        self.assertIn(b"403", client.recv(4096))
        client.close()

    def test_denies_non_443_port(self):
        _, sock_path = self._start_proxy(["example.com"])
        client = self._connect(sock_path, "example.com:80")
        self.assertIn(b"403", client.recv(4096))
        client.close()

    def test_rejects_non_connect(self):
        _, sock_path = self._start_proxy(["example.com"])
        client = socket.socket(socket.AF_UNIX)
        client.settimeout(5)
        client = _connect_unix(sock_path)
        client.sendall(b"GET http://example.com/ HTTP/1.1\r\n\r\n")
        self.assertIn(b"405", client.recv(4096))
        client.close()

    def test_allows_allowlisted_via_upstream(self):
        upstream = socket.socket()
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(1)
        self.addCleanup(upstream.close)
        port = upstream.getsockname()[1]

        def serve_upstream():
            conn, _ = upstream.accept()
            req = b""
            while b"\r\n\r\n" not in req:
                req += conn.recv(4096)
            assert b"CONNECT example.com:443" in req
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            data = conn.recv(4096)
            conn.sendall(b"echo:" + data)
            conn.close()

        threading.Thread(target=serve_upstream, daemon=True).start()
        _, sock_path = self._start_proxy(["example.com"], f"http://127.0.0.1:{port}")
        client = self._connect(sock_path, "example.com:443")
        self.assertIn(b"200", client.recv(4096))
        client.sendall(b"ping")
        self.assertEqual(client.recv(4096), b"echo:ping")
        client.close()



class TestWrapperExtras(unittest.TestCase):
    def test_sha256_of(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"blood")
            path = f.name
        self.addCleanup(os.unlink, path)
        self.assertEqual(sha256_of(path), hashlib.sha256(b"blood").hexdigest())

    def test_main_rejects_cookie_extra(self):
        with self.assertRaises(SystemExit):
            main(["markdown", "https://example.com", "-o", "o.md", "--", "--cookie", "a=b"])

    def test_main_rejects_leading_dash_output(self):
        import io
        for flag in ("--output=-foo", "-o=-foo"):
            stderr = io.StringIO()
            with self.subTest(flag=flag), mock.patch.object(sys, "stderr", stderr):
                with self.assertRaises(SystemExit) as ctx:
                    main(["markdown", "https://example.com", flag])
                self.assertNotEqual(ctx.exception.code, 0)
                self.assertIn("output", stderr.getvalue())

    def test_main_fails_fast_on_long_tmpdir(self):
        import io
        base = tempfile.mkdtemp(prefix="bf-e1-")
        self.addCleanup(shutil.rmtree, base, True)
        long_tmp = os.path.join(base, "a" * 120)
        os.makedirs(long_tmp)
        mock_bin = os.path.join(base, "mock-blood-browser")
        with open(mock_bin, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(mock_bin, 0o755)
        stderr = io.StringIO()
        start = time.monotonic()
        with mock.patch.dict(os.environ, {"TMPDIR": long_tmp}), \
             mock.patch.object(tempfile, "tempdir", None), \
             mock.patch.object(blood_fetch.subprocess, "run") as mock_run, \
             mock.patch.object(sys, "stderr", stderr):
            rc = main(["markdown", "https://example.com", "-o", "o.md", "--binary", mock_bin])
        elapsed = time.monotonic() - start
        self.assertNotEqual(rc, 0)
        mock_run.assert_not_called()
        self.assertLess(elapsed, 2.0, f"expected fast failure, took {elapsed:.2f}s")
        err_text = stderr.getvalue()
        self.assertTrue(
            "AF_UNIX" in err_text or "too long" in err_text.lower() or "TMPDIR" in err_text,
            f"expected clear error message, got: {err_text!r}",
        )

def _bwrap_usable():
    if not (shutil.which("bwrap") and shutil.which("socat")):
        return False
    import subprocess
    return subprocess.run(
        ["bwrap", "--unshare-all", "--ro-bind", "/usr", "/usr",
         "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
         "--symlink", "usr/bin", "/bin", "/bin/true"],
        capture_output=True).returncode == 0


@unittest.skipUnless(_bwrap_usable(), "usable bwrap/socat required")
class TestEndToEnd(unittest.TestCase):
    def test_mock_binary_in_box(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        mock = os.path.join(tmp, "blood-browser")
        with open(mock, "w") as f:
            f.write(
                "#!/bin/sh\n"
                "out=''\n"
                "while [ $# -gt 0 ]; do if [ \"$1\" = '-o' ]; then out=\"$2\"; fi; shift; done\n"
                "if [ -e /etc/passwd ]; then echo LEAK > \"$out\"; else echo hello-from-box > \"$out\"; fi\n"
            )
        os.chmod(mock, 0o755)
        cwd = os.getcwd()
        os.chdir(tmp)
        try:
            rc = main(["markdown", "https://example.com", "-o", "o.md", "--binary", mock])
        finally:
            os.chdir(cwd)
        self.assertEqual(rc, 0)
        with open(os.path.join(tmp, "o.md")) as f:
            self.assertEqual(f.read().strip(), "hello-from-box")

    def test_proc_not_writable_in_box(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        mock_bin = os.path.join(tmp, "blood-browser")
        with open(mock_bin, "w") as f:
            f.write(
                "#!/bin/sh\n"
                "out=''\n"
                "while [ $# -gt 0 ]; do if [ \"$1\" = '-o' ]; then out=\"$2\"; fi; shift; done\n"
                "w1=no; touch /proc/testfile 2>/dev/null && w1=yes\n"
                "w2=no; chmod u+w /proc 2>/dev/null && touch /proc/testfile 2>/dev/null && w2=yes\n"
                "realproc=no; [ -e /proc/self/cmdline ] && realproc=yes\n"
                "echo \"w1=$w1 w2=$w2 realproc=$realproc\" > \"$out\"\n"
            )
        os.chmod(mock_bin, 0o755)
        cwd = os.getcwd()
        os.chdir(tmp)
        try:
            rc = main(["markdown", "https://example.com", "-o", "o.md", "--binary", mock_bin])
        finally:
            os.chdir(cwd)
        self.assertEqual(rc, 0)
        with open(os.path.join(tmp, "o.md")) as f:
            self.assertEqual(f.read().strip(), "w1=no w2=no realproc=no")



class TestMediumFixes(unittest.TestCase):
    def test_bwrap_cmd_reduced_exposure(self):
        cmd = build_bwrap_cmd("/tmp/bb", "/tmp/run", "markdown", "https://example.com", "o.md", 1000, [])
        joined = " ".join(cmd)
        self.assertNotIn("/etc/hosts", joined)
        self.assertNotIn("resolv.conf", joined)
        i = cmd.index("/proxy")
        self.assertEqual(cmd[i - 2], "--ro-bind")

    def test_proc_mount_capped_and_readonly(self):
        cmd = build_bwrap_cmd("/tmp/bb", "/tmp/run", "markdown", "https://example.com", "o.md", 1000, [])
        proc_idx = cmd.index("/proc")
        self.assertGreaterEqual(proc_idx, 3)
        self.assertEqual(cmd[proc_idx - 3], "--size")
        self.assertEqual(cmd[proc_idx - 1], "--tmpfs")
        proc_size = int(cmd[proc_idx - 2])
        self.assertGreater(proc_size, 0)
        self.assertLessEqual(proc_size, blood_fetch.MAX_TMPFS_BYTES)
        self.assertEqual(cmd[proc_idx + 1 : proc_idx + 3], ["--remount-ro", "/proc"])

    def test_direct_ipv6_sockaddr(self):
        proxy = AllowlistProxy("/tmp/x.sock", ["example.com"])
        sockaddr6 = ("2606:2800:220:1:248:1893:25c8:1946", 443, 123, 4)
        sockaddr4 = ("93.184.216.34", 443)
        fake = [
            (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr6),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr4),
        ]
        created = []

        class FakeSock:
            def __init__(self, family, socktype, proto):
                self.args = (family, socktype, proto)
                self.timeouts = []
                self.connected_to = None
                self.closed = False
                created.append(self)

            def settimeout(self, t):
                self.timeouts.append(t)

            def connect(self, sockaddr):
                self.connected_to = sockaddr
                if sockaddr[0].startswith("2606:"):
                    raise OSError("network unreachable")

            def close(self):
                self.closed = True

        with mock.patch.object(blood_fetch.socket, "getaddrinfo", return_value=fake), \
             mock.patch.object(blood_fetch.socket, "socket", side_effect=FakeSock):
            res = proxy._connect_upstream("example.com")

        self.assertEqual(len(created), 2)
        s6, s4 = created
        self.assertEqual(s6.args, (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP))
        self.assertEqual(s6.timeouts, [15])
        self.assertEqual(s6.connected_to, sockaddr6)
        self.assertTrue(s6.closed)
        self.assertIs(res, s4)
        self.assertEqual(s4.args, (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP))
        self.assertEqual(s4.timeouts, [15])
        self.assertEqual(s4.connected_to, sockaddr4)
        self.assertFalse(s4.closed)

    def test_direct_connect_closes_on_non_oserror(self):
        proxy = AllowlistProxy("/tmp/x.sock", ["example.com"])
        sockaddr6 = ("2606:2800:220:1:248:1893:25c8:1946", 443, 0, 0)
        fake = [(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr6)]

        for fail_in in ("settimeout", "connect"):
            with self.subTest(fail_in=fail_in):
                created = []

                class FakeSock:
                    def __init__(self, family, socktype, proto):
                        self.closed = False
                        created.append(self)

                    def settimeout(self, t):
                        if fail_in == "settimeout":
                            raise RuntimeError("boom settimeout")

                    def connect(self, sockaddr):
                        if fail_in == "connect":
                            raise RuntimeError("boom connect")

                    def close(self):
                        self.closed = True

                with mock.patch.object(blood_fetch.socket, "getaddrinfo", return_value=fake), \
                     mock.patch.object(blood_fetch.socket, "socket", side_effect=FakeSock):
                    with self.assertRaises(RuntimeError):
                        proxy._connect_upstream("example.com")
                self.assertEqual(len(created), 1)
                self.assertTrue(created[0].closed)

    def test_handle_clears_upstream_timeout_before_leftover_and_relay(self):
        class RecordingSock:
            def __init__(self, timeout=15):
                self.timeout = timeout
                self.events = []
                self.closed = False

            def settimeout(self, t):
                self.timeout = t
                self.events.append(("settimeout", t))

            def sendall(self, data):
                self.events.append(("sendall", self.timeout, data))

            def close(self):
                self.closed = True

        # Direct mode mock
        proxy_direct = AllowlistProxy("/tmp/x.sock", ["example.com"])
        up_direct = RecordingSock(timeout=15)
        client_a, client_b = socket.socketpair()
        self.addCleanup(client_a.close)
        self.addCleanup(client_b.close)
        client_b.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nLEFT")
        relay_seen = {}

        def fake_relay(c, u):
            relay_seen["timeout"] = u.timeout
            u.events.append(("relay", u.timeout))

        with mock.patch.object(proxy_direct, "_connect_upstream_with_leftover", return_value=(up_direct, b"")), \
             mock.patch.object(proxy_direct, "_relay", side_effect=fake_relay):
            proxy_direct._handle(client_a)

        self.assertEqual(relay_seen.get("timeout"), None)
        self.assertEqual(
            up_direct.events,
            [("settimeout", None), ("sendall", None, b"LEFT"), ("relay", None)],
        )

        # Upstream proxy mode with real loopback sockets
        upstream_srv = socket.socket()
        upstream_srv.bind(("127.0.0.1", 0))
        upstream_srv.listen(1)
        self.addCleanup(upstream_srv.close)
        port = upstream_srv.getsockname()[1]

        def serve():
            conn, _ = upstream_srv.accept()
            req = b""
            while b"\r\n\r\n" not in req:
                req += conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            conn.close()

        threading.Thread(target=serve, daemon=True).start()
        proxy_up = AllowlistProxy("/tmp/x.sock", ["example.com"], f"http://127.0.0.1:{port}")
        c1, c2 = socket.socketpair()
        self.addCleanup(c1.close)
        self.addCleanup(c2.close)
        c2.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        up_seen = {}

        def capture_relay(c, u):
            up_seen["timeout"] = u.gettimeout()
            u.close()
            c.close()

        with mock.patch.object(proxy_up, "_relay", side_effect=capture_relay):
            proxy_up._handle(c1)

        self.assertIn("timeout", up_seen)
        self.assertIsNone(up_seen["timeout"])

    def test_connect_pipelined_bytes_relayed(self):
        upstream = socket.socket(); upstream.bind(("127.0.0.1", 0)); upstream.listen(1)
        self.addCleanup(upstream.close)
        port = upstream.getsockname()[1]
        received = {}

        def serve():
            conn, _ = upstream.accept()
            req = b""
            while b"\r\n\r\n" not in req:
                req += conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            received["data"] = conn.recv(4096)
            conn.close()
        threading.Thread(target=serve, daemon=True).start()
        tmp = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, tmp, True)
        sock_path = os.path.join(tmp, "p.sock")
        proxy = AllowlistProxy(sock_path, ["example.com"], f"http://127.0.0.1:{port}")
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        for _ in range(100):
            if os.path.exists(sock_path): break
            threading.Event().wait(0.02)
        client = _connect_unix(sock_path)
        client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nPIPELINED")
        self.assertIn(b"200", client.recv(4096))
        client.close()
        for _ in range(100):
            if "data" in received: break
            threading.Event().wait(0.02)
        self.assertEqual(received.get("data"), b"PIPELINED")

    def test_connect_oversized_header_rejected(self):
        tmp = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, tmp, True)
        sock_path = os.path.join(tmp, "p.sock")
        proxy = AllowlistProxy(sock_path, ["example.com"])
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        for _ in range(100):
            if os.path.exists(sock_path): break
            threading.Event().wait(0.02)
        client = _connect_unix(sock_path)
        client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nX: " + b"A" * 20000)
        self.assertIn(b"431", client.recv(4096))
        client.close()

    def _start_proxy_with_upstream(self, on_upstream_conn=None):
        upstream = None
        upstream_url = None
        if on_upstream_conn is not None:
            upstream = socket.socket()
            upstream.bind(("127.0.0.1", 0))
            upstream.listen(4)
            self.addCleanup(upstream.close)
            port = upstream.getsockname()[1]
            upstream_url = f"http://127.0.0.1:{port}"

            def accept_loop():
                while True:
                    try:
                        conn, _ = upstream.accept()
                    except OSError:
                        break
                    threading.Thread(target=on_upstream_conn, args=(conn,), daemon=True).start()

            threading.Thread(target=accept_loop, daemon=True).start()

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        sock_path = os.path.join(tmp, "p.sock")
        proxy = AllowlistProxy(sock_path, ["example.com"], upstream_url)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        for _ in range(100):
            if os.path.exists(sock_path):
                break
            threading.Event().wait(0.02)
        return sock_path, proxy

    def test_connect_header_exact_limit_and_limit_plus_one(self):
        def serve(conn):
            try:
                req = b""
                while b"\r\n\r\n" not in req:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    req += chunk
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            finally:
                conn.close()

        sock_path, _ = self._start_proxy_with_upstream(serve)
        prefix = b"CONNECT example.com:443 HTTP/1.1\r\nX: "
        suffix = b"\r\n\r\n"

        # Exactly 16384 bytes (including \r\n\r\n) -> 200
        exact_hdr = prefix + b"A" * (16384 - len(prefix) - len(suffix)) + suffix
        self.assertEqual(len(exact_hdr), 16384)
        client = socket.socket(socket.AF_UNIX)
        client.settimeout(5)
        client = _connect_unix(sock_path)
        client.sendall(exact_hdr)
        self.assertIn(b"200", client.recv(4096))
        client.close()

        # 16385 bytes (limit + 1, including \r\n\r\n) -> 431
        over_hdr = prefix + b"A" * (16385 - len(prefix) - len(suffix)) + suffix
        self.assertEqual(len(over_hdr), 16385)
        client = socket.socket(socket.AF_UNIX)
        client.settimeout(5)
        client = _connect_unix(sock_path)
        client.sendall(over_hdr)
        self.assertIn(b"431", client.recv(4096))
        client.close()

    def test_connect_header_split_send_oversized_rejected(self):
        def serve(conn):
            try:
                req = b""
                while b"\r\n\r\n" not in req:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    req += chunk
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            finally:
                conn.close()

        sock_path, _ = self._start_proxy_with_upstream(serve)
        prefix = b"CONNECT example.com:443 HTTP/1.1\r\nX: "
        part1 = prefix + b"A" * (16383 - len(prefix))
        self.assertEqual(len(part1), 16383)

        for label, part2 in [
            ("16383+4", b"\r\n\r\n"),
            ("16383+4096", b"B" * 4092 + b"\r\n\r\n"),
        ]:
            with self.subTest(case=label):
                client = socket.socket(socket.AF_UNIX)
                client.settimeout(5)
                client = _connect_unix(sock_path)
                client.sendall(part1)
                threading.Event().wait(0.05)
                client.sendall(part2)
                self.assertIn(b"431", client.recv(4096))
                client.close()

    def test_connect_small_header_with_20kb_pipelined_body(self):
        received = {}
        payload = b"P" * 20480

        def serve(conn):
            try:
                req = b""
                while b"\r\n\r\n" not in req:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    req += chunk
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                data = b""
                while len(data) < len(payload):
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                received["data"] = data
            finally:
                conn.close()

        sock_path, _ = self._start_proxy_with_upstream(serve)
        header = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
        self.assertEqual(len(header), 59)
        client = socket.socket(socket.AF_UNIX)
        client.settimeout(5)
        client = _connect_unix(sock_path)
        client.sendall(header + payload)
        self.assertIn(b"200", client.recv(4096))
        for _ in range(100):
            if "data" in received:
                break
            threading.Event().wait(0.02)
        client.close()
        self.assertEqual(received.get("data"), payload)

    def test_upstream_closed_when_leftover_or_200_sendall_fails(self):
        class FakeClient:
            def __init__(self, data, fail_200=None):
                self._data = data
                self._fail_200 = fail_200
                self.closed = False

            def settimeout(self, _t):
                pass

            def recv(self, n):
                chunk, self._data = self._data[:n], self._data[n:]
                return chunk

            def sendall(self, data):
                if self._fail_200 is not None and b"200" in data:
                    raise self._fail_200

            def close(self):
                self.closed = True

        class FakeUpstream:
            def __init__(self, fail_send=None):
                self._fail_send = fail_send
                self.closed = False

            def settimeout(self, _t):
                pass

            def sendall(self, _data):
                if self._fail_send is not None:
                    raise self._fail_send

            def close(self):
                self.closed = True

        req_with_leftover = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nEARLY"
        for label, fail_200, fail_upstream, expect_exc in [
            ("leftover_oserror", None, BrokenPipeError("boom"), False),
            ("leftover_non_oserror", None, RuntimeError("boom"), True),
            ("client_200_oserror", BrokenPipeError("boom"), None, False),
            ("client_200_non_oserror", RuntimeError("boom"), None, True),
        ]:
            with self.subTest(case=label):
                tmp = tempfile.mkdtemp()
                self.addCleanup(shutil.rmtree, tmp, True)
                proxy = AllowlistProxy(os.path.join(tmp, "p.sock"), ["example.com"])
                fake_up = FakeUpstream(fail_send=fail_upstream)
                fake_cli = FakeClient(req_with_leftover, fail_200=fail_200)
                with mock.patch.object(proxy, "_connect_upstream_with_leftover", return_value=(fake_up, b"")):
                    if expect_exc:
                        with self.assertRaises(RuntimeError):
                            proxy._handle(fake_cli)
                    else:
                        proxy._handle(fake_cli)
                self.assertTrue(fake_up.closed, f"upstream leaked on {label}")

    def test_upstream_early_bytes_forwarded(self):
        upstream = socket.socket()
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(1)
        self.addCleanup(upstream.close)
        port = upstream.getsockname()[1]

        def serve():
            conn, _ = upstream.accept()
            try:
                req = b""
                while b"\r\n\r\n" not in req:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    req += chunk
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\nEARLY_TLS_BYTES")
            finally:
                conn.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        sock_path = os.path.join(tmp, "p.sock")
        proxy = AllowlistProxy(sock_path, ["example.com"], f"http://127.0.0.1:{port}")
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        for _ in range(100):
            if os.path.exists(sock_path):
                break
            threading.Event().wait(0.02)
        client = socket.socket(socket.AF_UNIX)
        client.settimeout(5)
        client = _connect_unix(sock_path)
        self.addCleanup(client.close)
        client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        received = b""
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            received += chunk
        header, sep, body = received.partition(b"\r\n\r\n")
        self.assertEqual(sep, b"\r\n\r\n")
        self.assertIn(b"200", header)
        self.assertEqual(body, b"EARLY_TLS_BYTES")

    def test_upstream_unterminated_oversized_response_rejected_and_closed(self):
        upstream = socket.socket()
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(1)
        self.addCleanup(upstream.close)
        port = upstream.getsockname()[1]

        def serve():
            conn, _ = upstream.accept()
            try:
                conn.recv(4096)
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\nX: " + b"Z" * 20000)
            except OSError:
                pass
            finally:
                conn.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        created = []
        real_create_connection = blood_fetch.socket.create_connection

        def spy_create_connection(*args, **kwargs):
            s = real_create_connection(*args, **kwargs)
            created.append(s)
            return s

        proxy = AllowlistProxy("/tmp/test.sock", ["example.com"], f"http://127.0.0.1:{port}")
        with mock.patch.object(blood_fetch.socket, "create_connection", side_effect=spy_create_connection):
            with self.assertRaises(OSError):
                proxy._connect_upstream("example.com")
        t.join(timeout=2)
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0].fileno(), -1)

    def test_upstream_socket_closed_on_send_or_recv_failure(self):
        class FailSock:
            def __init__(self, fail_on):
                self.fail_on = fail_on
                self.closed = False

            def sendall(self, data):
                if self.fail_on == "sendall":
                    raise OSError("send boom")

            def recv(self, n):
                if self.fail_on == "recv":
                    raise OSError("recv boom")
                return b""

            def close(self):
                self.closed = True

        proxy = AllowlistProxy("/tmp/test.sock", ["example.com"], "http://127.0.0.1:3128")
        for phase in ("sendall", "recv"):
            with self.subTest(phase=phase):
                fake = FailSock(phase)
                with mock.patch.object(blood_fetch.socket, "create_connection", return_value=fake):
                    with self.assertRaises(OSError):
                        proxy._connect_upstream("example.com")
                self.assertTrue(fake.closed)


class TestRunDirCleanup(unittest.TestCase):
    """Issue #4: run_dir cleanup must handle 000/0500 dirs without following symlinks."""

    def _run_main_with_setup(self, setup_fn):
        base = tempfile.mkdtemp(prefix="bb_cleanup_")
        self.addCleanup(self._safe_rmtree, base)
        run_dir = os.path.join(base, "run")
        os.makedirs(run_dir, exist_ok=True)
        fake_bin = os.path.join(base, "fake-bb")
        with open(fake_bin, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(fake_bin, 0o755)
        out_dir = os.path.join(base, "cwd")
        os.makedirs(out_dir, exist_ok=True)

        def fake_run(cmd, timeout=None):
            with open(os.path.join(run_dir, "out", "o.md"), "w") as f:
                f.write("ok\n")
            setup_fn(run_dir, base)
            return subprocess.CompletedProcess(cmd, 0)

        cwd = os.getcwd()
        os.chdir(out_dir)
        try:
            with mock.patch.object(blood_fetch.tempfile, "mkdtemp", return_value=run_dir), \
                 mock.patch.object(blood_fetch, "build_bwrap_cmd", return_value=[fake_bin]), \
                 mock.patch.object(blood_fetch.subprocess, "run", side_effect=fake_run):
                rc = main(["markdown", "https://example.com", "-o", "o.md", "--binary", fake_bin])
        finally:
            os.chdir(cwd)
        return rc, run_dir, out_dir

    @staticmethod
    def _safe_rmtree(path):
        stack = [path]
        while stack:
            cur = stack.pop()
            try:
                st = os.lstat(cur)
                if not stat.S_ISDIR(st.st_mode):
                    continue
                os.chmod(cur, 0o700)
                with os.scandir(cur) as it:
                    for e in it:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
            except OSError:
                pass
        shutil.rmtree(path, ignore_errors=True)

    def test_cleanup_000_empty_dir(self):
        def setup(run_dir, _base):
            d = os.path.join(run_dir, "out", "d000")
            os.mkdir(d)
            os.chmod(d, 0o000)

        rc, run_dir, out_dir = self._run_main_with_setup(setup)
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(run_dir))
        self.assertTrue(os.path.exists(os.path.join(out_dir, "o.md")))

    def test_cleanup_000_nonempty_dir(self):
        def setup(run_dir, _base):
            d = os.path.join(run_dir, "out", "d000")
            os.mkdir(d)
            with open(os.path.join(d, "f"), "w") as f:
                f.write("x")
            os.chmod(d, 0o000)

        rc, run_dir, _out_dir = self._run_main_with_setup(setup)
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(run_dir))

    def test_cleanup_000_nested_dirs(self):
        def setup(run_dir, _base):
            a = os.path.join(run_dir, "home", "a")
            b = os.path.join(a, "b")
            c = os.path.join(b, "c")
            os.makedirs(c)
            with open(os.path.join(c, "leaf"), "w") as f:
                f.write("x")
            os.chmod(c, 0o000)
            os.chmod(b, 0o000)
            os.chmod(a, 0o000)

        rc, run_dir, _out_dir = self._run_main_with_setup(setup)
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(run_dir))

    def test_cleanup_0500_dir_with_regular_file(self):
        def setup(run_dir, _base):
            ro = os.path.join(run_dir, "out", "ro")
            os.mkdir(ro)
            with open(os.path.join(ro, "f"), "w") as f:
                f.write("x")
            os.chmod(ro, 0o500)

        rc, run_dir, _out_dir = self._run_main_with_setup(setup)
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(run_dir))

    def test_cleanup_0500_dir_external_file_symlink_not_chmodded(self):
        ext_dir = tempfile.mkdtemp(prefix="bb_ext_")
        ext_file = os.path.join(ext_dir, "secret")
        with open(ext_file, "w") as f:
            f.write("host-secret")
        os.chmod(ext_file, 0o400)
        self.addCleanup(shutil.rmtree, ext_dir, True)

        def setup(run_dir, _base):
            ro = os.path.join(run_dir, "out", "ro")
            os.mkdir(ro)
            os.symlink(ext_file, os.path.join(ro, "link"))
            os.chmod(ro, 0o500)

        rc, run_dir, _out_dir = self._run_main_with_setup(setup)
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(run_dir))
        self.assertEqual(stat.S_IMODE(os.lstat(ext_file).st_mode), 0o400)

    def test_cleanup_0500_dir_external_dir_symlink_not_chmodded(self):
        ext_dir = tempfile.mkdtemp(prefix="bb_extdir_")
        target_dir = os.path.join(ext_dir, "protected")
        os.mkdir(target_dir)
        os.chmod(target_dir, 0o500)
        self.addCleanup(self._safe_rmtree, ext_dir)

        def setup(run_dir, _base):
            ro = os.path.join(run_dir, "out", "ro")
            os.mkdir(ro)
            os.symlink(target_dir, os.path.join(ro, "dirlink"))
            os.chmod(ro, 0o500)

        rc, run_dir, _out_dir = self._run_main_with_setup(setup)
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(run_dir))
        self.assertEqual(stat.S_IMODE(os.lstat(target_dir).st_mode), 0o500)


class TestLogSanitization(unittest.TestCase):
    def _start_proxy(self, allow):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        sock_path = os.path.join(tmp, "p.sock")
        proxy = AllowlistProxy(sock_path, allow)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        for _ in range(100):
            if os.path.exists(sock_path):
                break
            threading.Event().wait(0.02)
        return proxy, sock_path

    def _assert_log_clean(self, proxy):
        self.assertTrue(len(proxy.log) > 0)
        for entry in proxy.log:
            self.assertLessEqual(len(entry), 256, f"log entry too long: {len(entry)}")
            self.assertNotIn("\r", entry)
            self.assertNotIn("\n", entry)
            self.assertNotIn("\x1b", entry)
            for ch in entry:
                code = ord(ch)
                self.assertFalse(
                    code <= 0x1F or 0x7F <= code <= 0x9F,
                    f"control char U+{code:04X} found in log entry: {entry!r}",
                )

    def test_connect_port_injection_sanitized_and_rejected(self):
        proxy, sock_path = self._start_proxy(["example.com"])
        client = socket.socket(socket.AF_UNIX)
        client.settimeout(5)
        client = _connect_unix(sock_path)
        payload = "example.com:80\x1b[31m\nINJECTED"
        client.sendall(f"CONNECT {payload} HTTP/1.1\r\nHost: example.com\r\n\r\n".encode("latin1"))
        resp = client.recv(4096)
        client.close()
        self.assertIn(b"400", resp)
        self._assert_log_clean(proxy)
        self.assertTrue(any("invalid-port" in entry for entry in proxy.log))

    def test_connect_oversized_port_rejected(self):
        proxy, sock_path = self._start_proxy(["example.com"])
        client = socket.socket(socket.AF_UNIX)
        client.settimeout(5)
        client = _connect_unix(sock_path)
        payload = "example.com:" + ("8" * 16000)
        client.sendall(f"CONNECT {payload} HTTP/1.1\r\n\r\n".encode("ascii"))
        resp = client.recv(4096)
        client.close()
        self.assertIn(b"400", resp)
        self._assert_log_clean(proxy)

    def test_proxy_log_sanitizes_exception_message_and_caps_length(self):
        proxy, sock_path = self._start_proxy(["example.com"])

        def fail_connect(host):
            raise OSError("boom\r\n\x1b[31mINJECTED\x1b[0m\x7f\x85" + "X" * 1000)

        proxy._connect_upstream_with_leftover = fail_connect
        client = socket.socket(socket.AF_UNIX)
        client.settimeout(5)
        client = _connect_unix(sock_path)
        client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        client.recv(4096)
        client.close()
        for _ in range(50):
            if any(entry.startswith("error OSError:") for entry in proxy.log):
                break
            threading.Event().wait(0.02)
        self._assert_log_clean(proxy)
        self.assertTrue(any(entry.startswith("error OSError:") for entry in proxy.log))


class TestLow34Fixes(unittest.TestCase):
    def test_bwrap_cmd_mounts_only_ssl_certs(self):
        cmd = build_bwrap_cmd("/tmp/bb", "/tmp/run", "markdown", "https://example.com", "o.md", 1000, [])
        ro_binds = [
            (cmd[i + 1], cmd[i + 2])
            for i, tok in enumerate(cmd)
            if tok == "--ro-bind" and i + 2 < len(cmd)
        ]
        self.assertIn(("/etc/ssl/certs", "/etc/ssl/certs"), ro_binds)
        self.assertNotIn(("/etc/ssl", "/etc/ssl"), ro_binds)

    @unittest.skipUnless(_bwrap_usable(), "usable bwrap/socat required")
    def test_bwrap_runtime_ssl_private_hidden_and_ca_readable(self):
        cmd = build_bwrap_cmd("/tmp/bb", "/tmp/run", "markdown", "https://example.com", "o.md", 1000, [])
        ssl_args = []
        for i, tok in enumerate(cmd):
            if tok == "--ro-bind" and i + 2 < len(cmd) and cmd[i + 2].startswith("/etc/ssl"):
                ssl_args.extend(cmd[i:i + 3])
        probe = [
            "bwrap",
            "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
            "--setenv", "PATH", "/usr/bin:/bin",
            "--ro-bind", "/usr", "/usr",
            "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib64", "/lib64",
            "--symlink", "usr/bin", "/bin",
            *ssl_args,
            "--tmpfs", "/proc", "--dev", "/dev",
            "/bin/sh", "-c",
            "python3 -c 'import os, ssl; "
            "assert not os.path.exists(\"/etc/ssl/private\"), \"/etc/ssl/private exposed\"; "
            "assert not os.path.exists(\"/etc/ssl/openssl.cnf\"), \"/etc/ssl/openssl.cnf exposed\"; "
            "ctx = ssl.create_default_context(); "
            "assert ctx.cert_store_stats()[\"x509_ca\"] > 0, \"no CAs loaded\"'",
        ]
        res = subprocess.run(probe, capture_output=True, text=True, timeout=10)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_ci_workflow_enables_default_warnings(self):
        wf_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), ".github", "workflows", "test.yml")
        with open(wf_path, encoding="utf-8") as f:
            content = f.read()
        self.assertIn("-W default -m unittest discover -s tests -v", content)



class TestRootReadOnly(unittest.TestCase):
    """Issue #5: bwrap root / must be remounted read-only after all mounts."""

    def test_bwrap_cmd_remounts_root_readonly_after_mounts(self):
        cmd = build_bwrap_cmd(
            "/tmp/bb", "/tmp/run", "markdown",
            "https://example.com", "o.md", 1000, [],
        )
        remount_positions = [
            i for i in range(len(cmd) - 1)
            if cmd[i] == "--remount-ro" and cmd[i + 1] == "/"
        ]
        self.assertEqual(
            len(remount_positions), 1,
            f"expected single '--remount-ro /' in bwrap cmd, got {remount_positions}",
        )
        ro_idx = remount_positions[0]

        required_mounts = [
            ("--ro-bind", "/usr", "/usr"),
            ("--ro-bind", "/etc/ssl/certs", "/etc/ssl/certs"),
            ("--tmpfs", "/proc"),
            ("--remount-ro", "/proc"),
            ("--dev", "/dev"),
            ("--tmpfs", "/tmp"),
            ("--dir", "/work"),
            ("--ro-bind", "/tmp/bb", "/work/blood-browser"),
            ("--bind", "/tmp/run/out", "/work/out"),
            ("--bind", "/tmp/run/home", "/home/sandbox"),
            ("--ro-bind", "/tmp/run/proxy", "/proxy"),
        ]
        for mount in required_mounts:
            n = len(mount)
            matches = [
                i for i in range(len(cmd) - n + 1)
                if tuple(cmd[i : i + n]) == mount
            ]
            self.assertEqual(len(matches), 1, f"mount {mount} not found uniquely in {cmd}")
            self.assertLess(
                matches[0], ro_idx,
                f"mount {mount} at {matches[0]} must precede '--remount-ro /' at {ro_idx}",
            )

        sh_idx = cmd.index("/bin/sh")
        self.assertLess(ro_idx, sh_idx, "'--remount-ro /' must precede command execution")

    @unittest.skipUnless(_bwrap_usable(), "usable bwrap/socat required")
    def test_root_and_work_not_writable_in_box(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        mock_bin = os.path.join(tmp, "blood-browser")
        with open(mock_bin, "w", encoding="utf-8") as f:
            f.write(
                "#!/bin/sh\n"
                "out=''\n"
                "while [ $# -gt 0 ]; do if [ \"$1\" = '-o' ]; then out=\"$2\"; fi; shift; done\n"
                "root_w=no; touch /testfile 2>/dev/null && root_w=yes\n"
                "root_chmod_w=no; chmod u+w / 2>/dev/null && touch /testfile2 2>/dev/null && root_chmod_w=yes\n"
                "work_w=no; touch /work/testfile 2>/dev/null && work_w=yes\n"
                "work_chmod_w=no; chmod u+w /work 2>/dev/null && touch /work/testfile2 2>/dev/null && work_chmod_w=yes\n"
                "tmp_w=no; touch /tmp/testfile 2>/dev/null && tmp_w=yes\n"
                "out_w=no; touch /work/out/testfile 2>/dev/null && out_w=yes\n"
                "home_w=no; touch /home/sandbox/testfile 2>/dev/null && home_w=yes\n"
                "echo \"root_w=$root_w root_chmod_w=$root_chmod_w work_w=$work_w work_chmod_w=$work_chmod_w tmp_w=$tmp_w out_w=$out_w home_w=$home_w\" > \"$out\"\n"
            )
        os.chmod(mock_bin, 0o755)
        cwd = os.getcwd()
        os.chdir(tmp)
        try:
            rc = main(["markdown", "https://example.com", "-o", "o.md", "--binary", mock_bin])
        finally:
            os.chdir(cwd)
        self.assertEqual(rc, 0)
        with open(os.path.join(tmp, "o.md"), encoding="utf-8") as f:
            self.assertEqual(
                f.read().strip(),
                "root_w=no root_chmod_w=no work_w=no work_chmod_w=no tmp_w=yes out_w=yes home_w=yes",
            )


class TestDevReadOnly(unittest.TestCase):
    """Issue #6: /dev (including /dev/shm) must not stay writable tmpfs."""

    def test_bwrap_cmd_remounts_dev_readonly_after_dev_mount(self):
        cmd = build_bwrap_cmd(
            "/tmp/bb", "/tmp/run", "markdown",
            "https://example.com", "o.md", 1000, [],
        )
        dev_idx = cmd.index("--dev")
        remount_positions = [
            i for i in range(len(cmd) - 1)
            if cmd[i] == "--remount-ro" and cmd[i + 1] == "/dev"
        ]
        self.assertEqual(len(remount_positions), 1)
        self.assertLess(dev_idx, remount_positions[0])
        self.assertLess(remount_positions[0], cmd.index("/bin/sh"))

if __name__ == "__main__":
    unittest.main()
