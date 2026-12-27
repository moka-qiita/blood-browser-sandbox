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
                c1.connect(sock_path)
                c1.sendall(b"CONNECT example.com:443")
                time.sleep(0.05)

                c2.connect(sock_path)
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
        client.connect(sock_path)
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
        client.connect(sock_path)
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



class TestMediumFixes(unittest.TestCase):
    def test_bwrap_cmd_reduced_exposure(self):
        cmd = build_bwrap_cmd("/tmp/bb", "/tmp/run", "markdown", "https://example.com", "o.md", 1000, [])
        joined = " ".join(cmd)
        self.assertNotIn("/etc/hosts", joined)
        self.assertNotIn("resolv.conf", joined)
        i = cmd.index("/proxy")
        self.assertEqual(cmd[i - 2], "--ro-bind")

    def test_direct_ipv6_sockaddr(self):
        import blood_fetch
        proxy = AllowlistProxy("/tmp/x.sock", ["example.com"])
        fake = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "",
                 ("2606:2800:220:1:248:1893:25c8:1946", 443, 0, 0))]
        connected = {}

        class FakeSock:
            def settimeout(self, t): pass
            def connect(self, sockaddr): connected["sockaddr"] = sockaddr
            def close(self): pass

        with mock.patch.object(blood_fetch.socket, "getaddrinfo", return_value=fake), \
             mock.patch.object(blood_fetch.socket, "socket", return_value=FakeSock()):
            proxy._connect_upstream("example.com")
        self.assertEqual(connected["sockaddr"][0], "2606:2800:220:1:248:1893:25c8:1946")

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
        client = socket.socket(socket.AF_UNIX); client.settimeout(5); client.connect(sock_path)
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
        client = socket.socket(socket.AF_UNIX); client.settimeout(5); client.connect(sock_path)
        client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nX: " + b"A" * 20000)
        self.assertIn(b"431", client.recv(4096))
        client.close()

if __name__ == "__main__":
    unittest.main()
