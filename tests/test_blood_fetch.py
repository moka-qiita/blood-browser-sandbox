import hashlib
import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from blood_fetch import AllowlistProxy, build_bwrap_cmd, is_public_ip, main, sha256_of, validate_url


class TestValidateUrl(unittest.TestCase):
    def test_accepts_https(self):
        self.assertEqual(validate_url("https://example.com/path?q=1"), "example.com")
        self.assertEqual(validate_url("https://EXAMPLE.com:443/"), "example.com")

    def test_rejects_non_https_and_userinfo(self):
        for url in ("http://example.com/", "https://user:pass@example.com/", "file:///etc/passwd"):
            with self.assertRaises(ValueError):
                validate_url(url)

    def test_rejects_ip_literals_and_odd_ports(self):
        for url in ("https://127.0.0.1/admin", "https://[::1]/", "https://example.com:8443/", "https://"):
            with self.assertRaises(ValueError):
                validate_url(url)


class TestIsPublicIp(unittest.TestCase):
    def test_public(self):
        for ip in ("93.184.216.34", "8.8.8.8"):
            self.assertTrue(is_public_ip(ip))

    def test_non_public(self):
        for ip in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1", "::1", "fe80::1"):
            self.assertFalse(is_public_ip(ip))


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


class TestWrapper(unittest.TestCase):
    def test_sha256_of(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"blood")
            path = f.name
        self.addCleanup(os.unlink, path)
        self.assertEqual(sha256_of(path), hashlib.sha256(b"blood").hexdigest())

    def test_bwrap_cmd_isolation_flags(self):
        cmd = build_bwrap_cmd("/tmp/bb", "/tmp/run", "markdown", "https://example.com", "o.md", 1000, [])
        for flag in ("--unshare-all", "--die-with-parent", "--clearenv"):
            self.assertIn(flag, cmd)
        joined = " ".join(cmd)
        self.assertIn("--proxy http://127.0.0.1:18099", joined)
        self.assertNotIn(os.path.expanduser("~"), joined.replace("/tmp/run", ""))

    def test_main_rejects_cookie_extra(self):
        with self.assertRaises(SystemExit):
            main(["markdown", "https://example.com", "-o", "o.md", "--", "--cookie", "a=b"])


@unittest.skipUnless(shutil.which("bwrap") and shutil.which("socat"), "bwrap/socat required")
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


if __name__ == "__main__":
    unittest.main()
