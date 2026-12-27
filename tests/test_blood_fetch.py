import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

from blood_fetch import is_public_ip, validate_url


def test_validate_url_accepts_https():
    assert validate_url("https://example.com/path?q=1") == "example.com"
    assert validate_url("https://EXAMPLE.com:443/") == "example.com"


@pytest.mark.parametrize("url", [
    "http://example.com/",
    "https://user:pass@example.com/",
    "https://example.com:8443/",
    "https://127.0.0.1/admin",
    "https://[::1]/",
    "file:///etc/passwd",
    "https://",
])
def test_validate_url_rejects(url):
    with pytest.raises(ValueError):
        validate_url(url)


@pytest.mark.parametrize("ip,expected", [
    ("93.184.216.34", True),
    ("8.8.8.8", True),
    ("127.0.0.1", False),
    ("10.0.0.1", False),
    ("192.168.1.1", False),
    ("169.254.1.1", False),
    ("::1", False),
    ("fe80::1", False),
])
def test_is_public_ip(ip, expected):
    assert is_public_ip(ip) is expected
