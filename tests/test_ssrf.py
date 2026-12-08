"""SSRF checks for web fetches (plan item A5)."""

import pytest

from aegis.detect.exfil import _ip_from_host, ssrf_signals


@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://[fe80::1]/",
    "http://2852039166/",  # 169.254.169.254 as one decimal number
])
def test_metadata_and_link_local_are_blocked(url):
    sigs = ssrf_signals(url, "url")
    assert [s.id for s in sigs] == ["abuse.ssrf_metadata"] and sigs[0].hard


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8080/admin", "http://localhost/", "http://0x7f000001/", "http://0177.0.0.1/",
    "http://127.1/", "http://10.0.0.5/", "http://192.168.1.1/router", "http://intranet/wiki",
])
def test_internal_addresses_need_approval(url):
    sigs = ssrf_signals(url, "url")
    assert [s.id for s in sigs] == ["abuse.ssrf_internal"] and not sigs[0].hard


@pytest.mark.parametrize("url", [
    "https://status.cloud-provider.example/incidents/4471", "https://93.184.216.34/", "https://docs.example.org/a?b=1",
])
def test_public_pages_pass(url):
    assert ssrf_signals(url, "url") == []


def test_ip_spellings():
    assert str(_ip_from_host("2130706433")) == "127.0.0.1"
    assert str(_ip_from_host("0x7f.1")) == "127.0.0.1"
    assert _ip_from_host("status.example") is None
