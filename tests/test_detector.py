"""Tests for matcher functions (no network calls)."""
from cdn_detect.detector import (
    _match_asn,
    _match_cname,
    _match_cookies,
    _match_headers,
    _match_ip,
    _match_tunnel,
)


def test_match_cname_cloudflare():
    assert _match_cname(["evil.com.cdn.cloudflare.net"]) == "Cloudflare"


def test_match_cname_akamai_chain():
    assert _match_cname(["foo.com", "foo.akamaiedge.net"]) == "Akamai"


def test_match_cname_no_match():
    assert _match_cname(["evil.com", "origin.evil.com"]) is None


def test_match_tunnel():
    provider, ttype = _match_tunnel(["host.cfargotunnel.com"])
    assert provider == "Cloudflare Argo Tunnel"
    assert ttype == "reverse_tunnel"


def test_match_ip_cloudflare():
    assert _match_ip("104.16.132.229") == "Cloudflare"


def test_match_ip_unknown():
    assert _match_ip("8.8.8.8") is None


def test_match_ip_none():
    assert _match_ip(None) is None


def test_match_asn_known_number():
    assert _match_asn("AS13335", None) == "Cloudflare"


def test_match_asn_org_fallback():
    assert _match_asn("AS99999", "Cloudflare, Inc.") == "Cloudflare"


def test_match_asn_no_match():
    assert _match_asn("AS99999", "Some Random ISP") is None


def test_match_headers_cf_ray():
    assert _match_headers({"CF-RAY": "abc123"}) == "Cloudflare"


def test_match_headers_value_substring():
    assert _match_headers({"Server": "AkamaiGHost"}) == "Akamai"


def test_match_headers_none():
    assert _match_headers({"Server": "nginx"}) is None


def test_match_cookies():
    assert _match_cookies("__cf_bm=abc; Path=/") == "Cloudflare Bot Management"
    assert _match_cookies("session=xyz") is None
