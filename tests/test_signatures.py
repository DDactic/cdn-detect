"""Sanity checks on signature data."""
from cdn_detect.signatures import (
    ASN_ORG_KEYWORDS,
    CDN_ASNS,
    CDN_IP_PREFIXES,
    CNAME_PATTERNS,
    COOKIE_SIGNATURES,
    HEADER_SIGNATURES,
    SCRUBBING_ASNS,
    TUNNEL_PATTERNS,
)


def test_no_empty_provider_strings():
    for table in (CNAME_PATTERNS, CDN_ASNS, SCRUBBING_ASNS):
        for key, provider in table.items():
            assert provider, f"empty provider for {key!r}"
    for prefix, provider in CDN_IP_PREFIXES:
        assert provider, f"empty provider for IP prefix {prefix!r}"
    for fragment, provider in ASN_ORG_KEYWORDS:
        assert provider, f"empty provider for org fragment {fragment!r}"


def test_asn_format():
    for asn in {**CDN_ASNS, **SCRUBBING_ASNS}:
        assert asn.startswith("AS"), f"{asn!r} should start with AS"
        assert asn[2:].isdigit(), f"{asn!r} body should be digits"


def test_ip_prefixes_have_trailing_dot():
    for prefix, _ in CDN_IP_PREFIXES:
        assert prefix.endswith("."), f"{prefix!r} must end with '.' (we use startswith)"


def test_no_duplicate_cname_keys():
    keys = list(CNAME_PATTERNS) + list(TUNNEL_PATTERNS)
    assert len(keys) == len(set(keys)), "CNAME and tunnel pattern keys must be unique"


def test_header_signature_shape():
    for header_name, value, provider in HEADER_SIGNATURES:
        assert header_name == header_name.lower(), f"{header_name} must be lowercase"
        assert provider
        if value is not None:
            assert value == value.lower()


def test_cookie_signature_shape():
    for fragment, provider in COOKIE_SIGNATURES:
        assert fragment
        assert provider
