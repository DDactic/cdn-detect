"""Core detection logic. Combines DNS, ASN, IP, and HTTP-header strategies."""
from __future__ import annotations

import socket
from dataclasses import dataclass, field, asdict
from typing import Any

import dns.resolver
import requests

from .signatures import (
    ASN_ORG_KEYWORDS,
    CDN_ASNS,
    CDN_IP_PREFIXES,
    CNAME_PATTERNS,
    COOKIE_SIGNATURES,
    HEADER_SIGNATURES,
    SCRUBBING_ASNS,
    TUNNEL_PATTERNS,
)


@dataclass
class DetectionResult:
    domain: str
    ip: str | None = None
    cname_chain: list[str] = field(default_factory=list)
    asn: str | None = None
    asn_org: str | None = None
    cdn_provider: str | None = None
    bot_management: str | None = None
    tunnel_provider: str | None = None
    tunnel_type: str | None = None
    detection_methods: list[str] = field(default_factory=list)
    is_cdn: bool = False

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _resolve_chain(domain: str, resolver: dns.resolver.Resolver) -> tuple[list[str], str | None]:
    """Return (cname_chain, final_ip). Walks CNAME records up to 8 hops."""
    chain: list[str] = []
    current = domain
    for _ in range(8):
        try:
            answers = resolver.resolve(current, "CNAME")
            target = str(answers[0].target).rstrip(".")
            chain.append(target)
            current = target
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            break
        except Exception:
            break
    try:
        ip = socket.gethostbyname(current)
    except OSError:
        ip = None
    return chain, ip


def _lookup_asn(ip: str, resolver: dns.resolver.Resolver) -> tuple[str | None, str | None]:
    """Use Team Cymru DNS service to look up ASN + org for an IPv4 address."""
    try:
        reversed_ip = ".".join(reversed(ip.split(".")))
        query = f"{reversed_ip}.origin.asn.cymru.com"
        answers = resolver.resolve(query, "TXT")
        asn_num = str(answers[0]).strip('"').split("|")[0].strip()
        if not asn_num:
            return None, None
        asn = f"AS{asn_num}"
        try:
            org_q = resolver.resolve(f"AS{asn_num}.asn.cymru.com", "TXT")
            org_parts = str(org_q[0]).strip('"').split("|")
            org = org_parts[4].strip() if len(org_parts) >= 5 else org_parts[-1].strip()
            return asn, org
        except Exception:
            return asn, None
    except Exception:
        return None, None


def _match_cname(chain: list[str]) -> str | None:
    chain_str = " ".join(chain).lower()
    for pattern, provider in CNAME_PATTERNS.items():
        if pattern in chain_str:
            return provider
    return None


def _match_tunnel(chain: list[str]) -> tuple[str | None, str | None]:
    chain_str = " ".join(chain).lower()
    for pattern, (provider, ttype) in TUNNEL_PATTERNS.items():
        if pattern in chain_str:
            return provider, ttype
    return None, None


def _match_asn(asn: str | None, asn_org: str | None) -> str | None:
    if asn:
        if asn in CDN_ASNS:
            return CDN_ASNS[asn]
        if asn in SCRUBBING_ASNS:
            return SCRUBBING_ASNS[asn]
    if asn_org:
        org_lower = asn_org.lower()
        for fragment, provider in ASN_ORG_KEYWORDS:
            if fragment in org_lower:
                return provider
    return None


def _match_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    for prefix, provider in CDN_IP_PREFIXES:
        if ip.startswith(prefix):
            return provider
    return None


def _match_headers(headers: dict[str, str]) -> str | None:
    lower_headers = {k.lower(): v.lower() for k, v in headers.items()}
    for header_name, value_substr, provider in HEADER_SIGNATURES:
        if header_name not in lower_headers:
            continue
        if value_substr is None or value_substr in lower_headers[header_name]:
            return provider
    return None


def _match_cookies(set_cookie: str) -> str | None:
    if not set_cookie:
        return None
    cookies_lower = set_cookie.lower()
    for fragment, provider in COOKIE_SIGNATURES:
        if fragment in cookies_lower:
            return provider
    return None


def _http_probe(domain: str, timeout: float, user_agent: str) -> dict[str, str]:
    """Issue a HEAD request, fall back to GET if HEAD is rejected."""
    url = f"https://{domain}/"
    headers = {"User-Agent": user_agent}
    try:
        response = requests.head(url, headers=headers, timeout=timeout, allow_redirects=True)
        if response.status_code >= 400:
            response = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True, stream=True)
            response.close()
        return dict(response.headers)
    except requests.RequestException:
        return {}


def detect(
    domain: str,
    *,
    probe_http: bool = True,
    timeout: float = 5.0,
    user_agent: str = "cdn-detect/0.1 (+https://github.com/ddactic/cdn-detect)",
    resolver: dns.resolver.Resolver | None = None,
) -> DetectionResult:
    """Detect CDN/WAF/bot-management protection in front of a domain.

    Strategies, applied in order:
      1. CNAME chain pattern match
      2. IP CIDR prefix match
      3. ASN lookup via Team Cymru DNS
      4. HTTP response header probe
      5. Set-Cookie probe (bot management)

    Set probe_http=False to skip the network round-trip and rely on DNS only.
    """
    resolver = resolver or dns.resolver.Resolver()
    result = DetectionResult(domain=domain)

    chain, ip = _resolve_chain(domain, resolver)
    result.cname_chain = chain
    result.ip = ip

    tunnel_provider, tunnel_type = _match_tunnel(chain)
    if tunnel_provider:
        result.tunnel_provider = tunnel_provider
        result.tunnel_type = tunnel_type
        result.detection_methods.append("cname_tunnel")

    cname_match = _match_cname(chain)
    if cname_match:
        result.cdn_provider = cname_match
        result.detection_methods.append("cname")

    if not result.cdn_provider:
        ip_match = _match_ip(ip)
        if ip_match:
            result.cdn_provider = ip_match
            result.detection_methods.append("ip_prefix")

    if not result.cdn_provider and ip:
        asn, asn_org = _lookup_asn(ip, resolver)
        result.asn = asn
        result.asn_org = asn_org
        asn_match = _match_asn(asn, asn_org)
        if asn_match:
            result.cdn_provider = asn_match
            result.detection_methods.append("asn")

    if probe_http:
        headers = _http_probe(domain, timeout, user_agent)
        if headers:
            header_match = _match_headers(headers)
            if header_match and not result.cdn_provider:
                result.cdn_provider = header_match
                result.detection_methods.append("http_header")
            elif header_match:
                result.detection_methods.append("http_header")
            cookie_match = _match_cookies(headers.get("Set-Cookie", ""))
            if cookie_match:
                result.bot_management = cookie_match

    result.is_cdn = bool(result.cdn_provider)
    return result
