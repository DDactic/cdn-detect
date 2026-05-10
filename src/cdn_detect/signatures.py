"""Signature data for CDN/WAF/bot-management detection.

All signatures are public knowledge derived from vendor documentation
and observable network behavior. Contributions welcome via PR.
"""
from __future__ import annotations


CNAME_PATTERNS: dict[str, str] = {
    "cdn.cloudflare.net": "Cloudflare",
    "cloudflare.net": "Cloudflare",
    "akamaiedge.net": "Akamai",
    "akamai.net": "Akamai",
    "akadns.net": "Akamai",
    "edgekey.net": "Akamai",
    "edgesuite.net": "Akamai",
    "cloudfront.net": "CloudFront",
    "fastly.net": "Fastly",
    "fastlylb.net": "Fastly",
    "incapdns.net": "Imperva",
    "impervadns.net": "Imperva",
    "sucuri.net": "Sucuri",
    "sucuridns.com": "Sucuri",
    "stackpathdns.com": "StackPath",
    "radwarecloud.net": "Radware",
    "ves-io": "F5/Volterra",
    "azureedge.net": "Azure CDN",
    "msecnd.net": "Azure CDN",
    "azurefd.net": "Azure Front Door",
    "trafficmanager.net": "Azure Traffic Manager",
    "googleusercontent.com": "Google Cloud CDN",
    "cdn.googleapis.com": "Google Cloud CDN",
    "vercel-dns.com": "Vercel",
    "vercel.app": "Vercel",
    "netlify.app": "Netlify",
    "netlify.com": "Netlify",
    "edgecastcdn.net": "Edgio",
    "edgio.net": "Edgio",
    "systemcdn.net": "Edgio",
    "b-cdn.net": "Bunny CDN",
    "kxcdn.com": "KeyCDN",
    "reblaze.com": "Reblaze",
    "github.io": "GitHub Pages",
}


TUNNEL_PATTERNS: dict[str, tuple[str, str]] = {
    "cfargotunnel.com": ("Cloudflare Argo Tunnel", "reverse_tunnel"),
    "trycloudflare.com": ("Cloudflare Quick Tunnel", "dev_tunnel"),
    "cloudflareaccess.com": ("Cloudflare Access", "zero_trust"),
    "ngrok.io": ("ngrok", "dev_tunnel"),
    "ngrok-free.app": ("ngrok", "dev_tunnel"),
    "ngrok.app": ("ngrok", "dev_tunnel"),
    ".ts.net": ("Tailscale", "zero_trust"),
    "tailscale.com": ("Tailscale", "zero_trust"),
    "twingate.com": ("Twingate", "zero_trust"),
    "zerotier.com": ("ZeroTier", "zero_trust"),
    "tunnelto.dev": ("tunnelto", "dev_tunnel"),
    "localtunnel.me": ("localtunnel", "dev_tunnel"),
    "devtunnels.ms": ("Azure Dev Tunnels", "dev_tunnel"),
    "loca.lt": ("localtunnel", "dev_tunnel"),
    "serveo.net": ("serveo", "dev_tunnel"),
    "pagekite.me": ("PageKite", "dev_tunnel"),
}


CDN_ASNS: dict[str, str] = {
    "AS13335": "Cloudflare",
    "AS209242": "Cloudflare",
    "AS20940": "Akamai",
    "AS16625": "Akamai",
    "AS54113": "Fastly",
    "AS19551": "Imperva",
    "AS55002": "Imperva",
    "AS48851": "Radware",
    "AS30148": "Sucuri",
    "AS394536": "Sucuri",
    "AS12222": "StackPath",
    "AS60068": "Bunny CDN",
    "AS132892": "Edgio",
    "AS15133": "Edgio",
}


# Dedicated L3/L4 scrubbing center ASNs (volumetric DDoS mitigation, not CDN)
SCRUBBING_ASNS: dict[str, str] = {
    "AS19905": "Neustar UltraDDoS",
    "AS7342": "Verisign DDoS Protection",
    "AS62044": "Zscaler",
    "AS22822": "Limelight/Edgio",
}


# ASN org-name fallback fragments (lowercased substring match)
ASN_ORG_KEYWORDS: list[tuple[str, str]] = [
    ("cloudflare", "Cloudflare"),
    ("akamai", "Akamai"),
    ("fastly", "Fastly"),
    ("incapsula", "Imperva"),
    ("imperva", "Imperva"),
    ("radware", "Radware"),
    ("sucuri", "Sucuri"),
    ("stackpath", "StackPath"),
    ("volterra", "F5/Volterra"),
    ("edgio", "Edgio"),
    ("edgecast", "Edgio"),
    ("verizon digital media", "Edgio"),
    ("bunnycdn", "Bunny CDN"),
    ("bunny", "Bunny CDN"),
    ("vercel", "Vercel"),
    ("netlify", "Netlify"),
    ("reblaze", "Reblaze"),
]


# IPv4 prefix → provider. Fast-path matched as string-startswith.
# Not exhaustive — see vendor IP feeds (Cloudflare /ips-v4, AWS ip-ranges.json)
# for production-grade ranges. PR welcome.
CDN_IP_PREFIXES: list[tuple[str, str]] = [
    # Imperva / Incapsula
    ("45.60.", "Imperva"),
    ("107.154.", "Imperva"),
    ("199.83.", "Imperva"),
    ("45.64.64.", "Imperva"),
    ("149.126.", "Imperva"),
    ("185.11.124.", "Imperva"),
    # Cloudflare
    ("104.16.", "Cloudflare"),
    ("104.17.", "Cloudflare"),
    ("104.18.", "Cloudflare"),
    ("104.19.", "Cloudflare"),
    ("104.20.", "Cloudflare"),
    ("104.21.", "Cloudflare"),
    ("104.22.", "Cloudflare"),
    ("104.23.", "Cloudflare"),
    ("104.24.", "Cloudflare"),
    ("104.25.", "Cloudflare"),
    ("104.26.", "Cloudflare"),
    ("104.27.", "Cloudflare"),
    ("172.64.", "Cloudflare"),
    ("172.65.", "Cloudflare"),
    ("172.66.", "Cloudflare"),
    ("172.67.", "Cloudflare"),
    ("172.68.", "Cloudflare"),
    ("172.69.", "Cloudflare"),
    ("172.70.", "Cloudflare"),
    ("172.71.", "Cloudflare"),
    ("162.158.", "Cloudflare"),
    ("141.101.", "Cloudflare"),
    ("108.162.", "Cloudflare"),
    ("190.93.", "Cloudflare"),
    ("188.114.", "Cloudflare"),
    ("197.234.", "Cloudflare"),
    ("198.41.", "Cloudflare"),
    ("131.0.72.", "Cloudflare"),
    # Akamai
    *[(f"23.{n}.", "Akamai") for n in range(32, 64)],
    *[(f"23.{n}.", "Akamai") for n in range(192, 208)],
    *[(f"2.{n}.", "Akamai") for n in range(16, 24)],
    ("95.100.", "Akamai"),
    ("95.101.", "Akamai"),
    *[(f"184.{n}.", "Akamai") for n in range(24, 32)],
    ("184.50.", "Akamai"),
    ("184.51.", "Akamai"),
    ("72.246.", "Akamai"),
    ("72.247.", "Akamai"),
    ("96.16.", "Akamai"),
    ("96.17.", "Akamai"),
    # Fastly
    ("151.101.", "Fastly"),
    ("199.232.", "Fastly"),
    # Sucuri
    ("192.124.249.", "Sucuri"),
    ("185.93.228.", "Sucuri"),
    ("185.93.229.", "Sucuri"),
    ("185.93.230.", "Sucuri"),
    ("185.93.231.", "Sucuri"),
    # StackPath / Highwinds
    ("151.139.", "StackPath"),
]


# HTTP response header → CDN signal. Lowercased header names.
# Each entry: header name, optional value substring (None = presence is enough), provider.
HEADER_SIGNATURES: list[tuple[str, str | None, str]] = [
    ("cf-ray", None, "Cloudflare"),
    ("cf-cache-status", None, "Cloudflare"),
    ("server", "cloudflare", "Cloudflare"),
    ("x-amz-cf-id", None, "CloudFront"),
    ("x-amz-cf-pop", None, "CloudFront"),
    ("via", "cloudfront", "CloudFront"),
    ("x-cache", "cloudfront", "CloudFront"),
    ("x-served-by", "cache-", "Fastly"),
    ("fastly-debug-digest", None, "Fastly"),
    ("x-fastly-request-id", None, "Fastly"),
    ("x-akamai-transformed", None, "Akamai"),
    ("x-akamai-request-id", None, "Akamai"),
    ("server", "akamaighost", "Akamai"),
    ("x-iinfo", None, "Imperva"),
    ("x-cdn", "imperva", "Imperva"),
    ("x-sucuri-id", None, "Sucuri"),
    ("x-sucuri-cache", None, "Sucuri"),
    ("x-azure-ref", None, "Azure Front Door"),
    ("x-msedge-ref", None, "Azure Front Door"),
    ("server", "ecs ", "Edgio"),
    ("server", "bunnycdn", "Bunny CDN"),
    ("server", "keycdn", "KeyCDN"),
]


# Cookie name fragments → bot-management vendor.
# Useful for surfacing protections that don't expose response headers.
COOKIE_SIGNATURES: list[tuple[str, str]] = [
    ("cf_clearance", "Cloudflare Bot Management"),
    ("__cf_bm", "Cloudflare Bot Management"),
    ("_abck", "Akamai Bot Manager"),
    ("bm_sz", "Akamai Bot Manager"),
    ("ak_bmsc", "Akamai Bot Manager"),
    ("___utmvc", "Imperva Bot Protection"),
    ("incap_ses_", "Imperva Bot Protection"),
    ("visid_incap_", "Imperva Bot Protection"),
    ("rbzid", "Radware Bot Manager"),
    ("aws-waf-token", "AWS WAF Challenge"),
    ("_pxhd", "PerimeterX/HUMAN"),
    ("_pxvid", "PerimeterX/HUMAN"),
    ("datadome", "DataDome"),
]
