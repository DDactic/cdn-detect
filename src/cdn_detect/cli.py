"""Command-line interface."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .detector import detect


def _format_text(result) -> str:
    lines = [f"domain:        {result.domain}"]
    if result.ip:
        lines.append(f"ip:            {result.ip}")
    if result.cname_chain:
        lines.append(f"cname_chain:   {' -> '.join(result.cname_chain)}")
    if result.asn:
        lines.append(f"asn:           {result.asn}  ({result.asn_org or '?'})")
    lines.append(f"is_cdn:        {result.is_cdn}")
    if result.cdn_provider:
        lines.append(f"cdn_provider:  {result.cdn_provider}")
    if result.tunnel_provider:
        lines.append(f"tunnel:        {result.tunnel_provider} ({result.tunnel_type})")
    if result.bot_management:
        lines.append(f"bot_mgmt:      {result.bot_management}")
    if result.detection_methods:
        lines.append(f"methods:       {', '.join(result.detection_methods)}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cdn-detect",
        description="Identify the CDN, WAF, or bot-management vendor in front of a domain.",
    )
    parser.add_argument("domains", nargs="+", help="One or more domains to inspect.")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of text.")
    parser.add_argument("--no-http", action="store_true", help="Skip HTTP probe (DNS-only).")
    parser.add_argument("--timeout", type=float, default=5.0, help="HTTP timeout seconds (default 5).")
    parser.add_argument("--version", action="version", version=f"cdn-detect {__version__}")
    args = parser.parse_args(argv)

    results = [detect(d, probe_http=not args.no_http, timeout=args.timeout) for d in args.domains]

    if args.json:
        if len(results) == 1:
            json.dump(results[0].as_dict(), sys.stdout, indent=2)
        else:
            json.dump([r.as_dict() for r in results], sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write("\n\n".join(_format_text(r) for r in results) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
