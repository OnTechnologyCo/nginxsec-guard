#!/usr/bin/env python3
"""NginxSec Guard — Zero-Dependency Nginx Reverse Proxy Security & TLS Hardening Auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def strip_nginx_comments(conf: str) -> str:
    return "\n".join(line.split("#", 1)[0] for line in conf.splitlines())


def audit_nginx_conf(conf: str) -> Dict[str, Any]:
    cleaned = strip_nginx_comments(conf)
    findings: List[Finding] = []

    # NGX-001: Off-by-Slash alias path traversal
    loc_alias_re = re.compile(
        r"\blocation\s+(?:=\s*|~\*?\s*|\^~\s*)?(/[^\s{;]*)\s*\{([^{}]*)\}",
        re.IGNORECASE,
    )
    off_by_slash: List[str] = []
    for m in loc_alias_re.finditer(cleaned):
        loc_path = m.group(1)
        body = m.group(2)
        alias_m = re.search(r"\balias\s+([^;\s]+)\s*;", body, re.IGNORECASE)
        if alias_m:
            alias_path = alias_m.group(1)
            if not loc_path.endswith("/") and alias_path.endswith("/"):
                off_by_slash.append(f"location {loc_path} -> alias {alias_path}")
    if off_by_slash:
        findings.append(
            Finding(
                rule_id="NGX-001",
                severity="CRITICAL",
                category="Path Traversal",
                message=f"Off-by-Slash alias path traversal vulnerability: {', '.join(off_by_slash[:3])}.",
                remediation="Add a trailing slash to the location prefix (e.g., 'location /files/ { alias /var/www/files/; }') or use 'root'.",
            )
        )

    # NGX-002: Deprecated SSL/TLS protocols
    ssl_proto_matches = re.findall(r"\bssl_protocols\s+([^;]+);", cleaned, re.IGNORECASE)
    bad_protos = []
    for line in ssl_proto_matches:
        for proto in re.findall(r"\b(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1|TLSv1(?![.\d]))", line, re.IGNORECASE):
            bad_protos.append(proto)
    if bad_protos:
        findings.append(
            Finding(
                rule_id="NGX-002",
                severity="CRITICAL",
                category="TLS Hardening",
                message=f"Deprecated SSL/TLS protocol(s) enabled: {', '.join(sorted(set(bad_protos)))}.",
                remediation="Restrict to modern protocols: 'ssl_protocols TLSv1.2 TLSv1.3;'.",
            )
        )

    # NGX-003: autoindex on
    if re.search(r"\bautoindex\s+on\s*;", cleaned, re.IGNORECASE):
        findings.append(
            Finding(
                rule_id="NGX-003",
                severity="HIGH",
                category="Information Exposure",
                message="'autoindex on;' exposes raw directory listings to public visitors.",
                remediation="Disable directory browsing with 'autoindex off;'.",
            )
        )

    # NGX-004: server_tokens
    if re.search(r"\bserver_tokens\s+on\s*;", cleaned, re.IGNORECASE) or not re.search(
        r"\bserver_tokens\s+off\s*;", cleaned, re.IGNORECASE
    ):
        findings.append(
            Finding(
                rule_id="NGX-004",
                severity="HIGH",
                category="Version Disclosure",
                message="Nginx version disclosure: 'server_tokens off;' is missing or set to 'on'.",
                remediation="Set 'server_tokens off;' inside the http or server block.",
            )
        )

    # NGX-005: client_max_body_size
    body_size_m = re.search(r"\bclient_max_body_size\s+([^;\s]+)\s*;", cleaned, re.IGNORECASE)
    if not body_size_m or body_size_m.group(1) == "0":
        findings.append(
            Finding(
                rule_id="NGX-005",
                severity="HIGH",
                category="Upload DoS Protection",
                message="Missing or unbounded 'client_max_body_size' (0 disables body size limits).",
                remediation="Set an explicit upload cap such as 'client_max_body_size 10m;'.",
            )
        )

    # NGX-006: limit_req_zone / limit_req
    if not re.search(r"\blimit_req(_zone)?\b", cleaned, re.IGNORECASE):
        findings.append(
            Finding(
                rule_id="NGX-006",
                severity="HIGH",
                category="Rate Limiting / DDoS",
                message="No 'limit_req_zone' / 'limit_req' rate limiting configured.",
                remediation="Define 'limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;' and apply 'limit_req'.",
            )
        )

    # NGX-007: SSRF / Host-Header injection via $http_host or $arg_
    unsafe_proxy = []
    if re.search(r"\bproxy_pass\s+[^;]*\$(http_host|arg_|host)\b", cleaned, re.IGNORECASE):
        unsafe_proxy.append("dynamic variable in proxy_pass")
    if re.search(r"\bproxy_set_header\s+Host\s+\$http_host\s*;", cleaned, re.IGNORECASE):
        unsafe_proxy.append("proxy_set_header Host $http_host (spoofable)")
    if unsafe_proxy:
        findings.append(
            Finding(
                rule_id="NGX-007",
                severity="CRITICAL",
                category="SSRF & Host Injection",
                message="Unsafe proxy forwarding: " + "; ".join(unsafe_proxy) + ".",
                remediation="Forward to fixed upstream blocks and use '$host' (validated against server_name) rather than '$http_host'.",
            )
        )

    # NGX-008: HSTS & proxy_read_timeout
    missing_guards = []
    if not re.search(r"\badd_header\s+Strict-Transport-Security\b", cleaned, re.IGNORECASE):
        missing_guards.append("Strict-Transport-Security header")
    if re.search(r"\bproxy_pass\b", cleaned, re.IGNORECASE) and not re.search(
        r"\bproxy_read_timeout\b", cleaned, re.IGNORECASE
    ):
        missing_guards.append("proxy_read_timeout")
    if missing_guards:
        findings.append(
            Finding(
                rule_id="NGX-008",
                severity="MEDIUM",
                category="Resilience & HSTS",
                message="Missing hardening directive(s): " + ", ".join(missing_guards) + ".",
                remediation="Add 'add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;' and 'proxy_read_timeout 30s;'.",
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "HARDENED"
    elif score >= 50:
        grade = "NEEDS_HARDENING"
    else:
        grade = "VULNERABLE"

    return {
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="NginxSec Guard — Nginx Reverse Proxy Security & TLS Hardening Auditor"
    )
    parser.add_argument("conf_file", help="Path to nginx.conf file")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.conf_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    report = audit_nginx_conf(path.read_text(encoding="utf-8-sig"))
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"NginxSec Guard — {path.name}")
        print(f"Score: {report['score']}/100 ({report['grade']}) | Findings: {report['findingCount']}")
        if not report["findings"]:
            print("PASS: Nginx configuration satisfies all 8 security & TLS hardening checks.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
