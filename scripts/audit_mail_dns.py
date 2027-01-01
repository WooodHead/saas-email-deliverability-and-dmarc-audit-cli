#!/usr/bin/env python3
"""零依赖 SaaS 邮件投递域名 DNS 体检工具（通过 Cloudflare DoH 检查 MX / SPF / DMARC / MTA-STS）。"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import urllib.parse
import urllib.request
from typing import Callable

DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)
SPF_LOOKUP_MECH = re.compile(r"^(?:include|a|mx|ptr|exists|redirect)(?:[:=/]|$)", re.I)


def validate_domain(raw: str) -> str:
    """校验域名并拦截本地地址、IP 与非法字符。"""
    candidate = raw.strip().lower().rstrip(".")
    if candidate.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(candidate)
        candidate = (parsed.hostname or "").lower().rstrip(".")
    if not candidate or candidate in ("localhost", "localhost.localdomain"):
        raise ValueError("Invalid domain: local hostnames are not allowed.")
    if candidate.endswith((".local", ".internal", ".arpa")):
        raise ValueError("Invalid domain: private or internal TLD is not allowed.")
    try:
        ipaddress.ip_address(candidate)
        raise ValueError("Invalid domain: raw IP addresses are not allowed.")
    except ValueError as err:
        if "raw IP" in str(err):
            raise
    if not DOMAIN_PATTERN.match(candidate):
        raise ValueError(f"Invalid public domain name: {raw!r}")
    return candidate


def query_doh_records(domain: str, rtype: str, timeout: int = 12) -> list[str]:
    """调用 Cloudflare 公共 DoH 查询指定记录值。"""
    url = f"{DOH_ENDPOINT}?name={urllib.parse.quote(domain)}&type={urllib.parse.quote(rtype)}"
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/dns-json", "User-Agent": "saas-mail-audit-cli/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    answers = data.get("Answer") or []
    values: list[str] = []
    for item in answers:
        raw_val = str(item.get("data") or "").strip()
        if rtype.upper() == "TXT":
            # 合并 DoH 返回的多段引号 TXT 字符串
            raw_val = "".join(re.findall(r'"([^"]*)"', raw_val)) or raw_val.strip('"')
        if raw_val:
            values.append(raw_val)
    return values


def count_spf_lookup_mechanisms(spf_record: str) -> int:
    """估算 SPF 单层记录内会触发 DNS 查询的机制数量（RFC 上限 10）。"""
    count = 0
    for token in spf_record.split():
        cleaned = token.lstrip("+-~?")
        if SPF_LOOKUP_MECH.match(cleaned):
            count += 1
    return count


def grade_from_score(score: int) -> str:
    """根据总分映射等级。"""
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def audit_domain(
    raw_domain: str,
    resolver: Callable[[str, str], list[str]] = query_doh_records,
) -> dict:
    """执行 MX、SPF、DMARC 与 MTA-STS 四项检测并返回评分报告。"""
    domain = validate_domain(raw_domain)
    mx_records = resolver(domain, "MX")
    txt_records = resolver(domain, "TXT")
    dmarc_records = resolver(f"_dmarc.{domain}", "TXT")
    mta_sts_records = resolver(f"_mta-sts.{domain}", "TXT")

    spf_records = [r for r in txt_records if r.lower().startswith("v=spf1")]
    dmarc_matches = [r for r in dmarc_records if r.lower().startswith("v=dmarc1")]
    mta_sts_matches = [r for r in mta_sts_records if r.lower().startswith("v=stsv1")]

    checks: list[dict] = []
    score = 0

    # 1. MX 记录（25 分）
    if mx_records:
        score += 25
        checks.append(
            {
                "check": "MX",
                "status": "pass",
                "points": 25,
                "max_points": 25,
                "finding": f"Found {len(mx_records)} MX record(s).",
                "fix": "No action needed.",
            }
        )
    else:
        checks.append(
            {
                "check": "MX",
                "status": "missing",
                "points": 0,
                "max_points": 25,
                "finding": "No MX record found for receiving replies and bounces.",
                "fix": "Add MX records pointing to your mail provider or routing service.",
            }
        )

    # 2. SPF 记录（35 分）
    if len(spf_records) == 1:
        spf = spf_records[0]
        lookups = count_spf_lookup_mechanisms(spf)
        if lookups <= 10 and ("-all" in spf.lower() or "~all" in spf.lower()):
            pts = 35 if "~all" in spf.lower() or "-all" in spf.lower() else 25
            score += pts
            checks.append(
                {
                    "check": "SPF",
                    "status": "pass",
                    "points": pts,
                    "max_points": 35,
                    "finding": f"Valid single SPF record ({lookups}/10 top-level DNS lookup mechanisms).",
                    "fix": "Verify nested include counts stay at or below 10.",
                }
            )
        elif lookups > 10:
            score += 15
            checks.append(
                {
                    "check": "SPF",
                    "status": "warn",
                    "points": 15,
                    "max_points": 35,
                    "finding": f"SPF record lists {lookups} top-level DNS lookups (exceeds RFC 7208 limit of 10).",
                    "fix": "Remove unused senders or consolidate include rules to <= 10 lookups.",
                }
            )
        else:
            score += 20
            checks.append(
                {
                    "check": "SPF",
                    "status": "warn",
                    "points": 20,
                    "max_points": 35,
                    "finding": "SPF record lacks a strict trailing ~all or -all qualifier.",
                    "fix": "End your SPF record with ~all or -all to flag unauthorized senders.",
                }
            )
    elif len(spf_records) > 1:
        score += 10
        checks.append(
            {
                "check": "SPF",
                "status": "warn",
                "points": 10,
                "max_points": 35,
                "finding": f"Found {len(spf_records)} SPF TXT records (RFC allows only one).",
                "fix": "Merge all authorized senders into a single v=spf1 TXT record.",
            }
        )
    else:
        checks.append(
            {
                "check": "SPF",
                "status": "missing",
                "points": 0,
                "max_points": 35,
                "finding": "No v=spf1 TXT record found.",
                "fix": f"Publish TXT on {domain}: v=spf1 include:_spf.your-provider.com ~all",
            }
        )

    # 3. DMARC 记录（30 分）
    if dmarc_matches:
        dmarc = dmarc_matches[0]
        policy_m = re.search(r"\bp\s*=\s*(none|quarantine|reject)\b", dmarc, re.I)
        policy = policy_m.group(1).lower() if policy_m else "unknown"
        if policy in ("quarantine", "reject"):
            score += 30
            checks.append(
                {
                    "check": "DMARC",
                    "status": "pass",
                    "points": 30,
                    "max_points": 30,
                    "finding": f"Active DMARC policy p={policy}.",
                    "fix": "Review aggregate reports regularly to keep DKIM/SPF aligned.",
                }
            )
        elif policy == "none":
            score += 18
            checks.append(
                {
                    "check": "DMARC",
                    "status": "warn",
                    "points": 18,
                    "max_points": 30,
                    "finding": "DMARC record is monitoring-only (p=none).",
                    "fix": f"After verifying reports, upgrade _dmarc.{domain} to p=quarantine or p=reject.",
                }
            )
        else:
            score += 10
            checks.append(
                {
                    "check": "DMARC",
                    "status": "warn",
                    "points": 10,
                    "max_points": 30,
                    "finding": "DMARC record found but policy tag p= is missing or unrecognized.",
                    "fix": f"Set p=none, p=quarantine, or p=reject on _dmarc.{domain}.",
                }
            )
    else:
        checks.append(
            {
                "check": "DMARC",
                "status": "missing",
                "points": 0,
                "max_points": 30,
                "finding": f"No v=DMARC1 record found at _dmarc.{domain}.",
                "fix": f"Publish TXT on _dmarc.{domain}: v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}",
            }
        )

    # 4. MTA-STS 记录（10 分）
    if mta_sts_matches:
        score += 10
        checks.append(
            {
                "check": "MTA-STS",
                "status": "pass",
                "points": 10,
                "max_points": 10,
                "finding": "MTA-STS TXT record present.",
                "fix": "Confirm /.well-known/mta-sts.txt stays reachable over HTTPS.",
            }
        )
    else:
        checks.append(
            {
                "check": "MTA-STS",
                "status": "missing",
                "points": 0,
                "max_points": 10,
                "finding": "No MTA-STS TXT record found (optional TLS enforcement).",
                "fix": f"Optional: publish _mta-sts.{domain} and host /.well-known/mta-sts.txt.",
            }
        )

    return {
        "domain": domain,
        "score": score,
        "grade": grade_from_score(score),
        "checks": checks,
        "suggested_dmarc": f"v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}",
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit MX, SPF, DMARC, and MTA-STS records via Cloudflare DoH."
    )
    parser.add_argument("--domain", required=True, help="Public domain to inspect (e.g. cloudflare.com)")
    parser.add_argument("--json", action="store_true", help="Output structured JSON")
    args = parser.parse_args()

    report = audit_domain(args.domain)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"Email Deliverability DNS Report: {report['domain']} -> {report['score']}/100 (Grade {report['grade']})")
    for row in report["checks"]:
        print(f"  [{row['status'].upper():7s}] {row['check']:7s} ({row['points']:2d}/{row['max_points']:2d}) {row['finding']}")
        if row["status"] != "pass":
            print(f"            Fix: {row['fix']}")
    print("\nBrowser UI & 165-check SEO/Email Audit Pack ($29): https://audit.windtask.com/email-deliverability")
    print("MarketScope Remote MCP (10 free calls/day): https://marketscope.windseed.app/#pricing")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
