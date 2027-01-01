#!/usr/bin/env python3
"""纯本地邮箱列表预检工具（零联网，支持拼写纠错、临时邮箱、职能账号、去重与防公式注入导出）。"""

from __future__ import annotations

import argparse
import csv
import re
from pathlib import Path

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$")

# 常见个人邮箱域名拼写纠错表
TYPO_MAP = {
    "gmial.com": "gmail.com",
    "gmal.com": "gmail.com",
    "gmai.com": "gmail.com",
    "gmail.co": "gmail.com",
    "gmail.con": "gmail.com",
    "gnail.com": "gmail.com",
    "hotmial.com": "hotmail.com",
    "hotmai.com": "hotmail.com",
    "hotmail.con": "hotmail.com",
    "outlok.com": "outlook.com",
    "outllok.com": "outlook.com",
    "outlook.con": "outlook.com",
    "yaho.com": "yahoo.com",
    "yahooo.com": "yahoo.com",
    "yahho.com": "yahoo.com",
    "icloud.con": "icloud.com",
    "iclod.com": "icloud.com",
    "protonmial.com": "protonmail.com",
}

# 常见一次性临时邮箱域名集合
DISPOSABLE_DOMAINS = {
    "10minutemail.com",
    "10minutemail.net",
    "20minutemail.com",
    "burnermail.io",
    "discard.email",
    "dispostable.com",
    "emailondeck.com",
    "fakeinbox.com",
    "getairmail.com",
    "getnada.com",
    "guerrillamail.biz",
    "guerrillamail.com",
    "guerrillamail.de",
    "guerrillamail.info",
    "guerrillamail.net",
    "guerrillamail.org",
    "guerrillamailblock.com",
    "harakirimail.com",
    "inboxbear.com",
    "inboxkitten.com",
    "jetable.org",
    "mailcatch.com",
    "maildrop.cc",
    "mailinator.com",
    "mailinator.net",
    "mailnesia.com",
    "mailnull.com",
    "mintemail.com",
    "mohmal.com",
    "mytemp.email",
    "sharklasers.com",
    "spam4.me",
    "spambox.us",
    "temp-mail.io",
    "temp-mail.org",
    "tempail.com",
    "tempmail.com",
    "tempmail.net",
    "tempmailo.com",
    "throwaway.email",
    "trashmail.com",
    "trashmail.net",
    "yopmail.com",
    "yopmail.fr",
    "yopmail.net",
}

ROLE_PREFIXES = {
    "abuse",
    "admin",
    "billing",
    "contact",
    "help",
    "hr",
    "info",
    "legal",
    "marketing",
    "no-reply",
    "noreply",
    "office",
    "postmaster",
    "privacy",
    "sales",
    "security",
    "support",
    "team",
}

SAMPLE_LIST = [
    "alex@example.com",
    "user@gmial.com",
    "temp@mailinator.com",
    "info@example.org",
    "alex@example.com",
    "not-an-email",
]


def csv_safe_cell(value: str) -> str:
    """防止表格软件将开头字符解析为危险公式。"""
    if value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def classify_emails(lines: list[str]) -> tuple[list[dict[str, str]], dict[str, int]]:
    """逐行分类邮箱并返回结果列表与计数统计。"""
    seen: set[str] = set()
    rows: list[dict[str, str]] = []
    counts = {"valid": 0, "typo": 0, "disposable": 0, "role": 0, "duplicate": 0, "invalid": 0}

    for raw in lines:
        entry = raw.strip()
        if not entry:
            continue
        norm = entry.lower()
        match = EMAIL_RE.match(norm)
        if not match:
            status, note = "invalid", "Malformed email syntax."
        else:
            local, domain = norm.split("@", 1)
            if norm in seen:
                status, note = "duplicate", "Duplicate address skipped."
            elif domain in DISPOSABLE_DOMAINS:
                status, note = "disposable", "Disposable inbox domain."
            elif domain in TYPO_MAP:
                status, note = "typo", f"Did you mean {local}@{TYPO_MAP[domain]}?"
            elif local in ROLE_PREFIXES:
                status, note = "role", "Role inbox (lower engagement / higher complaint risk)."
            else:
                status, note = "valid", "Ready to import."
            seen.add(norm)

        counts[status] += 1
        rows.append({"email": entry, "status": status, "note": note})

    return rows, counts


def write_csv(rows: list[dict[str, str]], out_path: Path) -> None:
    """写出经公式安全处理的 CSV 结果文件。"""
    with out_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["email", "status", "note"])
        for row in rows:
            writer.writerow(
                [csv_safe_cell(row["email"]), csv_safe_cell(row["status"]), csv_safe_cell(row["note"])]
            )


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline email list hygiene checker (zero network calls).")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="Path to text file with one email per line")
    group.add_argument("--sample", action="store_true", help="Run on built-in synthetic sample emails")
    parser.add_argument("--out", help="Optional output CSV path (formula-safe)")
    args = parser.parse_args()

    lines = SAMPLE_LIST if args.sample else Path(args.input).read_text(encoding="utf-8").splitlines()
    rows, counts = classify_emails(lines)

    print(
        f"Checked {len(rows)} entries -> valid={counts['valid']} typo={counts['typo']} "
        f"disposable={counts['disposable']} role={counts['role']} "
        f"duplicate={counts['duplicate']} invalid={counts['invalid']}"
    )
    for row in rows:
        print(f"  [{row['status'].upper():10s}] {row['email']} — {row['note']}")

    if args.out:
        out_path = Path(args.out)
        write_csv(rows, out_path)
        print(f"\nSaved formula-safe CSV to: {out_path}")

    print("\nInteractive browser cleaner & 165-check Audit Pack ($29): https://audit.windtask.com/email-deliverability")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
