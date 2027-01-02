# SaaS Email Deliverability & DMARC Audit CLI

Zero-dependency Python 3 utilities to catch broken mail DNS records and dirty signup lists **before** your transactional or onboarding emails hit spam folders.

- **Free browser UI (no install):** https://audit.windtask.com/email-deliverability
- **165-Check Technical SEO & Email Deliverability Audit Pack ($29, instant ZIP):** https://audit.windtask.com/email-deliverability
- **Free AI Search Visibility & `llms.txt` Checker:** https://audit.windtask.com/ai-visibility

## What's Included

1. **`scripts/audit_mail_dns.py`** — Queries public Cloudflare DoH (`MX`, `TXT`/`SPF`, `_dmarc`, `_mta-sts`), computes a `0–100` readiness score, flags SPF lookup overflow (`> 10` mechanisms) and monitoring-only DMARC (`p=none`), and prints copy-paste DNS fix records (supports `--json`).
2. **`scripts/clean_email_list.py`** — Runs **100% locally offline** (zero network requests). Detects malformed syntax, common domain typos (`gmial.com`, `outlok.com`, `icloud.con`, etc.), 45 disposable email domains, role inboxes (`info@`, `admin@`, `noreply@`), and duplicates. Exports formula-safe CSV.

## Quickstart (Python 3 Stdlib Only)

```bash
# Audit any public sending domain (add --json for CI scripts)
python3 scripts/audit_mail_dns.py --domain cloudflare.com
python3 scripts/audit_mail_dns.py --domain example.com --json

# Clean a signup list locally (zero network calls)
python3 scripts/clean_email_list.py --sample
python3 scripts/clean_email_list.py --input leads.txt --out clean_leads.csv
```

## Scoring Rubric (0–100)

| Record | Max Points | Pass Criteria |
| :--- | ---: | :--- |
| `MX` | 25 | At least 1 valid MX record for bounces and replies |
| `SPF` | 35 | Single `v=spf1` TXT record, `<= 10` top-level DNS lookup mechanisms, ending in `~all` or `-all` |
| `DMARC` | 30 | `v=DMARC1` record at `_dmarc.<domain>` with `p=quarantine` or `p=reject` (`p=none` earns 18/30) |
| `MTA-STS` | 10 | Optional `v=STSv1` TXT record at `_mta-sts.<domain>` |

## Run Tests

```bash
python3 -m unittest discover -s tests -v
```

## Live Commercial Data APIs & Remote MCP

- **MarketScope Remote MCP (2 free calls/day, no API key):** `claude mcp add --transport http marketscope https://marketscope.windseed.app/mcp` — query 31.6k commercial SaaS pricing pages, 475k+ digital products (52 stores), 5.3M iOS apps, 2.57M Android apps, and 310k Chrome extensions ([docs & $19 credit pack / $19/mo](https://marketscope.windseed.app/#pricing)).
- **Apify Store Pay-Per-Event APIs:** [SaaS Pricing & Traffic Intelligence ($4/1K)](https://apify.com/windseed/saas-pricing-traffic-intelligence) · [Digital Products Marketplace Intel ($2/1K)](https://apify.com/windseed/digital-products-marketplace-intel)

## Verified Production Email & Alerting Partners

> **Disclosure:** Links below use referral redirects on `windseed.app/go/`. We may earn a commission at no extra cost to you.

- [Mailcoach — Pay per email sent via AWS SES or hosted](https://windseed.app/go/mailcoach?from=email-audit-cli&surface=github&placement=readme) — send newsletters, onboarding drips, and transactional receipts without per-subscriber pricing tiers.
- [Flare — 10-day free trial for SMTP and webhook errors](https://windseed.app/go/flare?from=email-audit-cli&surface=github&placement=readme) — catch mail queue timeouts and bounce webhook exceptions in real time.

## License

MIT — see [LICENSE](LICENSE). DNS checks are informational and rely on public DNS-over-HTTPS responses; this tool does not perform SMTP mailbox pings.
