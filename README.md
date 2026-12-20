# phishing-triage

Command-line tool that analyzes a suspicious email (.eml) and produces an
explainable risk score. Runs offline. Attachments are never opened or saved.

## Usage
    python3 triage.py path/to/email.eml

## What it checks
- Reply-To and Return-Path domain compared to From (base domain, subdomains allowed)
- Domains without a top-level domain
- Non-ASCII characters in the sender display name (Cyrillic homoglyphs)
- Brand impersonation: display name mentions a brand, domain does not match
- Clickable links pointing to domains other than the sender

Each finding adds points. Score 3 or more is HIGH RISK, 1-2 is LOW RISK / REVIEW,
0 is NO INDICATORS.

## Results (9 phishing samples, 9 legitimate emails)
| Threshold | Phishing flagged | Legitimate flagged |
|---|---|---|
| HIGH RISK (score >= 3) | 3 / 9 | 0 / 9 |
| Any finding (score >= 1) | 9 / 9 | 4 / 9 |

Phishing samples are from the public phishing_pot repository.
Legitimate emails are automated newsletters and notifications.

## Example finding
sample-10001 impersonates MetaMask using Cyrillic lookalike letters in the
display name, so a plain text match for "metamask" misses it. The tool maps
lookalike characters back to Latin before matching.

## Known limitations
- Base domain is the last two labels, which is wrong for suffixes like .co.uk
- Small sample set, weights are not tuned or validated yet
- Emails with clean headers and ordinary-looking links are scored low
- No attachment analysis or reputation lookups yet

## Roadmap
SPF / DKIM / DMARC parsing, plain-http links, Markdown report, tests,
larger evaluation set, optional AI second opinion
