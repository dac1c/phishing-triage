# phishing-triage

Command-line tool that analyzes a suspicious email (.eml) and produces an
explainable risk score. Runs offline. Attachments are never opened or saved.

## Usage
    python3 triage.py path/to/email.eml

## What it checks
| Check | Points |
|---|---|
| Reply-To domain differs from From (base domain, subdomains allowed) | 1 |
| Return-Path domain differs from From | 1 |
| Clickable links point to domains other than the sender | 1 |
| SPF / DKIM / DMARC explicitly failed in Authentication-Results | 2 each |
| Reply-To is a free mail service while From is not | 3 |
| Non-ASCII characters in the display name (Cyrillic homoglyphs) | 3 |
| Domain without a top-level domain | 3 |
| Display name mentions a brand, domain does not match | 3 |

Score 3 or more is HIGH RISK, 1-2 is LOW RISK / REVIEW, 0 is NO INDICATORS.
Only explicit failures count. A "pass" is never treated as proof of safety.

## Results
| Set | HIGH RISK (>= 3) | Any finding (>= 1) |
|---|---|---|
| Phishing, dev set (29) | 14 / 29 | 28 / 29 |
| Phishing, held-out test set (25) | 13 / 25 | 24 / 25 |
| Legitimate emails (9) | 0 / 9 | 4 / 9 |

Weights were chosen by hand using the dev set only. The test set was kept
untouched and run once at the end, with no changes made afterwards.
Phishing samples are from the public phishing_pot repository. Legitimate
emails are automated newsletters and notifications from one personal inbox.
LOW RISK means "review manually": legitimate mail also reaches it (4 / 9),
so the useful separation is at the HIGH RISK level.

## Example finding
sample-10001 impersonates MetaMask using Cyrillic lookalike letters in the
display name, so a plain text match for "metamask" misses it. The tool maps
lookalike characters back to Latin before matching. The same email passed
SPF, DKIM and DMARC (sent through a legitimate cloud mail service), which is
why authentication "pass" is not trusted on its own.

## Known limitations
- Base domain is the last two labels, which is wrong for suffixes like .co.uk
- Legitimate set is small (9) and comes from one inbox, so the false positive
  rate is not reliably measured
- phishing_pot also contains spam, not only phishing
- Header and link analysis only: emails with clean headers and ordinary-looking
  links are scored low (for example sample-9304)
- Missing Authentication-Results headers are not scored, because the dataset
  may have lost them
- No attachment analysis or reputation lookups

## Future work
Plain-http and URL checks (shorteners, IP hosts, punycode), attachment
filenames and hashes, Markdown report with MITRE ATT&CK T1566 mapping, unit
tests, larger evaluation set. An LLM second opinion with prompt injection
testing is planned as a separate project.
