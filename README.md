# phishing-triage

Command-line tool that analyzes suspicious emails (.eml files)
and produces a short triage report.

## Status
Work in progress.

## Planned features
- Parse sender, subject and headers
- Check SPF, DKIM and DMARC results
- Extract URLs and attachment hashes (no attachments are opened)
- Look up indicators on VirusTotal
- Generate a verdict and report

## Safety
Samples are never committed to this repo. Attachments are never saved or executed.
