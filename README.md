# email-header-triage

Lightweight Python 3 CLI tool for parsing `.eml` email headers (`From`, `Reply-To`, `Return-Path`, `Authentication-Results`, `Received`), extracting defanged IOCs (URLs and IPs), and running basic L1 triage heuristics.

Zero external dependencies — uses only the Python standard library.

## Features
- Parses key routing and sender headers (`From`, `Reply-To`, `Return-Path`, `Subject`)
- Displays `Authentication-Results` (SPF/DKIM/DMARC) and `Received` hops
- Extracts and **defangs** URLs and IPv4 addresses (`hxxps://`, `[.]`)
- Flags common spoofing indicators (domain mismatch between `From` and `Reply-To`/`Return-Path`, SPF/DKIM/DMARC failures)

## Usage
```bash
python parser.py samples/sample_phish.eml
```

*(On Windows PowerShell, use `py .\parser.py .\samples\sample_phish.eml` if needed.)*

## Example Output
```text
=== EMAIL TRIAGE REPORT: sample_phish.eml ===

Subject     : Urgent: Verify your account now
From        : Security Alert <security@trusted-bank.example>
Reply-To    : support@attacker-mail.example
Return-Path : <bounce@mailer-evil.example>

--- Authentication-Results ---
mx.company.example; spf=fail smtp.mailfrom=mailer-evil.example; dkim=none; dmarc=fail action=quarantine

--- Received Hops (1) ---
  [1] from unknown (HELO mailer-evil.example) ([203.0.113.45]) by mx.company.example with ESMTP id abc123; Sat, 19 Dec 2026 12:00:01 +0100

--- Defanged IOCs ---
URLs:
  - hxxps://login-verify[.]attacker-domain[.]example/auth?id=9981
IPs:
  - 203[.]0[.]113[.]45

--- Verdict ---
SUSPICIOUS
  ! Mismatch From (trusted-bank.example) vs Reply-To (attacker-mail.example)
  ! Mismatch From (trusted-bank.example) vs Return-Path (mailer-evil.example)
  ! Authentication failure detected (SPF/DKIM/DMARC)
```

## Disclaimer
Tested strictly on synthetic/sanitized `.eml` samples for educational and SOC L1 lab purposes.
