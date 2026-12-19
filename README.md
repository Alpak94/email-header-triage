# email-header-triage

Lightweight Python CLI tool for SOC L1 email header and artifact triage. Zero external dependencies — uses only the Python standard library.

## Features

- Parses key routing and sender headers (`From`, `Reply-To`, `Return-Path`, `Subject`)
- Displays `Authentication-Results` (`SPF`/`DKIM`/`DMARC`) and `Received` hops
- Extracts and defangs URLs and IPv4 addresses (`hxxps://`, `[.]`)
- Flags domain mismatches (`From` vs `Reply-To` / `Return-Path`) and authentication failures (`fail`/`softfail`)
- Detects basic lookalike / typosquatting domains and digit substitutions
- Extracts attachments, calculates SHA-256 hashes, and flags risky extensions (`.exe`, `.zip`, `.iso`, `.html`, etc.)
- Deduplicates verdict flags and escalates `Verdict` on risky attachments
- Color-coded ANSI terminal output (green / yellow / red / cyan) on Windows and Linux, automatically disabled when redirecting to a file

## Usage

```bash
python parser.py samples/sample_phish.eml
```

On Windows PowerShell:

```powershell
py .\parser.py .\samples\sample_phish.eml
```

## Example Output

```text
=== EMAIL TRIAGE REPORT: sim_all_suspicious.eml ===

Subject     : URGENT: Wire transfer & MFA verification required
From        : CEO Security <support@micros0ft-security.example>
Reply-To    : wire-desk@evil-wire.example
Return-Path : <bounce@mailer-evil.example>

--- Authentication-Results ---
mx.company.example; spf=fail smtp.mailfrom=mailer-evil.example; dkim=fail; dmarc=fail

--- Received Hops (1) ---
  [1] from unknown ([192.168.1.50]) by mx.company.example with ESMTP id bad01

--- Defanged IOCs ---
URLs:
  - hxxps://login[.]micros0ft-security[.]example/auth
IPs:
  - 192[.]168[.]1[.]50

--- Attachments (1) ---
  - payroll_update.exe (application/octet-stream) | SHA-256: 081c1411f5babc49d3a8a1c4ccf927a935bd86d5cd1013d4a89ba4b4f0ca1499

--- Verdict ---
SUSPICIOUS
  ! Mismatch From (micros0ft-security.example) vs Reply-To (evil-wire.example)
  ! Mismatch From (micros0ft-security.example) vs Return-Path (mailer-evil.example)
  ! Authentication failure detected (SPF/DKIM/DMARC)
  ! Possible lookalike domain for 'microsoft': micros0ft-security.example
  ! Digit substitution in domain label: micros0ft-security.example
  ! Risky attachment extension detected: payroll_update.exe
```

## Disclaimer

Tested strictly on synthetic/sanitized `.eml` samples for educational and SOC L1 lab purposes.
