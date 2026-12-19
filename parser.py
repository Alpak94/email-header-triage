import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path


def defang(value: str) -> str:
    return (
        value.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


def extract_domain(addr: str) -> str:
    _, email_addr = parseaddr(addr or "")
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].lower().strip("> ")
    return ""


def analyze_eml(path: Path) -> None:
    with path.open("rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    from_hdr = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    subject = msg.get("Subject", "")
    auth_results = msg.get_all("Authentication-Results", [])
    received_hops = msg.get_all("Received", [])

    from_domain = extract_domain(from_hdr)
    reply_domain = extract_domain(reply_to)
    rp_domain = extract_domain(return_path)

    print(f"=== EMAIL TRIAGE REPORT: {path.name} ===\n")
    print(f"Subject     : {subject}")
    print(f"From        : {from_hdr}")
    print(f"Reply-To    : {reply_to or '-'}")
    print(f"Return-Path : {return_path or '-'}\n")

    print("--- Authentication-Results ---")
    auth_text = "\n".join(auth_results) if auth_results else "None"
    print(auth_text, "\n")

    print(f"--- Received Hops ({len(received_hops)}) ---")
    for i, hop in enumerate(received_hops, start=1):
        print(f"  [{i}] {' '.join(hop.split())}")
    print()

    body_parts = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() in ("text/plain", "text/html"):
                try:
                    body_parts.append(part.get_content())
                except Exception:
                    pass
    else:
        body_parts.append(msg.get_content())

    full_text = "\n".join(str(p) for p in body_parts)
    urls = sorted(set(re.findall(r"https?://[^\s\"'<>)]+", full_text)))
    ips = sorted(
        set(
            re.findall(
                r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                "\n".join(received_hops) + "\n" + full_text,
            )
        )
    )

    print("--- Defanged IOCs ---")
    print("URLs:")
    for u in urls or ["-"]:
        print(f"  - {defang(u) if u != '-' else '-'}")
    print("IPs:")
    for ip in ips or ["-"]:
        print(f"  - {defang(ip) if ip != '-' else '-'}")
    print()

    flags = []
    if reply_domain and from_domain and reply_domain != from_domain:
        flags.append(f"Mismatch From ({from_domain}) vs Reply-To ({reply_domain})")
    if rp_domain and from_domain and rp_domain != from_domain:
        flags.append(f"Mismatch From ({from_domain}) vs Return-Path ({rp_domain})")
    if re.search(r"\b(spf|dkim|dmarc)=(fail|softfail)\b", auth_text, re.I):
        flags.append("Authentication failure detected (SPF/DKIM/DMARC)")

    print("--- Verdict ---")
    if flags:
        print("SUSPICIOUS")
        for flag in flags:
            print(f"  ! {flag}")
    else:
        print("NO OBVIOUS HEADER RED FLAGS (manual review recommended)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python parser.py <path-to-email.eml>")
        sys.exit(1)
    analyze_eml(Path(sys.argv[1]))
