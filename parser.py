import ctypes
import hashlib
import os
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

RISKY_EXTENSIONS = (
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".hta",
    ".iso",
    ".img",
    ".zip",
    ".html",
)


def enable_ansi_windows() -> bool:
    if os.name != "nt":
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        enable_vt_processing = 0x0004
        return bool(kernel32.SetConsoleMode(handle, mode.value | enable_vt_processing))
    except Exception:
        return False


USE_COLOR = False


def colorize(text: str, color: str) -> str:
    if not USE_COLOR or not color:
        return text
    return f"{color}{text}{RESET}"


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


def check_lookalike(domain: str) -> list[str]:
    if not domain:
        return []
    hits = []
    suspicious_patterns = [
        (r"micr[o0]s[o0]ft", "microsoft"),
        (r"paypa[l1]", "paypal"),
        (r"g[o0]{2}g[l1]e", "google"),
        (r"app[l1]e", "apple"),
    ]
    base = domain.split(".")[0]
    for pattern, brand in suspicious_patterns:
        if re.search(pattern, base, re.I) and brand not in base.lower():
            hits.append(f"Possible lookalike domain for '{brand}': {domain}")
    if re.search(r"[a-z]+[0135]+[a-z]+", base, re.I):
        hits.append(f"Digit substitution in domain label: {domain}")
    return hits


def is_private_or_reserved_ip(ip: str) -> bool:
    parts = [int(p) for p in ip.split(".")]
    if len(parts) != 4:
        return False
    a, b, _, _ = parts
    return (
        a == 10
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or a == 127
        or (a == 169 and b == 254)
        or a == 0
    )


def colorize_auth(auth_text: str) -> str:
    if auth_text == "None":
        return colorize(auth_text, YELLOW)

    def repl(match: re.Match) -> str:
        status = match.group(2).lower()
        if status == "pass":
            return colorize(match.group(0), GREEN)
        if status in ("fail", "softfail", "temperror", "permerror"):
            return colorize(match.group(0), RED)
        return colorize(match.group(0), YELLOW)

    return re.sub(
        r"\b(spf|dkim|dmarc)=(pass|fail|softfail|none|neutral|temperror|permerror)\b",
        repl,
        auth_text,
        flags=re.I,
    )


def analyze_eml(path: Path) -> None:
    global USE_COLOR
    USE_COLOR = enable_ansi_windows() and sys.stdout.isatty()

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

    from_lookalikes = check_lookalike(from_domain)
    reply_lookalikes = check_lookalike(reply_domain)

    from_ok = bool(from_domain) and not from_lookalikes
    reply_ok = not reply_domain or (
        bool(from_domain) and reply_domain == from_domain and not reply_lookalikes
    )
    rp_ok = not rp_domain or (bool(from_domain) and rp_domain == from_domain)

    urgency_hit = bool(
        re.search(
            r"\b(urgent|verify|suspended|wire|invoice|mfa|expired)\b",
            subject,
            re.I,
        )
    )

    print(
        f"{colorize('=== EMAIL TRIAGE REPORT:', CYAN)} "
        f"{colorize(path.name, BOLD)} "
        f"{colorize('===\n', CYAN)}"
    )
    print(
        f"{colorize('Subject     ', CYAN)}: "
        f"{colorize(subject or '-', YELLOW if urgency_hit else '')}"
    )
    print(
        f"{colorize('From        ', CYAN)}: "
        f"{colorize(from_hdr or '-', GREEN if from_ok else RED)}"
    )
    print(
        f"{colorize('Reply-To    ', CYAN)}: "
        f"{colorize(reply_to, GREEN if reply_ok else RED) if reply_to else '-'}"
    )
    print(
        f"{colorize('Return-Path ', CYAN)}: "
        f"{colorize(return_path, GREEN if rp_ok else RED) if return_path else '-'}\n"
    )

    print(colorize("--- Authentication-Results ---", CYAN))
    auth_text = "\n".join(auth_results) if auth_results else "None"
    print(colorize_auth(auth_text), "\n")

    print(colorize(f"--- Received Hops ({len(received_hops)}) ---", CYAN))
    for i, hop in enumerate(received_hops, start=1):
        print(f"  {colorize(f'[{i}]', CYAN)} {' '.join(hop.split())}")
    print()

    body_parts = []
    attachments = []
    if msg.is_multipart():
        for part in msg.walk():
            disp = part.get_content_disposition()
            if disp == "attachment":
                payload = part.get_payload(decode=True) or b""
                sha256 = hashlib.sha256(payload).hexdigest()
                attachments.append(
                    (part.get_filename() or "unnamed", part.get_content_type(), sha256)
                )
            elif part.get_content_type() in ("text/plain", "text/html"):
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

    flags = []
    if not from_hdr and not received_hops:
        flags.append("Malformed or missing email headers (verify CRLF separation)")
    if reply_domain and from_domain and reply_domain != from_domain:
        flags.append(f"Mismatch From ({from_domain}) vs Reply-To ({reply_domain})")
    if rp_domain and from_domain and rp_domain != from_domain:
        flags.append(f"Mismatch From ({from_domain}) vs Return-Path ({rp_domain})")
    if re.search(r"\b(spf|dkim|dmarc)=(fail|softfail)\b", auth_text, re.I):
        flags.append("Authentication failure detected (SPF/DKIM/DMARC)")

    lookalike_domains = set()
    for domain, hits in ((from_domain, from_lookalikes), (reply_domain, reply_lookalikes)):
        if hits:
            lookalike_domains.add(domain)
            flags.extend(hits)

    is_suspicious = bool(flags)
    att_count = len(attachments)
    has_risky_att = any(
        fname.lower().endswith(RISKY_EXTENSIONS) for fname, _, _ in attachments
    )

    print(colorize("--- Defanged IOCs ---", CYAN))
    print(f"{colorize('URLs:', CYAN)}")
    if urls:
        for u in urls:
            u_def = defang(u)
            u_bad = any(d and d in u.lower() for d in lookalike_domains) or is_suspicious
            print(f"  - {colorize(u_def, RED if u_bad else GREEN)}")
    else:
        print("  -")

    print(f"{colorize('IPs:', CYAN)}")
    if ips:
        for ip in ips:
            ip_def = defang(ip)
            ip_bad = is_suspicious or is_private_or_reserved_ip(ip)
            print(f"  - {colorize(ip_def, RED if ip_bad else GREEN)}")
    else:
        print("  -")
    print()

    att_header_color = (
        RED
        if has_risky_att or (is_suspicious and att_count > 0)
        else (YELLOW if att_count > 0 else GREEN)
    )
    print(colorize(f"--- Attachments ({att_count}) ---", CYAN))
    if attachments:
        for fname, ctype, sha256 in attachments:
            fname_color = RED if fname.lower().endswith(RISKY_EXTENSIONS) else YELLOW
            print(
                f"  - {colorize(fname, fname_color)} ({ctype}) "
                f"| {colorize('SHA-256:', CYAN)} {sha256}"
            )
    else:
        print(colorize("  - 0 attachments", att_header_color))
    print()

    print(colorize("--- Verdict ---", CYAN))
    if flags:
        print(colorize("SUSPICIOUS", RED))
        for flag in flags:
            print(f"  {colorize('!', RED)} {flag}")
    else:
        print(colorize("NO OBVIOUS HEADER RED FLAGS (manual review recommended)", GREEN))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python parser.py <path-to-email.eml>")
        sys.exit(1)
    analyze_eml(Path(sys.argv[1]))
