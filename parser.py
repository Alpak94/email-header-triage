import argparse
import ctypes
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlparse

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[97m"
DIM = "\033[37m"
BOLD = "\033[1m"
RESET = "\033[0m"

RISKY_EXTENSIONS = (
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
    ".hta", ".iso", ".img", ".lnk", ".zip", ".rar", ".7z", ".html", ".htm",
)

DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|ppt|pptx|txt|csv)\.(exe|scr|bat|cmd|ps1|vbs|js|hta|iso|lnk|zip)$",
    re.I,
)

NOISE_DOMAINS = (
    "www.w3.org",
    "w3.org",
    "schemas.microsoft.com",
    "schemas.openxmlformats.org",
)

ASSET_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css")
SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rebrand.ly", "is.gd", "rb.gy")

URGENCY_RE = re.compile(
    r"\b(urgent|pilne|verify|zweryfikuj|suspended|zablokowane|wire|przelew|invoice|faktura|mfa|expired|wygasa|login)\b",
    re.I,
)


def enable_ansi_windows() -> bool:
    if os.name != "nt":
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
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


def has_non_ascii(text: str) -> bool:
    return any(ord(ch) > 127 for ch in text)


def check_lookalike(domain: str) -> list[str]:
    if not domain:
        return []
    hits = []
    if has_non_ascii(domain) or "xn--" in domain:
        hits.append(f"IDN / non-ASCII characters in domain: {domain}")

    suspicious_patterns = [
        (r"micr[o0]s[o0]ft", "microsoft"),
        (r"paypa[l1]", "paypal"),
        (r"g[o0]{2}g[l1]e", "google"),
        (r"app[l1]e", "apple"),
        (r"amaz[o0]n", "amazon"),
        (r"dhl", "dhl"),
        (r"inpost", "inpost"),
    ]
    base = domain.split(".")[0]
    for pattern, brand in suspicious_patterns:
        if re.search(pattern, base, re.I) and brand not in base.lower():
            hits.append(f"Possible lookalike domain for '{brand}': {domain}")
    if re.search(r"[a-z]+[0135]+[a-z]*", base, re.I):
        hits.append(f"Digit substitution in domain label: {domain}")
    return hits


def is_private_or_reserved_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        a, b, _, _ = (int(p) for p in parts)
    except ValueError:
        return False
    return (
        a == 10
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or a == 127
        or (a == 169 and b == 254)
        or a == 0
    )


def is_noise_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "").lower()
    except Exception:
        return False
    return host in NOISE_DOMAINS or path.endswith(ASSET_EXTENSIONS)


def url_risk_level(url: str, lookalike_domains: set[str]) -> str:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path_q = f"{parsed.path}?{parsed.query}".lower()
    except Exception:
        return "low"

    if any(d and d in host for d in lookalike_domains):
        return "high"
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return "high"
    if host in SHORTENERS:
        return "medium"
    if re.search(r"\b(login|signin|verify|auth|mfa|password|reset|wire|invoice)\b", path_q):
        return "medium"
    return "low"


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


def vt_lookup_hash(sha256: str, api_key: str) -> dict:
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    req = urllib.request.Request(url, headers={"x-apikey": api_key})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return {
                "status": "ok",
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
            }
    except urllib.error.HTTPError as e:
        return {"status": "not_found" if e.code == 404 else f"http_{e.code}"}
    except Exception:
        return {"status": "error"}


def analyze_eml(path: Path, show_all_urls: bool = False, use_vt: bool = False) -> dict:
    with path.open("rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    from_hdr = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    subject = msg.get("Subject", "")
    auth_results = msg.get_all("Authentication-Results", [])
    received_hops = msg.get_all("Received", [])

    auth_text = "\n".join(auth_results) if auth_results else "None"
    spf_pass = bool(re.search(r"\bspf=pass\b", auth_text, re.I))
    dkim_pass = bool(re.search(r"\bdkim=pass\b", auth_text, re.I))
    auth_fail = bool(re.search(r"\b(spf|dkim|dmarc)=(fail|softfail)\b", auth_text, re.I))

    from_domain = extract_domain(from_hdr)
    reply_domain = extract_domain(reply_to)
    rp_domain = extract_domain(return_path)

    from_lookalikes = check_lookalike(from_domain)
    reply_lookalikes = check_lookalike(reply_domain)

    rp_mismatch = bool(rp_domain and from_domain and rp_domain != from_domain)
    reply_mismatch = bool(reply_domain and from_domain and reply_domain != from_domain)
    likely_esp = rp_mismatch and not reply_mismatch and spf_pass and dkim_pass

    from_ok = bool(from_domain) and not from_lookalikes
    reply_ok = not reply_domain or (not reply_mismatch and not reply_lookalikes)
    rp_color = GREEN if (not rp_mismatch or likely_esp) else RED
    urgency_hit = bool(URGENCY_RE.search(subject))

    body_parts = []
    attachments = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_disposition() == "attachment":
                payload = part.get_payload(decode=True) or b""
                sha256 = hashlib.sha256(payload).hexdigest()
                fname = part.get_filename() or "unnamed"
                vt_info = None
                if use_vt:
                    api_key = os.getenv("VT_API_KEY", "").strip()
                    vt_info = vt_lookup_hash(sha256, api_key) if api_key else {"status": "missing_api_key"}
                attachments.append({
                    "filename": fname,
                    "content_type": part.get_content_type(),
                    "sha256": sha256,
                    "vt": vt_info,
                })
            elif part.get_content_type() in ("text/plain", "text/html"):
                try:
                    body_parts.append(part.get_content())
                except Exception:
                    pass
    else:
        body_parts.append(msg.get_content())

    full_text = "\n".join(str(p) for p in body_parts)
    raw_urls = sorted(set(re.findall(r"https?://[^\s\"'<>)]+", full_text)))
    ips = sorted(
        set(
            re.findall(
                r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                "\n".join(received_hops) + "\n" + full_text,
            )
        )
    )

    lookalike_domains = set()
    flags: list[tuple[str, str]] = []
    level = 1  # 1 = clean, 2 = suspicious, 3 = high risk

    def set_level(target: int) -> None:
        nonlocal level
        if target > level:
            level = target

    if not from_hdr and not received_hops:
        flags.append(("medium", "Malformed or missing email headers (verify CRLF separation)"))
        set_level(2)
    if reply_mismatch:
        flags.append(("high", f"Mismatch From ({from_domain}) vs Reply-To ({reply_domain})"))
        set_level(3)
    if rp_mismatch:
        if likely_esp:
            flags.append(("info", f"Return-Path ({rp_domain}) differs from From ({from_domain}) — likely ESP/newsletter"))
        else:
            flags.append(("high", f"Mismatch From ({from_domain}) vs Return-Path ({rp_domain})"))
            set_level(3)
    if auth_fail:
        flags.append(("high", "Authentication failure detected (SPF/DKIM/DMARC)"))
        set_level(3)
    if urgency_hit:
        flags.append(("medium", "Urgency/action keywords in subject"))
        set_level(2)

    for domain, hits in ((from_domain, from_lookalikes), (reply_domain, reply_lookalikes)):
        if hits:
            lookalike_domains.add(domain)
            for h in hits:
                flags.append(("high", h))
                set_level(3)

    for u in raw_urls:
        if is_noise_url(u):
            continue
        r = url_risk_level(u, lookalike_domains)
        if r == "high":
            flags.append(("high", f"High-risk URL detected: {defang(u)}"))
            set_level(3)
        elif r == "medium":
            flags.append(("medium", f"Suspicious/shortened URL detected: {defang(u)}"))
            set_level(2)

    for att in attachments:
        fname = att["filename"]
        low = fname.lower()
        if DOUBLE_EXT_RE.search(low):
            flags.append(("high", f"Double extension detected on attachment: {fname}"))
            set_level(3)
        elif low.endswith(RISKY_EXTENSIONS):
            flags.append(("high", f"Risky attachment extension detected: {fname}"))
            set_level(3)
        vt = att.get("vt") or {}
        if vt.get("status") == "ok" and (vt.get("malicious", 0) > 0 or vt.get("suspicious", 0) > 0):
            flags.append(("high", f"VirusTotal hit on {fname}: {vt['malicious']} mal / {vt['suspicious']} susp"))
            set_level(3)

    seen_msgs = set()
    dedup_flags = []
    for sev, text in flags:
        if text not in seen_msgs:
            seen_msgs.add(text)
            dedup_flags.append((sev, text))
    flags = dedup_flags

    noise_urls = [u for u in raw_urls if is_noise_url(u)]
    clean_urls = [u for u in raw_urls if not is_noise_url(u)]
    max_urls = len(clean_urls) if show_all_urls else 15

    print(f"{colorize('=== EMAIL TRIAGE REPORT:', CYAN)} {colorize(path.name, BOLD)} {colorize('===\n', CYAN)}")
    print(f"{colorize('Subject     ', CYAN)}: {colorize(subject or '-', YELLOW if (urgency_hit and level >= 2) else GREEN)}")
    print(f"{colorize('From        ', CYAN)}: {colorize(from_hdr or '-', GREEN if from_ok else RED)}")
    print(f"{colorize('Reply-To    ', CYAN)}: {colorize(reply_to, GREEN if reply_ok else RED) if reply_to else '-'}")
    print(f"{colorize('Return-Path ', CYAN)}: {colorize(return_path, rp_color) if return_path else '-'}\n")

    print(colorize("--- Authentication-Results ---", CYAN))
    print(colorize_auth(auth_text), "\n")

    print(colorize(f"--- Received Hops ({len(received_hops)}) ---", CYAN))
    for i, hop in enumerate(received_hops, start=1):
        print(f"  {colorize(f'[{i}]', CYAN)} {' '.join(hop.split())}")
    print()

    print(colorize("--- Defanged IOCs ---", CYAN))
    print(f"{colorize('URLs:', CYAN)} ({len(clean_urls)} relevant, {len(noise_urls)} noise/assets hidden)")
    if clean_urls:
        for u in clean_urls[:max_urls]:
            r = url_risk_level(u, lookalike_domains)
            c = RED if r == "high" else (YELLOW if r == "medium" else GREEN)
            print(f"  - {colorize(defang(u), c)}")
        if len(clean_urls) > max_urls:
            print(colorize(f"  ... and {len(clean_urls) - max_urls} more URLs (use --all-urls)", DIM))
    else:
        print("  -")

    print(f"{colorize('IPs:', CYAN)}")
    if ips:
        for ip in ips:
            ip_bad = is_private_or_reserved_ip(ip) or auth_fail
            c = RED if ip_bad else (YELLOW if level >= 2 else GREEN)
            print(f"  - {colorize(defang(ip), c)}")
    else:
        print("  -")
    print()

    print(colorize(f"--- Attachments ({len(attachments)}) ---", CYAN))
    if attachments:
        for att in attachments:
            fname = att["filename"]
            low = fname.lower()
            fname_color = RED if (low.endswith(RISKY_EXTENSIONS) or DOUBLE_EXT_RE.search(low)) else GREEN
            vt_suffix = ""
            if att.get("vt"):
                vt = att["vt"]
                if vt["status"] == "ok":
                    vt_suffix = f" | VT: {vt['malicious']} mal / {vt['suspicious']} susp"
                else:
                    vt_suffix = f" | VT: {vt['status']}"
            print(
                f"  - {colorize(fname, fname_color)} ({att['content_type']}) "
                f"| {colorize('SHA-256:', CYAN)} {att['sha256']}{vt_suffix}"
            )
    else:
        print(colorize("  - 0 attachments", GREEN))
    print()

    if level == 3:
        verdict, v_color = "3 - HIGH RISK", RED
    elif level == 2:
        verdict, v_color = "2 - SUSPICIOUS", YELLOW
    else:
        verdict, v_color = "1 - CLEAN", GREEN

    print(colorize("--- Verdict ---", CYAN))
    print(colorize(verdict, v_color))
    for sev, text in flags:
        if sev == "high":
            marker, m_color = "!", RED
        elif sev == "medium":
            marker, m_color = "*", YELLOW
        else:
            marker, m_color = "i", GREEN
        print(f"  {colorize(marker, m_color)} {text}")

    return {
        "file": path.name,
        "subject": subject,
        "from": from_hdr,
        "reply_to": reply_to,
        "return_path": return_path,
        "risk_level": level,
        "verdict": verdict,
        "flags": [{"severity": s, "message": m} for s, m in flags],
        "urls_defanged": [defang(u) for u in clean_urls],
        "ips_defanged": [defang(ip) for ip in ips],
        "attachments": attachments,
    }


def main() -> None:
    global USE_COLOR
    parser = argparse.ArgumentParser(description="SOC L1 email header & artifact triage CLI (simple 1/2/3 scale)")
    parser.add_argument("eml_path", type=Path, help="Path to .eml file")
    parser.add_argument("--all-urls", action="store_true", help="Show all extracted URLs without limit")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    parser.add_argument("--vt", action="store_true", help="Query VirusTotal API v3 by SHA-256 (requires VT_API_KEY)")
    parser.add_argument("--json", type=Path, metavar="OUT.json", help="Export triage report as JSON")
    args = parser.parse_args()

    USE_COLOR = (not args.no_color) and enable_ansi_windows() and sys.stdout.isatty()
    report = analyze_eml(args.eml_path, show_all_urls=args.all_urls, use_vt=args.vt)
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
