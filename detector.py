"""Rule-based phishing email detector that explains every flag.

Usage: python detector.py email.eml
"""
import ipaddress
import re
import sys
from email import message_from_bytes, policy
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

# Brand name -> domains it really uses (extend as needed)
BRANDS = {
    "paypal": {"paypal.com", "paypal.co.uk"},
    "microsoft": {"microsoft.com", "microsoftonline.com"},
    "amazon": {"amazon.com", "amazon.co.uk"},
    "apple": {"apple.com"},
    "hmrc": {"hmrc.gov.uk"},
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd"}
RISKY_EXTENSIONS = (".exe", ".scr", ".js", ".vbs", ".bat", ".iso", ".html", ".htm", ".docm", ".xlsm", ".zip")
PHRASES = {
    "Pressures you to act quickly": (15, r"\b(urgent|immediately|within 24 hours|suspended|final warning)\b"),
    "Asks for login or payment details": (20, r"\b(verify your (account|identity)|confirm your password|update your (payment|billing))\b"),
    "Generic greeting instead of your name": (5, r"\bdear (customer|user|member|sir|madam)\b"),
}


class LinkParser(HTMLParser):
    """Collects (href, visible text) pairs and all visible text."""

    def __init__(self):
        super().__init__()
        self.links, self.text = [], []
        self._href, self._label = None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._label = dict(attrs).get("href") or "", []

    def handle_data(self, data):
        self.text.append(data)
        if self._href is not None:
            self._label.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._label).strip()))
            self._href = None


def domain_of(url):
    if "://" not in url:
        url = "http://" + url
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def belongs_to(domain, allowed):
    return any(domain == d or domain.endswith("." + d) for d in allowed)


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def check_headers(msg):
    findings = []
    name, address = parseaddr(str(msg.get("From", "")))
    sender = address.rpartition("@")[2].lower()

    for brand, domains in BRANDS.items():
        if brand in name.lower() and not belongs_to(sender, domains):
            findings.append((30, "Sender impersonation", f"Name says '{name}' but the address is at '{sender}'."))

    reply = parseaddr(str(msg.get("Reply-To", "")))[1].rpartition("@")[2].lower()
    if reply and reply != sender:
        findings.append((15, "Reply-To mismatch", f"Replies go to '{reply}', not '{sender}'."))

    auth = " ".join(str(h) for h in msg.get_all("Authentication-Results", [])).lower()
    for check in ("spf", "dkim", "dmarc"):
        if re.search(rf"\b{check}=(fail|softfail)\b", auth):
            findings.append((20, f"{check.upper()} failed", "The sending server could not be verified by this check."))
    return findings


def check_links(links):
    findings = []
    for href, label in links:
        host = domain_of(href)
        if not host or href.startswith(("mailto:", "tel:", "#")):
            continue
        shown = re.search(r"\b(?:[\w-]+\.)+[a-z]{2,}\b", label.lower())
        if shown and "@" not in label and not belongs_to(host, {shown.group().removeprefix("www.")}):
            findings.append((30, "Disguised link", f"Text shows '{shown.group()}' but it opens '{host}'."))
        if is_ip(host):
            findings.append((25, "IP address link", f"Goes to a raw IP ({host}) instead of a domain."))
        if "xn--" in host:
            findings.append((25, "Lookalike characters", f"'{host}' uses encoded non-English characters."))
        if host in SHORTENERS:
            findings.append((10, "Shortened link", f"'{host}' hides the real destination."))
        for brand, domains in BRANDS.items():
            if brand in host.replace("1", "l").replace("0", "o") and not belongs_to(host, domains):
                findings.append((25, "Lookalike domain", f"'{host}' imitates {brand} but isn't one of its domains."))
    return findings


def analyse(raw: bytes):
    msg = message_from_bytes(raw, policy=policy.default)
    parser, plain = LinkParser(), []
    findings = check_headers(msg)

    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if filename:
            if filename.lower().endswith(RISKY_EXTENSIONS):
                findings.append((25, "Risky attachment", f"'{filename}' is a file type often used to deliver malware."))
            continue
        if part.get_content_type() == "text/html":
            parser.feed(part.get_content())
        elif part.get_content_type() == "text/plain":
            plain.append(part.get_content())

    text_links = [(u, "") for u in re.findall(r"https?://[^\s<>\"')]+", " ".join(plain))]
    findings += check_links(parser.links + text_links)

    body = " ".join([str(msg.get("Subject", ""))] + plain + parser.text).lower()
    body = " ".join(body.split())
    for title, (points, pattern) in PHRASES.items():
        match = re.search(pattern, body)
        if match:
            findings.append((points, title, f"Found the phrase '{match.group()}'."))

    findings = sorted(set(findings), reverse=True)
    score = min(100, sum(points for points, _, _ in findings))
    verdict = "LIKELY PHISHING" if score >= 60 else "SUSPICIOUS" if score >= 30 else "NO STRONG SIGNS"
    return score, verdict, findings


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python detector.py email.eml")
    with open(sys.argv[1], "rb") as f:
        score, verdict, findings = analyse(f.read())
    print(f"{verdict} (risk score {score}/100)\n")
    for points, title, reason in findings:
        print(f"  +{points:<3} {title}: {reason}")


if __name__ == "__main__":
    main()
