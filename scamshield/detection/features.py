"""Lexical URL feature extraction.

All features are computed locally from the URL string. No network access
happens here, which keeps analysis fast, deterministic and safe.
"""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

# ---------------------------------------------------------------------------
# Reference lists
# ---------------------------------------------------------------------------

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "zip",
        "mov",
        "xyz",
        "top",
        "club",
        "icu",
        "live",
        "click",
        "link",
        "work",
        "gq",
        "ml",
        "ga",
        "cf",
        "tk",
        "buzz",
        "rest",
        "monster",
        "quest",
        "cyou",
        "sbs",
        "cam",
        "surf",
        "bar",
        "fit",
        "loan",
        "review",
        "country",
        "stream",
        "download",
        "racing",
        "win",
        "bid",
        "date",
        "faith",
        "party",
        "science",
        "gdn",
        "wang",
        "xin",
        "kim",
        "men",
        "trade",
        "webcam",
        "accountant",
    }
)

COMMON_TLDS: frozenset[str] = frozenset(
    {"com", "org", "net", "edu", "gov", "io", "co", "in", "uk", "de", "fr", "jp", "au", "ca", "us", "info", "biz"}
)

SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "bitly.com",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rebrand.ly",
        "shorturl.at",
        "rb.gy",
        "tiny.cc",
        "tr.im",
        "cli.gs",
        "shorte.st",
        "adf.ly",
        "bl.ink",
        "lnkd.in",
        "t.ly",
        "s.id",
        "urlz.fr",
        "v.gd",
        "qr.ae",
        "x.gd",
    }
)

FREE_HOSTING: frozenset[str] = frozenset(
    {
        "blogspot.com",
        "weebly.com",
        "wixsite.com",
        "wordpress.com",
        "000webhostapp.com",
        "netlify.app",
        "vercel.app",
        "github.io",
        "pages.dev",
        "web.app",
        "firebaseapp.com",
        "glitch.me",
        "repl.co",
        "herokuapp.com",
        "duckdns.org",
        "ngrok.io",
        "ngrok-free.app",
        "sharepoint.com",
        "sites.google.com",
        "godaddysites.com",
        "myshopify.com",
    }
)

BRANDS: tuple[str, ...] = (
    "paypal",
    "apple",
    "microsoft",
    "google",
    "amazon",
    "netflix",
    "facebook",
    "instagram",
    "whatsapp",
    "sbi",
    "hdfc",
    "icici",
    "axis",
    "kotak",
    "paytm",
    "phonepe",
    "gpay",
    "googlepay",
    "binance",
    "coinbase",
    "metamask",
    "steam",
    "dhl",
    "fedex",
    "ups",
    "usps",
    "irs",
    "hmrc",
    "aadhaar",
    "uidai",
    "epfo",
    "incometax",
    "irctc",
    "flipkart",
    "myntra",
    "swiggy",
    "zomato",
    "linkedin",
    "dropbox",
    "adobe",
    "docusign",
    "outlook",
    "office365",
    "icloud",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "hsbc",
    "barclays",
    "visa",
    "mastercard",
    "americanexpress",
    "norton",
    "mcafee",
    "geekbuddy",
)

BRAND_OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.me"),
    "apple": ("apple.com", "icloud.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "microsoftonline.com"),
    "google": ("google.com", "gmail.com", "google.co.in", "youtube.com", "googleapis.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com", "wa.me"),
    "sbi": ("onlinesbi.sbi", "sbi.co.in", "onlinesbi.com"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "kotak": ("kotak.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
    "metamask": ("metamask.io",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "ups": ("ups.com",),
    "usps": ("usps.com",),
    "linkedin": ("linkedin.com",),
    "dropbox": ("dropbox.com",),
    "adobe": ("adobe.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "outlook": ("outlook.com", "office.com"),
    "flipkart": ("flipkart.com",),
    "irctc": ("irctc.co.in", "irctc.com"),
    "incometax": ("incometax.gov.in",),
    "uidai": ("uidai.gov.in",),
    "epfo": ("epfindia.gov.in",),
}

LOGIN_WORDS = ("login", "signin", "sign-in", "logon", "auth", "secure", "account", "unlock", "verify")
PAYMENT_WORDS = ("pay", "payment", "billing", "invoice", "refund", "wallet", "checkout", "upi", "transaction")
VERIFY_WORDS = ("verify", "confirm", "validate", "update", "recover", "reset", "kyc", "otp")
SUSPICIOUS_URL_WORDS: tuple[str, ...] = (
    "login",
    "signin",
    "verify",
    "verification",
    "account",
    "update",
    "secure",
    "security",
    "banking",
    "unlock",
    "bonus",
    "reward",
    "gift",
    "free",
    "win",
    "prize",
    "claim",
    "urgent",
    "limited",
    "confirm",
    "billing",
    "refund",
    "invoice",
    "payment",
    "kyc",
    "otp",
    "wallet",
    "recover",
    "authenticate",
    "support",
    "helpdesk",
    "delivery",
    "parcel",
    "tracking",
    "customs",
    "lottery",
    "investment",
    "crypto",
    "airdrop",
    "job",
    "hiring",
    "internship",
    "salary",
    "settlement",
)
DANGEROUS_EXTENSIONS = (
    ".exe",
    ".scr",
    ".apk",
    ".bat",
    ".cmd",
    ".msi",
    ".jar",
    ".vbs",
    ".js",
    ".ps1",
    ".zip",
    ".rar",
    ".7z",
    ".html",
    ".htm",
    ".php",
    ".asp",
    ".aspx",
    ".cgi",
)

_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)


@dataclass(slots=True)
class ParsedUrl:
    raw: str
    normalized: str
    scheme: str
    host: str
    host_no_www: str
    port: int | None
    path: str
    query: str
    fragment: str
    registrable_domain: str
    tld: str
    subdomain_count: int
    userinfo: str

    @property
    def is_ip_host(self) -> bool:
        try:
            ipaddress.ip_address(self.host_no_www.strip("[]"))
            return True
        except ValueError:
            return False


@dataclass(slots=True)
class UrlFeatures:
    parsed: ParsedUrl
    values: dict[str, float] = field(default_factory=dict)

    def as_vector(self, order: list[str]) -> list[float]:
        return [self.values.get(name, 0.0) for name in order]


class UrlParseError(ValueError):
    pass


def _strip_brackets(host: str) -> str:
    return host.strip("[]")


def registrable_domain(
    host: str,
    multi_part_suffixes: tuple[str, ...] = (
        "co.in",
        "co.uk",
        "com.au",
        "co.jp",
        "com.br",
        "co.za",
        "com.sg",
        "co.nz",
        "org.uk",
        "gov.in",
        "ac.in",
        "net.in",
        "org.in",
        "com.mx",
        "com.tr",
        "co.id",
    ),
) -> str:
    host = _strip_brackets(host.lower().strip("."))
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in multi_part_suffixes and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def parse_url(raw: str) -> ParsedUrl:
    raw = (raw or "").strip()
    if not raw:
        raise UrlParseError("URL is empty")
    if len(raw) > 4096:
        raise UrlParseError("URL is too long to analyse safely")
    if any(ch.isspace() for ch in raw):
        raise UrlParseError("URL must not contain whitespace")
    candidate = raw
    if "://" not in candidate:
        if candidate.startswith("//"):
            candidate = "http:" + candidate
        else:
            candidate = "http://" + candidate
    try:
        parts = urlsplit(candidate)
    except ValueError as exc:  # malformed IPv6 etc.
        raise UrlParseError("URL could not be parsed") from exc
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https", "ftp"}:
        raise UrlParseError(f"unsupported URL scheme '{scheme}'")
    host = (parts.hostname or "").lower()
    if not host:
        raise UrlParseError("URL has no hostname")
    host_ascii = host.encode("idna", "ignore").decode("ascii") if not host.isascii() else host
    if not host_ascii or "." not in host_ascii and not _is_ip_literal(host_ascii):
        raise UrlParseError("URL hostname is not a valid public domain")
    try:
        port = parts.port
    except ValueError as exc:
        raise UrlParseError("URL has an invalid port") from exc
    host_no_www = host_ascii[4:] if host_ascii.startswith("www.") else host_ascii
    subdomain_count = max(len(host_ascii.split(".")) - 2, 0)
    if subdomain_count and registrable_domain(host_ascii).count(".") == 2:
        subdomain_count = max(len(host_ascii.split(".")) - 3, 0)
    tld = host_no_www.rsplit(".", 1)[-1] if "." in host_no_www else ""
    normalized = parts._replace(netloc=parts.netloc.lower(), scheme=scheme).geturl()
    return ParsedUrl(
        raw=raw,
        normalized=normalized,
        scheme=scheme,
        host=host_ascii,
        host_no_www=host_no_www,
        port=port,
        path=parts.path or "",
        query=parts.query or "",
        fragment=parts.fragment or "",
        registrable_domain=registrable_domain(host_ascii),
        tld=tld,
        subdomain_count=subdomain_count,
        userinfo=parts.username or "",
    )


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _brand_hits(parsed: ParsedUrl) -> list[str]:
    host = parsed.host_no_www
    labels = host.split(".")
    hits: list[str] = []
    for brand in BRANDS:
        official = BRAND_OFFICIAL_DOMAINS.get(brand, ())
        if host in official or any(host.endswith("." + d) for d in official):
            continue
        # token match inside a label ("paypal-secure", "paypal.verify-login")
        for label in labels:
            if re.search(rf"(^|[^a-z]){re.escape(brand)}([^a-z]|$)", label):
                hits.append(brand)
                break
    return sorted(set(hits))


def extract_url_features(raw: str) -> UrlFeatures:
    parsed = parse_url(raw)
    url = parsed.normalized
    host = parsed.host
    host_no_www = parsed.host_no_www
    path = parsed.path
    query = parsed.query
    labels = [label for label in host.split(".") if label]

    host_chars = len(host_no_www) or 1
    digits_host = sum(ch.isdigit() for ch in host_no_www)
    hyphens_host = host_no_www.count("-")
    values: dict[str, float] = {}

    values["url_length"] = float(len(url))
    values["host_length"] = float(len(host))
    values["path_length"] = float(len(path))
    values["query_length"] = float(len(query))
    values["num_dots_host"] = float(host_no_www.count("."))
    values["num_hyphens_host"] = float(hyphens_host)
    values["num_underscores_host"] = float(host_no_www.count("_"))
    values["num_digits_host"] = float(digits_host)
    values["subdomain_count"] = float(parsed.subdomain_count)
    values["tld_length"] = float(len(parsed.tld))
    values["path_depth"] = float(len([p for p in path.split("/") if p]))
    values["num_query_params"] = float(len(parse_qsl(query, keep_blank_values=True)))
    values["num_special_chars"] = float(sum(not ch.isalnum() for ch in url))
    values["num_digits_url"] = float(sum(ch.isdigit() for ch in url))
    values["digit_ratio_host"] = digits_host / host_chars
    values["hyphen_ratio_host"] = hyphens_host / host_chars
    values["host_entropy"] = shannon_entropy(host_no_www)
    values["longest_label_length"] = float(max((len(label) for label in labels), default=0))
    values["label_count"] = float(len(labels))
    values["num_slashes"] = float(url.count("/"))
    values["num_equals"] = float(query.count("="))
    values["num_at"] = float(url.count("@"))
    values["num_percent"] = float(url.count("%"))
    values["num_ampersand"] = float(query.count("&"))

    values["has_ip_address"] = float(parsed.is_ip_host)
    values["has_port"] = float(parsed.port is not None and parsed.port not in (80, 443))
    values["uses_https"] = float(parsed.scheme == "https")
    values["has_userinfo"] = float(bool(parsed.userinfo) or "@" in parsed.normalized.split("://")[-1].split("/")[0])
    values["has_punycode"] = float("xn--" in host)
    values["has_double_slash_path"] = float("//" in path)
    values["is_shortener"] = float(parsed.registrable_domain in SHORTENERS)
    values["is_free_hosting"] = float(any(host == d or host.endswith("." + d) for d in FREE_HOSTING))
    values["suspicious_tld"] = float(parsed.tld in SUSPICIOUS_TLDS)
    values["common_tld"] = float(parsed.tld in COMMON_TLDS)

    haystack = f"{host_no_www}{path}{query}".lower()
    values["suspicious_keyword_count"] = float(sum(1 for word in SUSPICIOUS_URL_WORDS if word in haystack))
    values["has_login_keyword"] = float(any(word in haystack for word in LOGIN_WORDS))
    values["has_payment_keyword"] = float(any(word in haystack for word in PAYMENT_WORDS))
    values["has_verify_keyword"] = float(any(word in haystack for word in VERIFY_WORDS))
    brand_hits = _brand_hits(parsed)
    values["brand_impersonation"] = float(bool(brand_hits))
    values["brand_hit_count"] = float(len(brand_hits))

    values["has_hex_encoding"] = float(bool(re.search(r"%[0-9a-f]{2}%[0-9a-f]{2}", url.lower())))
    values["dangerous_extension"] = float(any(path.lower().endswith(ext) for ext in DANGEROUS_EXTENSIONS))
    values["query_contains_url"] = float(
        any(k in {"url", "redirect", "next", "goto", "target", "continue", "dest"} for k, _ in parse_qsl(query))
    )
    values["excess_subdomains"] = float(parsed.subdomain_count >= 3)
    values["many_hyphens"] = float(hyphens_host >= 2)
    values["long_url"] = float(len(url) > 75)
    values["long_host"] = float(len(host_no_www) > 30)
    values["suspicious_tld_or_free_host"] = float(values["suspicious_tld"] or values["is_free_hosting"])
    values["nonstandard_port"] = float(parsed.port is not None and parsed.port not in (80, 443))

    return UrlFeatures(parsed=parsed, values=values)


# Stable order used when vectorising for the ML model.
FEATURE_ORDER: list[str] = list(extract_url_features("https://www.example.com/").values.keys())


def feature_matrix(urls: list[str]) -> list[list[float]]:
    rows: list[list[float]] = []
    for url in urls:
        rows.append(extract_url_features(url).as_vector(FEATURE_ORDER))
    return rows
