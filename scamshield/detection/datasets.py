"""Synthetic, reproducible training data generators.

The datasets are built from realistic URL/ message *templates* with slot
filling, so the model learns generalisable lexical patterns rather than
memorising a fixed list.  A small amount of label noise is injected to keep
reported metrics honest, and each generator is seeded.

⚠ These are demonstration datasets for a hackathon build. For production,
replace them with independently collected, labelled data and re-evaluate.
"""

from __future__ import annotations

import random
import string
from pathlib import Path

SUSPICIOUS_TLDS = [
    "xyz",
    "top",
    "club",
    "icu",
    "live",
    "click",
    "link",
    "work",
    "buzz",
    "shop",
    "site",
    "online",
    "store",
    "monster",
    "cf",
    "tk",
    "ml",
    "gq",
]
BAIT_WORDS = [
    "secure",
    "verify",
    "login",
    "account",
    "update",
    "support",
    "helpdesk",
    "billing",
    "payment",
    "refund",
    "reward",
    "gift",
    "bonus",
    "claim",
    "urgent",
    "alert",
    "delivery",
    "parcel",
    "tracking",
    "customs",
    "kyc",
    "otp",
    "unlock",
    "recover",
    "job",
    "hiring",
    "internship",
    "salary",
    "crypto",
    "airdrop",
    "investment",
    "lottery",
    "winner",
]
FREE_HOSTS = [
    "000webhostapp.com",
    "weebly.com",
    "wixsite.com",
    "blogspot.com",
    "netlify.app",
    "vercel.app",
    "glitch.me",
    "duckdns.org",
    "github.io",
    "web.app",
]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rb.gy", "shorturl.at", "tiny.cc"]

BENIGN_DOMAINS = [
    "google.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "amazon.in",
    "github.com",
    "wikipedia.org",
    "stackoverflow.com",
    "linkedin.com",
    "netflix.com",
    "spotify.com",
    "nytimes.com",
    "bbc.co.uk",
    "theguardian.com",
    "reuters.com",
    "python.org",
    "djangoproject.com",
    "fastapi.tiangolo.com",
    "streamlit.io",
    "scikit-learn.org",
    "numpy.org",
    "pandas.pydata.org",
    "postgresql.org",
    "docker.com",
    "cloudflare.com",
    "mozilla.org",
    "wordpress.org",
    "medium.com",
    "reddit.com",
    "quora.com",
    "flipkart.com",
    "myntra.com",
    "swiggy.com",
    "zomato.com",
    "irctc.co.in",
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "paytm.com",
    "phonepe.com",
    "uidai.gov.in",
    "incometax.gov.in",
    "epfindia.gov.in",
    "gov.uk",
    "usa.gov",
    "nasa.gov",
    "who.int",
    "un.org",
    "coursera.org",
    "khanacademy.org",
    "mit.edu",
    "stanford.edu",
    "iitb.ac.in",
    "duckduckgo.com",
    "openai.com",
    "dropbox.com",
    "notion.so",
    "slack.com",
    "zoom.us",
    "adobe.com",
    "salesforce.com",
    "oracle.com",
    "ibm.com",
    "intel.com",
    "nvidia.com",
]

BENIGN_PATHS = [
    "",
    "/",
    "/about",
    "/about-us",
    "/contact",
    "/products",
    "/products/12345",
    "/search?q=best+laptop",
    "/search?q=python+tutorial",
    "/blog/2026/security-tips",
    "/blog/how-to-avoid-phishing",
    "/news/technology",
    "/pricing",
    "/docs/getting-started",
    "/en-us/windows/get-started",
    "/account/settings",
    "/account/orders",
    "/login",
    "/signin",
    "/help/support",
    "/support/faq",
    "/careers",
    "/careers/jobs/123",
    "/privacy-policy",
    "/terms",
    "/download",
    "/api/v1/status",
    "/watch?v=abc123",
    "/u/0/?tab=rm",
    "/gp/help/customer/display.html",
    "/en-in/contact-us",
    "/static/js/main.abc123.js",
    "/images/logo.png",
    "/feed.xml",
    "/sitemap.xml",
]

MALICIOUS_BRANDS = [
    "paypal",
    "amazon",
    "apple",
    "microsoft",
    "netflix",
    "sbi",
    "hdfc",
    "icici",
    "paytm",
    "phonepe",
    "flipkart",
    "instagram",
    "whatsapp",
    "dhl",
    "fedex",
    "usps",
    "irctc",
    "uidai",
    "binance",
    "coinbase",
    "steam",
    "linkedin",
    "dropbox",
    "adobe",
    "netflix",
]

MALICIOUS_PATHS = [
    "/login",
    "/signin",
    "/verify",
    "/account/verify",
    "/secure/login",
    "/update/billing",
    "/payment/confirm",
    "/wp-admin/login",
    "/kyc/verify",
    "/unlock-account",
    "/claim",
    "/reward",
    "/gift/claim",
    "/otp/verify",
    "/invoice",
    "/refund",
    "/tracking/parcel",
    "/customs/payment",
    "/customer/verify",
    "/auth/login.php",
    "/secure/account/update/index.php",
    "/api/verify",
    "/webscr?cmd=_login-run",
]

LOOKALIKES = ["paypa1", "arnazon", "micros0ft", "app1e", "netf1ix", "sb1", "g00gle", "faceb00k", "amaz0n", "1inkedin"]

TEXT_BRANDS = [
    "PayPal",
    "Amazon",
    "Apple",
    "Microsoft",
    "Netflix",
    "SBI",
    "HDFC Bank",
    "ICICI Bank",
    "Paytm",
    "PhonePe",
    "Flipkart",
    "DHL",
    "FedEx",
    "USPS",
    "IRCTC",
    "UIDAI",
    "Binance",
    "LinkedIn",
    "Amazon India",
]


def _random_token(rng: random.Random, n: int = 8) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(rng.choice(alphabet) for _ in range(n))


def _random_ip(rng: random.Random) -> str:
    return ".".join(str(rng.randint(1, 254)) for _ in range(4))


def _malicious_url(rng: random.Random) -> str:
    style = rng.randrange(12)
    tld = rng.choice(SUSPICIOUS_TLDS)
    brand = rng.choice(MALICIOUS_BRANDS)
    bait = rng.choice(BAIT_WORDS)
    path = rng.choice(MALICIOUS_PATHS)
    scheme = rng.choice(["http", "https", "https", "https"])

    if style == 0:
        host = f"{brand}-{bait}.{tld}"
    elif style == 1:
        host = f"{brand}.{bait}-{rng.choice(BAIT_WORDS)}.{tld}"
    elif style == 2:
        host = f"{brand}-{bait}-{rng.randint(10, 999)}.{tld}"
    elif style == 3:
        host = rng.choice(LOOKALIKES) + f".{tld}"
    elif style == 4:
        return f"http://{_random_ip(rng)}{path}"
    elif style == 5:
        host = f"{_random_token(rng)}.{rng.choice(FREE_HOSTS)}"
    elif style == 6:
        host = f"{rng.choice(BLIND_DOMAINS)}.{rng.choice(SUSPICIOUS_TLDS)}"
    elif style == 7:
        host = f"{brand}.{rng.choice(LONG_SUPPLY)}"
    elif style == 8:
        return f"{scheme}://{rng.choice(SHORTENERS)}/{_random_token(rng, 7)}"
    elif style == 9:
        host = f"{bait}-{brand}-online.{rng.choice(['com', 'net', 'org'])}"
    elif style == 10:
        return f"{scheme}://{brand}.com@{_random_token(rng, 6)}.{tld}{path}"
    else:
        host = f"www.{brand}-{bait}.{tld}"
    return f"{scheme}://{host}{path}"


BLIND_DOMAINS = [
    "secure-login",
    "account-verify",
    "verify-account",
    "auth-portal",
    "login-secure",
    "banking-alert",
    "payment-update",
    "support-desk",
    "service-portal",
    "customer-center",
]
LONG_SUPPLY = [
    "secure-login-verify.xyz",
    "account-update-portal.top",
    "customer-verification-centre.club",
    "billing-support-desk.online",
]


def _benign_url(rng: random.Random) -> str:
    domain = rng.choice(BENIGN_DOMAINS)
    path = rng.choice(BENIGN_PATHS)
    scheme = "https" if rng.random() < 0.96 else "http"
    prefix = "www." if rng.random() < 0.45 and not domain.startswith("www.") else ""
    trailing = f"?id={rng.randint(100, 99999)}" if rng.random() < 0.12 and "?" not in path else ""
    return f"{scheme}://{prefix}{domain}{path}{trailing}"


def generate_url_dataset(n: int = 6000, seed: int = 42, noise: float = 0.02) -> list[tuple[str, int]]:
    rng = random.Random(seed)
    rows: list[tuple[str, int]] = []
    half = n // 2
    for _ in range(half):
        rows.append((_benign_url(rng), 0))
    for _ in range(n - half):
        rows.append((_malicious_url(rng), 1))

    # hard negatives: legitimate pages containing "security", "login", "verify"
    hard_negatives = [
        "https://www.microsoft.com/en-us/security/business",
        "https://accounts.google.com/signin/v2/identifier",
        "https://www.paypal.com/in/signin",
        "https://www.amazon.in/gp/help/customer/display.html?nodeId=GDFU3JS5AL6SYHRD",
        "https://www.icicibank.com/personal-banking/insta-banking",
        "https://uidai.gov.in/my-aadhaar/verify-aadhaar.html",
        "https://www.irctc.co.in/nget/train-search",
        "https://github.com/settings/security",
        "https://www.netflix.com/youraccount",
        "https://www.sbi.co.in/web/personal-banking/online-banking",
    ]
    for _ in range(n // 20):
        rows.append((rng.choice(hard_negatives), 0))

    # hard positives: clean-looking but fraudulent
    hard_positives = [
        "https://paypa1.com/login",
        "https://arnazon.in/order/track",
        "https://micros0ft-support.com/verify",
        "https://app1e-id-verify.net/unlock",
        "https://secure-paypal.billing-center.top/login",
        "https://amazon-invoice.helpdesk-portal.xyz/pay",
    ]
    for _ in range(n // 20):
        rows.append((rng.choice(hard_positives), 1))

    rng.shuffle(rows)
    noisy: list[tuple[str, int]] = []
    for url, label in rows:
        if rng.random() < noise:
            label = 1 - label
        noisy.append((url, label))
    return noisy


# ---------------------------------------------------------------------------
# Message datasets
# ---------------------------------------------------------------------------

BENIGN_SMS = [
    "Your OTP for {brand} login is {otp}. Do not share this code with anyone. Valid for 10 minutes.",
    "Your {brand} account was debited by Rs.{amount} on {date}. If this was not you, call the number on the back of your card.",
    "Your order {order} from {shop} has been shipped and will arrive on {date}. Track it in the {shop} app.",
    "Reminder: your appointment with Dr. {name} is on {date} at {time}.",
    "Hi {name}, are we still meeting for lunch at {time}? Let me know.",
    "Your monthly electricity bill of Rs.{amount} is due on {date}. Pay via the official {brand} app.",
    "Congratulations {name}, your KYC has been successfully verified. No further action is needed.",
    "Your parcel from {shop} is out for delivery today between {time} and {time}.",
    "Your {brand} statement for {month} is now available in the app.",
    "{name}, your train {order} is confirmed for {date}. Happy journey!",
    "Your cab will arrive in 5 minutes. Driver: {name}, vehicle number ending {otp}.",
    "Your feedback helps us improve. Rate your recent visit to {shop} in the app.",
    "Your subscription renewal of Rs.{amount} for {brand} succeeded on {date}.",
    "This is a reminder that your library book is due on {date}.",
    "Hi {name}, the meeting has moved to {time}. See you on the call.",
    "Your package could not be delivered because the address was incomplete. Update it in the {shop} app.",
    "Your {brand} credit card bill of Rs.{amount} is due on {date}. Pay through net banking or the app.",
    "Thank you for your payment. Receipt number {order} is available in the app.",
    "Your interview with {company} is scheduled for {date} at {time}. The recruiter will call from a verified number.",
    "Your Aadhaar update request {order} has been submitted. Check status on the UIDAI website.",
]
BENIGN_EMAILS = [
    "Subject: Your {shop} order has been delivered\n\nHello {name},\n\nYour order {order} was delivered on {date}. If you did not receive it, open the {shop} app and use Help > Orders.\n\nThanks,\n{shop} Team",
    "Subject: Monthly account statement\n\nHi {name},\n\nYour statement for {month} is attached in your secure account area. Log in to {brand} by typing the address yourself.\n\n{brand} Support",
    "Subject: Interview confirmation\n\nDear {name},\n\nThis confirms your interview for the {role} role on {date} at {time}. Join details are in your candidate dashboard.\n\nRegards,\n{company} Talent Team",
    "Subject: Newsletter - five ways to spot phishing\n\nHi {name},\n\nThis month we look at link previews, domain checks and why urgency is a red flag. Read online.\n\n— The {company} security team",
    "Subject: Password changed successfully\n\nHello {name},\n\nYour password was changed on {date}. If this was you, no action is needed. Otherwise open the app and contact support.\n\n{brand}",
    "Subject: Your invoice from {company}\n\nHi {name},\n\nInvoice {order} for Rs.{amount} is available in the billing section of your account.\n\nThanks",
]
MALICIOUS_SMS = [
    "URGENT: Your {brand} account will be suspended in 24 hours. Verify your KYC now: {link}",
    "Dear customer, your {brand} card is blocked. Confirm your details at {link} to reactivate.",
    "Congratulations! You have won a cash prize of Rs.{amount}. Claim your reward: {link}",
    "Your parcel is held at customs. Pay the customs fee of Rs.{amount} here: {link}",
    "You have an unclaimed refund of Rs.{amount}. Submit your bank details at {link}",
    "Final notice: your electricity connection will be disconnected today. Pay immediately at {link}",
    "Hi, I am from {brand} HR. You are shortlisted for a work from home job earning Rs.{amount} per day. Pay the registration fee and send your resume on WhatsApp.",
    "Your {brand} reward points expire today. Redeem them at {link}",
    "We detected unauthorized access to your account. Verify your identity within 1 hour: {link}",
    "Your {brand} account has been locked. Share the OTP sent to your phone with our support agent to unlock it.",
    "Income tax refund of Rs.{amount} is pending. Update your bank account here: {link}",
    "Dear user, your SIM will be deactivated in 2 hours. Complete verification at {link}",
    "Congratulations, you are selected for a part time job. Earn Rs.{amount} daily, no experience needed. Contact us on WhatsApp.",
    "Your {shop} order payment failed. Update your card details: {link}",
    "This is your bank security team. Do not tell anyone about this call. Stay on the line and confirm your PIN.",
    "Investment opportunity: guaranteed returns of 30% per month. Double your money with our trading group on Telegram.",
    "Your Aadhaar KYC is pending. Complete it now or your account will be frozen: {link}",
    "Amazon security alert: unusual login detected. Confirm your password at {link}",
    "You have been selected as a lucky winner. Send Rs.{amount} processing fee to receive your prize.",
    "Dear customer, your loan of Rs.{amount} is approved. Pay the processing fee via UPI to release the funds.",
    "Your child's school fee is overdue. Pay now to avoid a fine: {link}",
    "Verify your WhatsApp account or it will be deactivated: {link}",
    "URGENT: Your Netflix payment was declined. Update billing immediately: {link}",
    "Click here to claim your free iPhone 16: {link}",
    "Your bank KYC expires today. Send your Aadhaar number and OTP to this number to update it.",
]
MALICIOUS_EMAILS = [
    "Subject: URGENT: Your account will be suspended\n\nDear Customer,\n\nWe detected unusual activity. You must verify your account within 24 hours or it will be permanently blocked.\n\nClick here: {link}\n\n{brand} Security Team",
    "Subject: Invoice {order} overdue - immediate payment required\n\nHello,\n\nInvoice {order} for Rs.{amount} is overdue. Pay now using the link below to avoid legal action.\n\n{link}",
    "Subject: Congratulations! You have been selected\n\nDear Winner,\n\nYou have won Rs.{amount} in the international lottery. To claim your prize, send your bank details and a processing fee of Rs.{amount2}.\n\nClaims Department",
    "Subject: Job offer - work from home\n\nDear {name},\n\nWe reviewed your profile and selected you for a data entry role. Earn Rs.{amount} per day from home. Pay the refundable registration fee to begin.\n\nHR Team",
    "Subject: Microsoft account security alert\n\nYour account has unusual sign-in activity. Confirm your identity at {link} within 24 hours.\n\nMicrosoft Support",
    "Subject: Your parcel is waiting\n\nDear customer,\n\nYour package is held at our facility due to unpaid customs duty of Rs.{amount}. Pay here: {link}\n\nDHL Customer Service",
    "Subject: Your PayPal account is limited\n\nWe noticed suspicious transactions. To restore access, log in and confirm your card details: {link}",
    "Subject: Tax refund pending\n\nDear taxpayer,\n\nYou are eligible for a refund of Rs.{amount}. Submit your bank account and PAN details at {link}.",
    "Subject: Final warning - payment failed\n\nYour subscription payment failed. Update your payment method immediately or your service will be terminated: {link}",
    "Subject: Investment opportunity - guaranteed 30% monthly\n\nDear investor,\n\nJoin our private trading group for guaranteed returns. Deposit funds via USDT to start doubling your money.\n\nAccount Manager",
    "Subject: Document shared with you\n\nYou have a secure document waiting. Sign in with your email password to view it: {link}",
    "Subject: Your account has been compromised\n\nFor your security we locked your account. Reply with your password and OTP to verify your identity.",
]

SHOPS = ["Amazon", "Flipkart", "Myntra", "Swiggy", "Zomato", "BigBasket"]
COMPANIES = ["Infosys", "TCS", "Wipro", "Accenture", "Deloitte", "HCL"]
MONTHS = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
]
NAMES = ["Ananya", "Rahul", "Priya", "Vikram", "Meera", "Arjun", "Sneha", "Karan", "Divya", "Rohit"]
ROLES = ["Software Engineer", "Data Analyst", "Support Associate", "Marketing Intern", "QA Engineer"]


def _fill(rng: random.Random, template: str, malicious: bool) -> str:
    link_hosts = [
        "bit.ly",
        "tinyurl.com",
        "cutt.ly",
        "secure-verify.top",
        "account-login.xyz",
        "pay-now.club",
        "refund-portal.site",
    ]
    values = {
        "brand": rng.choice(TEXT_BRANDS),
        "shop": rng.choice(SHOPS),
        "company": rng.choice(COMPANIES),
        "name": rng.choice(NAMES),
        "role": rng.choice(ROLES),
        "otp": str(rng.randint(100000, 999999)),
        "amount": str(rng.randint(199, 49999)),
        "amount2": str(rng.randint(199, 4999)),
        "order": f"{rng.choice(string.ascii_uppercase)}{rng.randint(100000, 999999)}",
        "date": f"{rng.randint(1, 28)} {rng.choice(MONTHS)}",
        "time": f"{rng.randint(1, 12)}:{rng.choice(['00', '15', '30', '45'])} {'AM' if rng.random() < 0.5 else 'PM'}",
        "month": rng.choice(MONTHS),
        "link": f"http://{rng.choice(link_hosts)}/{_random_token(rng, 7)}" if malicious else "https://www.example.com",
    }
    return template.format(**values)


def generate_message_dataset(n: int = 5000, seed: int = 7, noise: float = 0.015) -> list[tuple[str, int, str]]:
    rng = random.Random(seed)
    rows: list[tuple[str, int, str]] = []
    half = n // 2
    for _ in range(half):
        kind = "email" if rng.random() < 0.35 else "sms"
        template = rng.choice(BENIGN_EMAILS if kind == "email" else BENIGN_SMS)
        text = _fill(rng, template, malicious=False)
        if rng.random() < 0.15:
            text += " " + rng.choice(["Thanks.", "Have a good day.", "Please ignore if already done.", ""])
        rows.append((text, 0, kind))
    for _ in range(n - half):
        kind = "email" if rng.random() < 0.35 else "sms"
        template = rng.choice(MALICIOUS_EMAILS if kind == "email" else MALICIOUS_SMS)
        rows.append((_fill(rng, template, malicious=True), 1, kind))

    rng.shuffle(rows)
    noisy: list[tuple[str, int, str]] = []
    for text, label, kind in rows:
        if rng.random() < noise:
            label = 1 - label
        noisy.append((text, label, kind))
    return noisy


def write_datasets(out_dir: Path, url_rows: int = 6000, msg_rows: int = 5000, seed: int | None = 42) -> dict[str, Path]:
    import csv

    out_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}

    url_path = out_dir / "urls.csv"
    with url_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["url", "label"])
        writer.writerows(generate_url_dataset(url_rows, seed=seed or 42))
    paths["urls"] = url_path

    msg_path = out_dir / "messages.csv"
    with msg_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["text", "label", "kind"])
        writer.writerows(generate_message_dataset(msg_rows, seed=seed or 7))
    paths["messages"] = msg_path
    return paths


if __name__ == "__main__":  # pragma: no cover
    from ..config import settings

    created = write_datasets(settings.data_dir)
    for name, path in created.items():
        print(f"{name}: {path}")
