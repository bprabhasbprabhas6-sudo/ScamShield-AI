"""Text (SMS / email) signal extraction and suspicious phrase detection."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Phrase rule catalogue
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PhraseRule:
    code: str
    category: str
    label: str
    severity: str
    explanation: str
    patterns: tuple[str, ...]
    weight: float


PHRASE_RULES: tuple[PhraseRule, ...] = (
    PhraseRule(
        code="txt_urgency",
        category="urgency",
        label="Urgency pressure",
        severity="medium",
        explanation="Scammers create artificial deadlines so you act before you think or verify.",
        patterns=(
            r"\bact (now|fast|immediately)\b",
            r"\burgent(ly)?\b",
            r"\bimmediately\b",
            r"\bwithin \d+ (hours?|minutes?|days?)\b",
            r"\bexpires? (today|soon|in)\b",
            r"\blast (warning|chance|notice)\b",
            r"\bfinal (notice|reminder)\b",
            r"\btoday only\b",
            r"\blimited time\b",
            r"\bdon'?t delay\b",
            r"\bhurry\b",
            r"\bimmediate action\b",
            r"\btime is running out\b",
            r"\bnow or never\b",
        ),
        weight=8.0,
    ),
    PhraseRule(
        code="txt_threat",
        category="threat",
        label="Threatening language",
        severity="high",
        explanation="Threats of account closure, fines or legal action are designed to frighten you into complying.",
        patterns=(
            r"\baccount (will be|has been|is) (suspended|blocked|closed|deactivated|frozen|terminated)\b",
            r"\bsuspend(ed)? your account\b",
            r"\blegal action\b",
            r"\bpolice (case|complaint)\b",
            r"\barrest(ed)?\b",
            r"\bpenalt(y|ies)\b",
            r"\bfine of\b",
            r"\bterminate\b",
            r"\bdeactivat(e|ed|ion)\b",
            r"\bunauthori[sz]ed (access|activity|transaction)\b",
            r"\bpermanently (blocked|disabled)\b",
            r"\bcourt (notice|summons)\b",
            r"\bwill be blocked\b",
            r"\baccount closure\b",
            r"\bavoid (suspension|termination)\b",
        ),
        weight=11.0,
    ),
    PhraseRule(
        code="txt_credentials",
        category="credential_theft",
        label="Credential / identity request",
        severity="critical",
        explanation="Legitimate organisations never ask for passwords, PINs, OTPs or full card details by message.",
        patterns=(
            r"\b(verify|confirm|update|validate) your (account|identity|details|information|kyc|profile)\b",
            r"\bkyc (update|verification|pending)\b",
            r"\b(verify|complete|update|finish)\s+(your\s+)?kyc\b",
            r"\benter your (password|pin|otp|card)\b",
            r"\bshare (the )?(otp|pin|password|code)\b",
            r"\bone[- ]time (password|code|pin)\b",
            r"\b(send|give|provide|tell|confirm) (us |me |the )?(otp|one[- ]time (password|code)|verification code)\b",
            r"\botp\b[^.\n]{0,25}\b(to|with) (our|the) (support|agent|team|representative|executive)\b",
            r"\bcvv\b",
            r"\bcard (number|details)\b",
            r"\bnet ?banking (id|password)\b",
            r"\bpin (code|number)\b",
            r"\bsecurity code\b",
            r"\bdate of birth\b",
            r"\baadhaar (number|otp)\b",
            r"\bpan (card )?number\b",
            r"\bssn\b",
            r"\blogin (details|credentials)\b",
            r"\bsign in to (verify|confirm|unlock)\b",
            r"\bre-?authenticate\b",
            r"\bunlock your (account|card)\b",
        ),
        weight=14.0,
    ),
    PhraseRule(
        code="txt_payment",
        category="payment_fraud",
        label="Payment or money request",
        severity="high",
        explanation="Requests to pay by gift card, UPI, crypto or wire transfer are hard to reverse and heavily used in fraud.",
        patterns=(
            r"\bsend (money|cash|funds|payment)\b",
            r"\bwire transfer\b",
            r"\bgift card\b",
            r"\bbitcoin\b",
            r"\bcrypto(currency)?\b",
            r"\busdt\b",
            r"\bupi\b",
            r"\bcash ?app\b",
            r"\bpaypal (me|transfer)\b",
            r"\bpay (now|immediately|the fee)\b",
            r"\bprocessing fee\b",
            r"\bregistration fee\b",
            r"\bsecurity deposit\b",
            r"\bshipping fee\b",
            r"\bcustoms (duty|fee|charge)\b",
            r"\brelease (the )?package\b",
            r"\bbank transfer\b",
            r"\bprepaid card\b",
            r"\bwestern union\b",
            r"\bmoneygram\b",
            r"\bgoogle play (card|code)\b",
            r"\bamazon gift\b",
            r"\bsteam card\b",
        ),
        weight=12.0,
    ),
    PhraseRule(
        code="txt_prize",
        category="reward_scam",
        label="Prize or reward claim",
        severity="high",
        explanation="Unsolicited prize, lottery or cashback claims are classic bait used to collect fees and personal data.",
        patterns=(
            r"\byou (have |'ve )?won\b",
            r"\bcongratulations\b",
            r"\blottery\b",
            r"\bjackpot\b",
            r"\bclaim your (prize|reward|gift|bonus)\b",
            r"\bfree gift\b",
            r"\bcashback reward\b",
            r"\bselected (as a )?winner\b",
            r"\blucky (winner|draw)\b",
            r"\bprize money\b",
            r"\breward points? expir(e|ing)\b",
            r"\bcash prize\b",
            r"\bscratch card\b",
            r"\bunclaimed (funds|money|prize)\b",
        ),
        weight=11.0,
    ),
    PhraseRule(
        code="txt_job_scam",
        category="job_scam",
        label="Suspicious job or internship offer",
        severity="high",
        explanation="Fake recruiters ask for fees, bank details or unpaid 'training' tasks before any employment contract.",
        patterns=(
            r"\bwork from home\b",
            r"\bearn (up to )?(rs\.?|inr|\$|₹)?\s?\d+[\d,]*\s*(per|/)\s*(day|hour|week)\b",
            r"\bno (experience|interview) (required|needed)\b",
            r"\bpart[- ]time (job|work)\b",
            r"\bsend (your )?resume (on|via) whatsapp\b",
            r"\bregistration fee\b",
            r"\bjoining fee\b",
            r"\btraining fee\b",
            r"\bdata entry job\b",
            r"\bamazon (hiring|recruitment)\b",
            r"\binterview (fee|payment)\b",
            r"\btyping job\b",
            r"\bearn daily\b",
            r"\bguaranteed (job|placement)\b",
            r"\binternship (offer|selection)\b",
            r"\bhr (team|department) (selected|shortlisted)\b",
        ),
        weight=12.0,
    ),
    PhraseRule(
        code="txt_impersonation",
        category="impersonation",
        label="Brand or authority impersonation",
        severity="high",
        explanation="Messages that claim to be from a bank, government body or big tech company are frequently spoofed.",
        patterns=(
            r"\bthis is (your )?(bank|sbi|hdfc|icici|paypal|amazon|microsoft|apple|netflix)\b",
            r"\b(microsoft|apple|google|amazon|paypal|netflix) (support|security|team)\b",
            r"\bincome tax (department|notice|refund)\b",
            r"\bcustoms (officer|department)\b",
            r"\bcourier (company|service)\b",
            r"\bgovernment (scheme|subsidy)\b",
            r"\bpm ?kisan\b",
            r"\buidai\b",
            r"\bepfo\b",
            r"\birs\b",
            r"\bhmrc\b",
            r"\byour (bank|account) (team|security)\b",
            r"\bvisa (security|fraud) (team|department)\b",
            r"\bdelivery (failed|attempt)\b",
            r"\bparcel is (held|waiting)\b",
        ),
        weight=10.0,
    ),
    PhraseRule(
        code="txt_link",
        category="suspicious_link",
        label="Push to click a link",
        severity="medium",
        explanation="Unexpected links are how phishing pages collect credentials and install malware.",
        patterns=(
            r"\bclick (here|this link|below|the link)\b",
            r"\bfollow this link\b",
            r"\bverify (here|at|via)\b",
            r"\bhttps?://\S+",
            r"\bwww\.\S+",
            r"\bbit\.ly\b",
            r"\btinyurl\b",
            r"\bcutt\.ly\b",
            r"\bopen the (link|attachment)\b",
            r"\bscan (this )?qr\b",
            r"\bdownload the app\b",
        ),
        weight=7.0,
    ),
    PhraseRule(
        code="txt_investment",
        category="investment_scam",
        label="Investment or crypto promise",
        severity="high",
        explanation="Guaranteed high returns and 'double your money' schemes are hallmarks of investment fraud.",
        patterns=(
            r"\bguaranteed (returns?|profit)\b",
            r"\bdouble your (money|investment)\b",
            r"\brisk[- ]free investment\b",
            r"\bhigh (returns?|profit)\b",
            r"\bcrypto airdrop\b",
            r"\btrading (signal|group|bot)\b",
            r"\bprofit (per|/)\s?day\b",
            r"\binvest (now|today)\b",
            r"\bforex (signal|scheme)\b",
            r"\bponzi\b",
            r"\bmlm\b",
            r"\bquick money\b",
        ),
        weight=12.0,
    ),
    PhraseRule(
        code="txt_callback",
        category="callback_fraud",
        label="Callback or off-platform contact",
        severity="low",
        explanation="Pushing you onto WhatsApp, Telegram or a phone call avoids platform safety checks and records.",
        patterns=(
            r"\bcall (this|us at) (number|\+?\d)\b",
            r"\bwhats\s?app (me|us|now)\b",
            r"\btelegram\b",
            r"\bdm (me|us)\b",
            r"\breply (stop|1|yes)\b",
            r"\bcontact (us )?(on|via) (whatsapp|telegram)\b",
            r"\bjoin (our )?group\b",
        ),
        weight=5.0,
    ),
    PhraseRule(
        code="txt_secrecy",
        category="social_engineering",
        label="Secrecy or isolation request",
        severity="high",
        explanation="Asking you to keep a transaction secret or not to tell family/bank staff is a strong coercion signal.",
        patterns=(
            r"\bdo not (tell|inform|share with) (anyone|family|bank)\b",
            r"\bkeep (this|it) (confidential|secret)\b",
            r"\bbetween (us|you and me)\b",
            r"\bdon'?t hang up\b",
            r"\bstay on the (line|phone)\b",
            r"\bdo not discuss\b",
            r"\bthis is (a )?secret\b",
        ),
        weight=13.0,
    ),
    PhraseRule(
        code="txt_refund_scam",
        category="refund_scam",
        label="Refund or overpayment story",
        severity="high",
        explanation="Fake refunds often ask you to 'return' an overpayment, leaving you out of pocket.",
        patterns=(
            r"\brefund (of|is) (rs\.?|inr|₹|\$)?\s?\d+",
            r"\boverpaid\b",
            r"\bexcess (amount|payment)\b",
            r"\breturn the (amount|money|difference)\b",
            r"\brefund (processed|approved|failed)\b",
            r"\bdouble (refund|credit)\b",
        ),
        weight=11.0,
    ),
)

_COMPILED: tuple[tuple[PhraseRule, re.Pattern[str]], ...] = tuple(
    (rule, re.compile("|".join(rule.patterns), re.IGNORECASE)) for rule in PHRASE_RULES
)

_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+|www\.[^\s<>\"')\]]+", re.IGNORECASE)
_BARE_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|in|xyz|top|info|biz|site|online|club|link|live|shop|app|dev|me|ly|gl|gd|tk|ml|ga|cf|buzz|icu)\b(?:/[^\s<>\"')\]]*)?",
    re.IGNORECASE,
)
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{3,5}\)?[\s-]?)?\d{3}[\s-]?\d{4}(?!\d)")
_MONEY_RE = re.compile(
    r"(?:rs\.?|inr|₹|\$|€|£)\s?\d[\d,]*(?:\.\d+)?|\b\d[\d,]*\s?(?:rupees|dollars|usd|inr)\b", re.IGNORECASE
)


@dataclass(slots=True)
class PhraseHit:
    code: str
    category: str
    label: str
    severity: str
    explanation: str
    weight: float
    matches: list[str] = field(default_factory=list)


@dataclass(slots=True)
class TextFeatures:
    text: str
    chars: int
    words: int
    exclamations: int
    questions: int
    caps_ratio: float
    digit_ratio: float
    url_count: int
    phone_count: int
    money_count: int
    urls: list[str]
    phones: list[str]
    hits: list[PhraseHit]

    @property
    def categories(self) -> set[str]:
        return {hit.category for hit in self.hits}


def normalize_message_text(text: str) -> str:
    """Light normalisation that keeps the text readable for highlighting."""
    text = text.replace("\u2019", "'").replace("\u2018", "'")
    text = re.sub(r"[ \t]+", " ", text)
    return text.strip()


def extract_urls(text: str) -> list[str]:
    found: list[str] = []
    for match in _URL_RE.finditer(text):
        value = match.group(0).rstrip(".,;:!?)]}'\"")
        if value.lower().startswith("www."):
            value = "http://" + value
        found.append(value)
    for match in _BARE_DOMAIN_RE.finditer(text):
        value = match.group(0).rstrip(".,;:!?)]}'\"")
        candidate = value if "://" in value else "http://" + value
        if candidate not in found and not any(candidate in existing for existing in found):
            found.append(candidate)
    # de-duplicate preserving order
    seen: set[str] = set()
    unique: list[str] = []
    for url in found:
        key = url.lower()
        if key not in seen:
            seen.add(key)
            unique.append(url)
    return unique[:10]


def extract_text_features(text: str) -> TextFeatures:
    text = normalize_message_text(text)
    lowered = text.lower()
    hits: list[PhraseHit] = []
    for rule, pattern in _COMPILED:
        matches = [m.group(0).strip() for m in pattern.finditer(lowered)]
        if matches:
            unique_matches: list[str] = []
            for m in matches:
                if m not in unique_matches:
                    unique_matches.append(m)
            hits.append(
                PhraseHit(
                    code=rule.code,
                    category=rule.category,
                    label=rule.label,
                    severity=rule.severity,
                    explanation=rule.explanation,
                    weight=rule.weight,
                    matches=unique_matches[:6],
                )
            )
    letters = [ch for ch in text if ch.isalpha()]
    caps = sum(1 for ch in letters if ch.isupper())
    digits = sum(1 for ch in text if ch.isdigit())
    phones = [m.group(0).strip() for m in _PHONE_RE.finditer(text)]
    return TextFeatures(
        text=text,
        chars=len(text),
        words=len(text.split()),
        exclamations=text.count("!"),
        questions=text.count("?"),
        caps_ratio=(caps / len(letters)) if letters else 0.0,
        digit_ratio=(digits / len(text)) if text else 0.0,
        url_count=len(extract_urls(text)),
        phone_count=len(phones),
        money_count=len(_MONEY_RE.findall(text)),
        urls=extract_urls(text),
        phones=phones[:5],
        hits=hits,
    )


def highlight_phrases(text: str) -> list[dict]:
    """Return match spans so UIs can highlight suspicious phrases."""
    spans: list[dict] = []
    for rule, pattern in _COMPILED:
        for match in pattern.finditer(text):
            spans.append(
                {
                    "start": match.start(),
                    "end": match.end(),
                    "text": match.group(0),
                    "category": rule.category,
                    "label": rule.label,
                    "severity": rule.severity,
                }
            )
    spans.sort(key=lambda s: (s["start"], -(s["end"] - s["start"])))
    merged: list[dict] = []
    for span in spans:
        if merged and span["start"] < merged[-1]["end"]:
            if span["end"] > merged[-1]["end"]:
                merged[-1]["end"] = span["end"]
            continue
        merged.append(span)
    return merged
