"""Cybersecurity awareness content and quiz."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import AwarenessArticle

ARTICLES: list[dict] = [
    {
        "slug": "spot-phishing-message",
        "title": "How to spot a phishing message in 60 seconds",
        "category": "phishing",
        "summary": "A fast, repeatable checklist for suspicious SMS, email and WhatsApp messages.",
        "difficulty": "beginner",
        "read_minutes": 4,
        "body_md": """
Phishing works by borrowing trust. The message looks like it comes from your bank, a delivery
company or a colleague, and it asks for something small: a click, a code, a payment.

## The 60-second checklist

1. **Who is really contacting you?** Look at the full sender address, not the display name.
   `security@paypa1.com` is not PayPal. On SMS, the sender ID can be spoofed.
2. **What emotion is the message creating?** Urgency, fear, greed and curiosity are the four
   levers. "Your account will be closed in 24 hours" is designed to stop you thinking.
3. **What are they asking for?** Legitimate organisations do not ask for passwords, OTPs,
   PINs or full card numbers by message, ever.
4. **Where does the link really go?** Long-press or hover to preview it. Compare the domain
   immediately before the first `/` with the official one.
5. **Can you verify it independently?** Open the official app, or call the number printed on
   your card. Never use the contact details inside a suspicious message.

## Common wording to watch for

- "Verify your KYC immediately or your account will be frozen"
- "You have won a prize, pay the processing fee to claim it"
- "Your parcel is held at customs, pay the fee here"
- "This is your bank. Do not tell anyone about this call"

## If you already clicked

Disconnect from the page, do not enter anything, and if you did enter credentials, change the
password from a different device and enable two-factor authentication. Report the message to
the organisation and to your national cybercrime portal.

> A single verified detail beats ten reassuring words. Always confirm through a channel you
> start yourself.
""",
    },
    {
        "slug": "fake-job-offers",
        "title": "Fake job and internship offers: the fee that never ends",
        "category": "job_scams",
        "summary": "Why real employers never charge candidates, and how recruitment fraud escalates.",
        "difficulty": "beginner",
        "read_minutes": 5,
        "body_md": """
Recruitment fraud targets students and job seekers with an offer that is slightly too good:
high pay, no interview, immediate joining.

## The pattern

1. An unsolicited message on WhatsApp, Telegram or LinkedIn says you were "shortlisted".
2. A personable "HR manager" conducts a chat-only interview, often with generic questions.
3. You receive an offer letter with a logo copied from the company website.
4. Then come the fees: registration, training kit, background check, laptop deposit.
5. After payment, the contact disappears. Sometimes a second "refund" fee appears.

## Red flags

- Any payment request from a recruiter, in any form, at any stage.
- A company domain that is not the official one (`hr-infosys-careers.com` vs `infosys.com`).
- Interviews conducted only over chat, with no video and no named hiring manager.
- Salary far above market for your experience level.
- Pressure to decide within hours.

## How to verify an offer

- Find the job on the company's official careers page. If it is not there, ask why.
- Email the recruiter at an address on the company domain, not a free mailbox.
- Call the company's published switchboard and ask for the HR department.
- Search the recruiter's name and phone number with the word "scam".

## If you paid

Report it immediately to your bank — early reports sometimes allow a recall. File a complaint
with the cybercrime portal in your country, and tell your university placement cell so other
students are warned.
""",
    },
    {
        "slug": "upi-payment-scams",
        "title": "UPI and payment app scams: collect requests, QR tricks and fake refunds",
        "category": "payments",
        "summary": "Understand how money is taken through 'receive' requests and refund stories.",
        "difficulty": "beginner",
        "read_minutes": 5,
        "body_md": """
Payment apps made transfers instant, and that speed is what scammers rely on.

## The 'collect request' trick

A collect request asks *you* to approve a payment **to** someone else. Fraudsters describe it
as "a request to receive money", which is the opposite of what it does. Read the prompt: if it
asks you to enter your PIN, money is leaving your account. Receiving money never needs a PIN.

## Fake refunds and overpayments

The story: "We accidentally sent you ₹5,000, please return it." Often the original credit is
fraudulent or reversed later, and your "return" is a real transfer out. Only refund through
the platform's official dispute flow, never by scanning a QR code someone sends you.

## QR codes

Scanning a QR code is the same as entering a payment instruction. A QR code in a chat, on a
poster or inside an invoice can point at a collect request. Check the recipient name on the
confirmation screen before approving.

## Fake customer care numbers

Scammers publish support numbers in search ads or on social media, then "help" you while
sharing your screen. Real support never asks you to install a remote-access app or read out
an OTP.

## Practical rules

- Never approve a collect request you did not initiate.
- Never share a PIN or OTP, even with someone claiming to be from the bank.
- Verify support numbers from the app or your card, not from a web search.
- Keep transaction alerts on and report unauthorised debits the same day.
""",
    },
    {
        "slug": "fake-delivery-customs",
        "title": "Fake delivery and customs messages: paying for a parcel that does not exist",
        "category": "delivery",
        "summary": "How 'failed delivery' and 'customs fee' SMS campaigns harvest card data.",
        "difficulty": "beginner",
        "read_minutes": 4,
        "body_md": """
Delivery phishing is effective because many of us are genuinely expecting a parcel.

## The typical sequence

1. An SMS says a parcel is held because of an incomplete address or unpaid customs duty.
2. A link opens a page that copies a courier brand's design.
3. You are asked for a small fee — often under ₹100 — plus full card details.
4. The card is then used for larger fraudulent transactions, or enrolled in recurring payments.

The small amount is deliberate: it feels low-risk and does not trigger scrutiny.

## Verification steps

- Track the parcel **inside the retailer's app** or on the courier's site that you type yourself.
- Check the sender's short code against the courier's official list.
- If a fee is genuinely due, it will also appear in the courier's official tracking page.
- Use a virtual or single-use card for unfamiliar merchants if you must pay online.

## What not to do

- Do not enter card CVV, net-banking credentials or OTPs on a page reached from an SMS link.
- Do not call the number in the message.

If you entered card details, block the card through your bank's app immediately and dispute
any charge you do not recognise.
""",
    },
    {
        "slug": "investment-crypto-scams",
        "title": "Investment and crypto scams: why 'guaranteed returns' is always a lie",
        "category": "investment",
        "summary": "Ponzi structures, fake trading apps and the withdrawal fee trap.",
        "difficulty": "intermediate",
        "read_minutes": 5,
        "body_md": """
Every investment carries risk. Anyone promising a fixed, high return without risk is either
lying or running a Ponzi scheme.

## How the trap is built

1. You are added to a "trading group" with friendly members posting profit screenshots.
2. A fake app shows your balance growing quickly. Withdrawals are small at first, to build trust.
3. When you try to withdraw a large amount, a "tax", "liquidity fee" or "verification deposit" appears.
4. Each fee unlocks the next one. The balance is only a number on someone else's server.

## Due diligence that actually works

- Check the entity and the individual against your regulator's public register.
- Confirm the domain age and ownership; most scam platforms are weeks old.
- Ask for the custody arrangement. Who holds the assets, and at which regulated custodian?
- Test a small withdrawal early. A refusal is a stop signal, not a technical glitch.

## Protect yourself

- Never install a trading app from a link in a chat; use the official store listing.
- Never send funds to a personal wallet address supplied by a "manager".
- Be wary of romance plus investment ("pig butchering") — the relationship is the product.
- Report the platform to the regulator and the cybercrime portal, even if you feel embarrassed.
""",
    },
    {
        "slug": "verify-a-website",
        "title": "Verify a website before you trust it",
        "category": "basics",
        "summary": "Domain literacy: reading a URL, checking certificates and finding the real site.",
        "difficulty": "beginner",
        "read_minutes": 4,
        "body_md": """
A padlock means the connection is encrypted — not that the site is honest. Scam sites can have
valid certificates too. What matters is **who owns the domain**.

## Read a URL from the inside out

For `https://paypal.com.secure-login-verify.top/account`:

- The registered domain is `secure-login-verify.top`.
- `paypal.com` is only a subdomain of it.
- Everything before the first single `/` after the scheme is the host.

So the page belongs to `secure-login-verify.top`, not PayPal.

## Checks worth doing

1. Type the brand's known address yourself, or use a bookmark.
2. Look for character substitutions: `paypa1`, `arnazon`, `rnicrosoft`.
3. Check for punycode (`xn--`) in internationalised domains.
4. Search the domain in a threat-intelligence source before entering data.
5. Confirm contact details on the site match the official ones — and verify those separately.

## Signals that increase caution

- A brand-new domain with a copy of a popular site.
- Login forms that ask for more than the real service ever does.
- Pages hosted on free subdomains or raw IP addresses.
- Downloads of `.apk`, `.exe`, `.scr` or password-protected archives.

When in doubt, stop. There is no prize for finishing a transaction on a suspicious page.
""",
    },
]

QUIZ_QUESTIONS: list[dict] = [
    {
        "id": "q1",
        "question": "A message says your bank account will be frozen unless you verify KYC at a link. What is the safest first step?",
        "options": [
            "Tap the link and complete KYC quickly",
            "Reply asking for more details",
            "Open your bank's official app or website yourself and check for notices",
            "Forward the message to friends to warn them",
        ],
        "answer": 2,
        "explanation": "Never use links from an unexpected message. Verify through the official app or a number you already have.",
    },
    {
        "id": "q2",
        "question": "Which of these URLs most likely belongs to the real PayPal?",
        "options": [
            "https://paypal.com.secure-login.top/verify",
            "https://www.paypal.com/signin",
            "https://paypa1.com/login",
            "https://paypal-verify.xyz/account",
        ],
        "answer": 1,
        "explanation": "The registered domain must be paypal.com. In the first option the real domain is secure-login.top.",
    },
    {
        "id": "q3",
        "question": "Someone on a payment app sends a 'collect request' and says approving it will let you receive money. What does approving it do?",
        "options": [
            "Credits money to your account",
            "Sends money from your account to them",
            "Only verifies your identity",
            "Nothing until you enter an OTP",
        ],
        "answer": 1,
        "explanation": "A collect request pulls money from you. Receiving money never requires your PIN.",
    },
    {
        "id": "q4",
        "question": "A recruiter offers a work-from-home job and asks for a refundable ₹1,500 registration fee. This is:",
        "options": [
            "Normal for entry-level jobs",
            "Acceptable if they send an offer letter",
            "A red flag — legitimate employers never charge candidates",
            "Fine if paid by UPI",
        ],
        "answer": 2,
        "explanation": "Fees of any kind from a recruiter are a strong indicator of recruitment fraud.",
    },
    {
        "id": "q5",
        "question": "What does the padlock icon in your browser prove?",
        "options": [
            "The website is legitimate and safe",
            "The connection is encrypted, but the site may still be fraudulent",
            "The site has been audited by the government",
            "The domain has existed for more than a year",
        ],
        "answer": 1,
        "explanation": "HTTPS protects the connection. Scammers can obtain certificates too.",
    },
    {
        "id": "q6",
        "question": "An investment group guarantees 30% monthly returns and asks you to deposit USDT to a personal wallet. You should:",
        "options": [
            "Start with a small amount to test it",
            "Ask a friend to verify the app",
            "Treat it as fraud: guaranteed high returns plus personal wallets are scam signals",
            "Withdraw profits quickly before it collapses",
        ],
        "answer": 2,
        "explanation": "Guaranteed high returns do not exist. Regulated platforms do not use personal wallets for deposits.",
    },
    {
        "id": "q7",
        "question": "A 'courier' SMS says your parcel is held and asks for a ₹49 customs fee plus card details. The best response is:",
        "options": [
            "Pay because the amount is small",
            "Track the parcel independently in the retailer or courier app you already use",
            "Call the number in the SMS",
            "Reply STOP to opt out",
        ],
        "answer": 1,
        "explanation": "Small fees are bait for card data. Verify tracking through a channel you initiate.",
    },
    {
        "id": "q8",
        "question": "Which detail should make you most suspicious of an email claiming to be from Microsoft support?",
        "options": [
            "It uses the Microsoft logo",
            "The sender address is support@microsoft-account-verify.top",
            "It has a footer with a privacy policy",
            "It arrives during business hours",
        ],
        "answer": 1,
        "explanation": "The domain after the @ is the real sender. microsoft.com is not the same as microsoft-account-verify.top.",
    },
]


def list_articles(db: Session, *, category: str | None = None) -> list[AwarenessArticle]:
    query = select(AwarenessArticle).where(AwarenessArticle.is_published.is_(True))
    if category:
        query = query.where(AwarenessArticle.category == category)
    return list(db.scalars(query.order_by(AwarenessArticle.category, AwarenessArticle.title)).all())


def get_article(db: Session, slug: str) -> AwarenessArticle | None:
    return db.scalar(select(AwarenessArticle).where(AwarenessArticle.slug == slug))


def article_summary(article: AwarenessArticle, *, include_body: bool = False) -> dict:
    payload = {
        "slug": article.slug,
        "title": article.title,
        "category": article.category,
        "summary": article.summary,
        "difficulty": article.difficulty,
        "read_minutes": article.read_minutes,
    }
    if include_body:
        payload["body_md"] = article.body_md
    return payload


def quiz_public() -> list[dict]:
    return [{"id": q["id"], "question": q["question"], "options": q["options"]} for q in QUIZ_QUESTIONS]


def grade_quiz(answers: dict[str, int]) -> dict:
    results = []
    correct = 0
    for question in QUIZ_QUESTIONS:
        given = answers.get(question["id"])
        is_correct = given == question["answer"]
        if is_correct:
            correct += 1
        results.append(
            {
                "id": question["id"],
                "correct": is_correct,
                "given": given,
                "answer": question["answer"],
                "explanation": question["explanation"],
            }
        )
    total = len(QUIZ_QUESTIONS)
    return {
        "score": correct,
        "total": total,
        "percent": round(correct / total * 100) if total else 0,
        "results": results,
    }
