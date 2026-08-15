import logging
import re

logger = logging.getLogger(__name__)


def analyze(text: str) -> dict:
    """
    Scam-risk analyzer for messages, SMS, emails and chat content.

    Returns:
        risk_score: 0-100
        category: Safe / Suspicious / High Risk
        evidence: list of reasons
    """

    if not text or not text.strip():
        return {
            "risk_score": 0.0,
            "category": "Safe",
            "evidence": ["No text provided."]
        }

    text_lower = text.lower()

    risk_score = 0
    evidence = []

    # ---------------------------------------------------------
    # 1. MONEY / PAYMENT REQUESTS
    # ---------------------------------------------------------

    money_patterns = [
        r"pay\s+(?:₹|rs\.?|inr)?\s*\d+",
        r"₹\s*\d+",
        r"rs\.?\s*\d+",
        r"registration\s+fee",
        r"processing\s+fee",
        r"pay\s+.*fee",
        r"send\s+money",
        r"transfer\s+money",
        r"make\s+a\s+payment",
        r"deposit\s+money",
        r"advance\s+payment",
        r"payment\s+required",
    ]

    money_matches = []

    for pattern in money_patterns:
        if re.search(pattern, text_lower):
            money_matches.append(pattern)

    if money_matches:
        risk_score += 30
        evidence.append(
            "Message requests money or an upfront payment."
        )

    # ---------------------------------------------------------
    # 2. URGENCY / PRESSURE
    # ---------------------------------------------------------

    urgency_keywords = [
        "urgent",
        "immediately",
        "act now",
        "hurry",
        "right now",
        "limited time",
        "expires today",
        "last chance",
        "within 24 hours",
        "do not delay",
        "as soon as possible",
    ]

    urgency_matches = [
        word for word in urgency_keywords
        if word in text_lower
    ]

    if urgency_matches:
        risk_score += min(20, len(urgency_matches) * 7)

        evidence.append(
            f"Creates urgency or pressure: {', '.join(urgency_matches)}."
        )

    # ---------------------------------------------------------
    # 3. JOB SCAM INDICATORS
    # ---------------------------------------------------------

    job_keywords = [
        "work-from-home",
        "work from home",
        "job offer",
        "job opportunity",
        "shortlisted",
        "selected for the position",
        "employment opportunity",
        "salary",
        "monthly salary",
        "registration fee",
        "joining fee",
        "hr on whatsapp",
    ]

    job_matches = [
        word for word in job_keywords
        if word in text_lower
    ]

    if job_matches:
        risk_score += min(25, len(job_matches) * 8)

        evidence.append(
            "Contains potential fake-job indicators."
        )

    # ---------------------------------------------------------
    # 4. PRIZE / REWARD / LOTTERY SCAMS
    # ---------------------------------------------------------

    reward_keywords = [
        "you won",
        "you have won",
        "winner",
        "congratulations",
        "prize",
        "lottery",
        "reward",
        "cash prize",
        "free money",
        "claim your",
        "jackpot",
    ]

    reward_matches = [
        word for word in reward_keywords
        if word in text_lower
    ]

    if reward_matches:
        risk_score += min(25, len(reward_matches) * 7)

        evidence.append(
            "Contains prize, reward, or unexpected-money language."
        )

    # ---------------------------------------------------------
    # 5. ACCOUNT / LOGIN / PASSWORD SCAMS
    # ---------------------------------------------------------

    security_keywords = [
        "password",
        "login",
        "verify your account",
        "verify account",
        "account suspended",
        "account blocked",
        "account locked",
        "kyc",
        "otp",
        "one-time password",
        "security verification",
        "confirm your identity",
    ]

    security_matches = [
        word for word in security_keywords
        if word in text_lower
    ]

    if security_matches:
        risk_score += min(30, len(security_matches) * 8)

        evidence.append(
            "Requests or pressures the user about account/security information."
        )

    # ---------------------------------------------------------
    # 6. WHATSAPP / TELEGRAM / UNKNOWN CONTACT
    # ---------------------------------------------------------

    contact_keywords = [
        "contact hr on whatsapp",
        "whatsapp immediately",
        "message me on whatsapp",
        "contact me on whatsapp",
        "telegram",
        "contact this number",
        "call this number",
    ]

    contact_matches = [
        word for word in contact_keywords
        if word in text_lower
    ]

    if contact_matches:
        risk_score += 15

        evidence.append(
            "Directs the user to communicate through an external messaging/contact channel."
        )

    # ---------------------------------------------------------
    # 7. SUSPICIOUS LINKS
    # ---------------------------------------------------------

    urls = re.findall(
        r"(https?://[^\s]+|www\.[^\s]+)",
        text_lower
    )

    if urls:
        risk_score += 15

        evidence.append(
            f"Contains a link that should be verified before opening: {urls[0]}"
        )

    # ---------------------------------------------------------
    # 8. THREATS / FEAR
    # ---------------------------------------------------------

    threat_keywords = [
        "account will be closed",
        "account will be deleted",
        "legal action",
        "police complaint",
        "arrest",
        "penalty",
        "fine",
        "blocked permanently",
        "lose access",
    ]

    threat_matches = [
        word for word in threat_keywords
        if word in text_lower
    ]

    if threat_matches:
        risk_score += min(25, len(threat_matches) * 8)

        evidence.append(
            "Uses threats or fear to pressure the user."
        )

    # ---------------------------------------------------------
    # 9. PERSONAL / FINANCIAL INFORMATION
    # ---------------------------------------------------------

    personal_info_keywords = [
        "bank account",
        "account number",
        "card number",
        "cvv",
        "aadhaar",
        "pan card",
        "credit card",
        "debit card",
        "upi id",
        "bank details",
    ]

    personal_matches = [
        word for word in personal_info_keywords
        if word in text_lower
    ]

    if personal_matches:
        risk_score += 25

        evidence.append(
            "Requests or references sensitive personal or financial information."
        )

    # ---------------------------------------------------------
    # 10. SUSPICIOUS MONEY + JOB COMBINATION
    # ---------------------------------------------------------

    if job_matches and money_matches:
        risk_score += 20

        evidence.append(
            "Job-related offer combined with a payment request is a strong scam indicator."
        )

    # ---------------------------------------------------------
    # 11. SUSPICIOUS REWARD + PAYMENT COMBINATION
    # ---------------------------------------------------------

    if reward_matches and money_matches:
        risk_score += 20

        evidence.append(
            "Unexpected reward combined with a payment request is a strong scam indicator."
        )

    # ---------------------------------------------------------
    # FINAL SCORE
    # ---------------------------------------------------------

    risk_score = min(100, risk_score)

    if risk_score >= 70:
        category = "High Risk"
    elif risk_score >= 35:
        category = "Suspicious"
    else:
        category = "Safe"

    # If nothing suspicious was detected
    if not evidence:
        evidence.append(
            "No major scam indicators were detected in the provided text."
        )

    return {
        "risk_score": round(float(risk_score), 2),
        "category": category,
        "evidence": evidence,
    }