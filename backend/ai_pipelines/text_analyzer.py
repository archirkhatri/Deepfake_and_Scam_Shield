import logging
import re

logger = logging.getLogger(__name__)

# Lazily loaded AI model
_text_pipeline = None


def get_pipeline():
    global _text_pipeline

    if _text_pipeline is None:
        try:
            from transformers import pipeline

            _text_pipeline = pipeline(
                "text-classification",
                model="distilbert-base-uncased-finetuned-sst-2-english"
            )

        except Exception as e:
            logger.error(f"Failed to load text pipeline: {e}")
            return None

    return _text_pipeline


def analyze(text: str) -> dict:
    """
    Analyze text/SMS content for phishing and scam indicators.

    The system combines:
    1. AI sentiment signal
    2. Urgency/threat detection
    3. Account/security detection
    4. Credential/payment requests
    5. Suspicious link language
    """

    if not text or not text.strip():
        return {
            "risk_score": 0.0,
            "category": "Safe",
            "evidence": ["No text provided."]
        }

    text_lower = text.lower()

    evidence = []

    # ---------------------------------------------------------
    # BASE SCORE
    # ---------------------------------------------------------

    risk_score = 10.0

    # ---------------------------------------------------------
    # 1. URGENCY / PRESSURE
    # ---------------------------------------------------------

    urgency_keywords = [
        "urgent",
        "immediately",
        "right now",
        "act now",
        "as soon as possible",
        "within 24 hours",
        "today",
        "limited time",
        "don't delay",
        "do not delay"
    ]

    urgency_matches = [
        word for word in urgency_keywords
        if word in text_lower
    ]

    if urgency_matches:
        risk_score += min(25.0, len(urgency_matches) * 8.0)

        evidence.append(
            f"Creates urgency or pressure: "
            f"{', '.join(urgency_matches)}."
        )

    # ---------------------------------------------------------
    # 2. THREATS / ACCOUNT CONSEQUENCES
    # ---------------------------------------------------------

    threat_keywords = [
        "suspended",
        "suspend",
        "blocked",
        "deactivated",
        "terminated",
        "locked",
        "disabled",
        "closed",
        "penalty",
        "legal action",
        "fine"
    ]

    threat_matches = [
        word for word in threat_keywords
        if word in text_lower
    ]

    if threat_matches:
        risk_score += min(30.0, len(threat_matches) * 12.0)

        evidence.append(
            f"Contains threatening account consequences: "
            f"{', '.join(threat_matches)}."
        )

    # ---------------------------------------------------------
    # 3. ACCOUNT / IDENTITY / SECURITY
    # ---------------------------------------------------------

    security_keywords = [
        "account",
        "kyc",
        "identity",
        "verify",
        "verification",
        "security",
        "login",
        "sign in",
        "bank",
        "banking",
        "payment"
    ]

    security_matches = [
        word for word in security_keywords
        if word in text_lower
    ]

    if security_matches:
        risk_score += min(25.0, len(security_matches) * 5.0)

        evidence.append(
            f"Requests or references account/security information: "
            f"{', '.join(security_matches)}."
        )

    # ---------------------------------------------------------
    # 4. CREDENTIAL / OTP / PASSWORD REQUESTS
    # ---------------------------------------------------------

    credential_keywords = [
        "password",
        "passcode",
        "otp",
        "one time password",
        "verification code",
        "pin",
        "cvv",
        "card number",
        "credit card",
        "debit card"
    ]

    credential_matches = [
        word for word in credential_keywords
        if word in text_lower
    ]

    if credential_matches:
        risk_score += min(35.0, len(credential_matches) * 15.0)

        evidence.append(
            f"Requests sensitive credentials or financial information: "
            f"{', '.join(credential_matches)}."
        )

    # ---------------------------------------------------------
    # 5. PAYMENT / MONEY REQUEST
    # ---------------------------------------------------------

    payment_keywords = [
        "pay",
        "payment",
        "transfer",
        "send money",
        "registration fee",
        "processing fee",
        "refund",
        "prize",
        "cash",
        "upi"
    ]

    payment_matches = [
        word for word in payment_keywords
        if word in text_lower
    ]

    if payment_matches:
        risk_score += min(25.0, len(payment_matches) * 8.0)

        evidence.append(
            f"Contains payment or money-related language: "
            f"{', '.join(payment_matches)}."
        )

    # ---------------------------------------------------------
    # 6. LINK / CLICK REQUEST
    # ---------------------------------------------------------

    url_pattern = r"https?://[^\s]+|www\.[^\s]+"

    urls = re.findall(url_pattern, text_lower)

    click_keywords = [
        "click",
        "open the link",
        "visit the link",
        "use this link",
        "follow this link",
        "verify using this link"
    ]

    click_matches = [
        word for word in click_keywords
        if word in text_lower
    ]

    if urls:
        risk_score += 10.0

        evidence.append(
            f"Message contains a link ({len(urls)} URL detected)."
        )

    if click_matches:
        risk_score += min(20.0, len(click_matches) * 10.0)

        evidence.append(
            f"Encourages the user to follow a link: "
            f"{', '.join(click_matches)}."
        )

    # ---------------------------------------------------------
    # 7. AI MODEL SIGNAL
    # ---------------------------------------------------------

    pipe = get_pipeline()

    if pipe:
        try:
            result = pipe(text[:512])[0]

            label = result["label"]
            confidence = result["score"]

            evidence.append(
                f"AI language model detected {label} sentiment "
                f"with {confidence:.2%} confidence."
            )

            # Do NOT let sentiment dominate phishing detection.
            # It is only an additional signal.
            if label == "NEGATIVE" and confidence > 0.80:
                risk_score += 10.0

        except Exception as e:
            logger.error(f"Error during AI text analysis: {e}")

    else:
        evidence.append(
            "AI language model unavailable; using rule-based analysis."
        )

    # ---------------------------------------------------------
    # 8. MULTIPLE PHISHING SIGNALS BONUS
    # ---------------------------------------------------------

    signal_groups = 0

    if urgency_matches:
        signal_groups += 1

    if threat_matches:
        signal_groups += 1

    if security_matches:
        signal_groups += 1

    if credential_matches:
        signal_groups += 1

    if payment_matches:
        signal_groups += 1

    if urls or click_matches:
        signal_groups += 1

    # Multiple independent indicators are much more suspicious.
    if signal_groups >= 4:
        risk_score += 20.0

        evidence.append(
            "Multiple independent phishing indicators were detected."
        )

    elif signal_groups >= 3:
        risk_score += 12.0

        evidence.append(
            "Several phishing indicators were detected together."
        )

    # ---------------------------------------------------------
    # FINAL SCORE
    # ---------------------------------------------------------

    risk_score = min(100.0, round(risk_score, 2))

    # ---------------------------------------------------------
    # CATEGORY
    # ---------------------------------------------------------

    if risk_score <= 25:
        category = "Safe"

    elif risk_score <= 50:
        category = "Suspicious"

    elif risk_score <= 75:
        category = "High Risk"

    else:
        category = "Critical"

    # ---------------------------------------------------------
    # SAFE MESSAGE
    # ---------------------------------------------------------

    if not evidence:
        evidence.append(
            "No significant phishing indicators were detected."
        )

    return {
        "risk_score": risk_score,
        "category": category,
        "evidence": evidence
    }