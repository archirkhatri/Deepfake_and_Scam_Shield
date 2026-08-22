import urllib.parse
import re
import logging
from datetime import datetime

logger = logging.getLogger(__name__)


def extract_url(text: str) -> str | None:
    """
    Extract the first HTTP/HTTPS URL from a piece of text.
    """

    if not text:
        return None

    url_pattern = r'https?://[^\s<>"\']+'

    match = re.search(url_pattern, text)

    if not match:
        return None

    url = match.group(0).rstrip(".,!?;:)")

    return url


def analyze(url_string: str) -> dict:
    """
    Analyze a URL for phishing/scam indicators.

    Important:
    This function expects ONLY a URL.
    If a message contains a URL, extract it first using extract_url().
    """

    evidence = []
    risk_score = 0.0

    if not url_string:
        return {
            "risk_score": 0.0,
            "category": "Safe",
            "evidence": ["No URL provided."]
        }

    # ---------------------------------------
    # Clean URL
    # ---------------------------------------

    url_string = url_string.strip()

    if not url_string.startswith(("http://", "https://")):
        url_string = "http://" + url_string

    try:
        parsed_url = urllib.parse.urlparse(url_string)

        domain = parsed_url.netloc.lower()
        path = parsed_url.path.lower()

        if not domain:
            return {
                "risk_score": 70.0,
                "category": "High Risk",
                "evidence": ["Invalid URL: no valid domain detected."]
            }

        # Remove username/password if present
        if "@" in domain:
            domain = domain.split("@")[-1]

        # Remove port
        domain = domain.split(":")[0]

        # =======================================
        # 1. HTTPS CHECK
        # =======================================

        if parsed_url.scheme != "https":
            risk_score += 20

            evidence.append(
                "URL uses HTTP instead of HTTPS, so the connection is not encrypted."
            )

        # =======================================
        # 2. SUSPICIOUS DOMAIN KEYWORDS
        # =======================================

        suspicious_domain_keywords = [
            "login",
            "secure",
            "account",
            "banking",
            "verify",
            "update",
            "kyc",
            "wallet",
            "payment",
            "password",
            "signin",
            "confirm",
        ]

        domain_matches = [
            keyword
            for keyword in suspicious_domain_keywords
            if keyword in domain
        ]

        if domain_matches:
            risk_score += min(30, len(domain_matches) * 10)

            evidence.append(
                "Domain contains phishing-related keywords: "
                + ", ".join(domain_matches)
                + "."
            )

        # =======================================
        # 3. MULTIPLE HYPHENS
        # =======================================

        hyphen_count = domain.count("-")

        if hyphen_count >= 2:
            risk_score += 15

            evidence.append(
                "Domain contains multiple hyphens, which can be used in deceptive domains."
            )

        # =======================================
        # 4. LONG NUMERIC SEQUENCE
        # =======================================

        if re.search(r"\d{5,}", domain):
            risk_score += 15

            evidence.append(
                "Domain contains a long sequence of numbers, which is suspicious."
            )

        # =======================================
        # 5. SUSPICIOUS URL PATH
        # =======================================

        suspicious_path_keywords = [
            "login",
            "signin",
            "verify",
            "account",
            "update",
            "confirm",
            "password",
            "payment",
            "banking",
            "kyc",
            "security",
        ]

        path_matches = [
            keyword
            for keyword in suspicious_path_keywords
            if keyword in path
        ]

        if path_matches:
            risk_score += min(25, len(path_matches) * 8)

            evidence.append(
                "URL path contains sensitive-action keywords: "
                + ", ".join(path_matches)
                + "."
            )

        # =======================================
        # 6. IP ADDRESS INSTEAD OF DOMAIN
        # =======================================

        if re.fullmatch(
            r"\d{1,3}(\.\d{1,3}){3}",
            domain
        ):
            risk_score += 25

            evidence.append(
                "URL uses a raw IP address instead of a normal domain name."
            )

        # =======================================
        # 7. WHOIS / DOMAIN AGE
        # =======================================

        try:
            import whois

            w = whois.whois(domain)

            creation_date = w.creation_date

            if creation_date:

                if isinstance(creation_date, list):
                    creation_date = creation_date[0]

                if isinstance(creation_date, datetime):

                    age_days = (
                        datetime.now() - creation_date
                    ).days

                    if age_days < 30:
                        risk_score += 25

                        evidence.append(
                            f"Domain is very new ({age_days} days old), "
                            "which can be a phishing indicator."
                        )

                    elif age_days < 180:
                        risk_score += 10

                        evidence.append(
                            f"Domain is relatively new ({age_days} days old)."
                        )

        except Exception as e:

            logger.warning(
                f"WHOIS lookup failed for {domain}: {e}"
            )

            # Don't treat WHOIS failure itself as strong evidence.
            evidence.append(
                "WHOIS information could not be verified."
            )

        # =======================================
        # FINAL SCORE
        # =======================================

        risk_score = min(100.0, risk_score)

        # =======================================
        # CATEGORY
        # =======================================

        if risk_score <= 25:
            category = "Safe"

        elif risk_score <= 50:
            category = "Suspicious"

        elif risk_score <= 75:
            category = "High Risk"

        else:
            category = "Critical"

        # =======================================
        # DEFAULT EVIDENCE
        # =======================================

        if not evidence:
            evidence.append(
                "No major structural phishing indicators were detected in the URL."
            )

        return {
            "risk_score": round(risk_score, 2),
            "category": category,
            "evidence": evidence,
        }

    except Exception as e:

        logger.error(
            f"URL analysis failed: {e}"
        )

        return {
            "risk_score": 70.0,
            "category": "High Risk",
            "evidence": [
                "URL could not be safely parsed."
            ],
        }