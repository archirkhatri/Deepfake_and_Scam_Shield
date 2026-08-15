import urllib.parse
import re
import logging

logger = logging.getLogger(__name__)


def analyze(url_string: str) -> dict:
    """
    Analyze a URL for common phishing and scam indicators.

    Returns:
        risk_score: 0-100
        category: Safe / Suspicious / High Risk
        evidence: list of explanations
    """

    if not url_string or not url_string.strip():
        return {
            "risk_score": 0.0,
            "category": "Safe",
            "evidence": ["No URL provided."]
        }

    original_url = url_string.strip()

    # ---------------------------------------------------------
    # 1. NORMALIZE URL
    # ---------------------------------------------------------

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", original_url):
        original_url = "https://" + original_url

    try:
        parsed = urllib.parse.urlparse(original_url)

        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return {
                "risk_score": 80.0,
                "category": "High Risk",
                "evidence": [
                    "The provided URL has an invalid or malformed structure."
                ]
            }

        domain = parsed.hostname.lower() if parsed.hostname else ""

        if not domain:
            return {
                "risk_score": 80.0,
                "category": "High Risk",
                "evidence": [
                    "Unable to identify a valid domain from the URL."
                ]
            }

        risk_score = 0
        evidence = []

        # -----------------------------------------------------
        # 2. HTTP / HTTPS
        # -----------------------------------------------------

        if parsed.scheme == "http":
            risk_score += 20

            evidence.append(
                "URL uses HTTP instead of HTTPS, so the connection is not encrypted."
            )

        # HTTPS itself should NOT increase risk.

        # -----------------------------------------------------
        # 3. SUSPICIOUS PHISHING KEYWORDS
        # -----------------------------------------------------

        suspicious_keywords = [
            "login",
            "signin",
            "sign-in",
            "verify",
            "verification",
            "account",
            "secure",
            "security",
            "update",
            "confirm",
            "password",
            "banking",
            "wallet",
            "payment",
            "billing",
            "recover",
            "unlock",
            "suspended",
            "limited",
            "claim",
            "reward",
            "winner",
        ]

        keyword_matches = [
            keyword
            for keyword in suspicious_keywords
            if keyword in domain
        ]

        if keyword_matches:
            points = min(30, len(keyword_matches) * 10)
            risk_score += points

            evidence.append(
                "Domain contains phishing-related keywords: "
                + ", ".join(keyword_matches)
                + "."
            )

        # -----------------------------------------------------
        # 4. MULTIPLE HYPHENS
        # -----------------------------------------------------

        hyphen_count = domain.count("-")

        if hyphen_count >= 3:
            risk_score += 15

            evidence.append(
                "Domain contains multiple hyphens, which can be used in deceptive domains."
            )

        # -----------------------------------------------------
        # 5. MANY SUBDOMAINS
        # -----------------------------------------------------

        subdomain_parts = domain.split(".")

        if len(subdomain_parts) >= 4:
            risk_score += 10

            evidence.append(
                "URL contains an unusually large number of subdomain levels."
            )

        # -----------------------------------------------------
        # 6. IP ADDRESS INSTEAD OF DOMAIN
        # -----------------------------------------------------

        ip_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"

        if re.match(ip_pattern, domain):
            risk_score += 25

            evidence.append(
                "URL uses a raw IP address instead of a normal domain name."
            )

        # -----------------------------------------------------
        # 7. LONG NUMBER SEQUENCES
        # -----------------------------------------------------

        if re.search(r"\d{5,}", domain):
            risk_score += 15

            evidence.append(
                "Domain contains a long sequence of numbers, which can be suspicious."
            )

        # -----------------------------------------------------
        # 8. SUSPICIOUS URL PATH
        # -----------------------------------------------------

        suspicious_path_keywords = [
            "login",
            "signin",
            "verify",
            "account",
            "password",
            "payment",
            "wallet",
            "update",
            "confirm",
            "secure",
            "bank",
        ]

        path_matches = [
            keyword
            for keyword in suspicious_path_keywords
            if keyword in parsed.path.lower()
        ]

        if path_matches:
            risk_score += min(20, len(path_matches) * 7)

            evidence.append(
                "URL path contains sensitive-action keywords: "
                + ", ".join(path_matches)
                + "."
            )

        # -----------------------------------------------------
        # 9. @ SYMBOL
        # -----------------------------------------------------

        if "@" in parsed.netloc:
            risk_score += 30

            evidence.append(
                "URL contains an '@' symbol in the network location, "
                "which can be used to disguise the actual destination."
            )

        # -----------------------------------------------------
        # 10. EXCESSIVELY LONG URL
        # -----------------------------------------------------

        if len(original_url) > 150:
            risk_score += 10

            evidence.append(
                "URL is unusually long and may contain obfuscated parameters."
            )

        # -----------------------------------------------------
        # 11. SUSPICIOUS QUERY PARAMETERS
        # -----------------------------------------------------

        query_lower = parsed.query.lower()

        suspicious_query_words = [
            "redirect",
            "return",
            "token",
            "password",
            "session",
            "verify",
            "login",
        ]

        query_matches = [
            keyword
            for keyword in suspicious_query_words
            if keyword in query_lower
        ]

        if query_matches:
            risk_score += min(15, len(query_matches) * 5)

            evidence.append(
                "URL contains potentially sensitive or redirect-related parameters."
            )

        # -----------------------------------------------------
        # 12. RESERVED EXAMPLE DOMAINS
        # -----------------------------------------------------

        if domain == "example.com" or domain.endswith(".example.com"):
            evidence.append(
                "This is a reserved example domain, so external reputation "
                "checks are not meaningful for this URL."
            )

        # -----------------------------------------------------
        # FINAL SCORE
        # -----------------------------------------------------

        risk_score = min(100, risk_score)

        if risk_score >= 70:
            category = "High Risk"

        elif risk_score >= 35:
            category = "Suspicious"

        else:
            category = "Safe"

        if not evidence:
            evidence.append(
                "No major phishing indicators were detected in the URL structure."
            )

        return {
            "risk_score": round(float(risk_score), 2),
            "category": category,
            "evidence": evidence,
        }

    except Exception as e:

        logger.error(f"URL analysis failed: {e}")

        return {
            "risk_score": 80.0,
            "category": "High Risk",
            "evidence": [
                "The URL could not be safely parsed and should be treated with caution."
            ],
        }