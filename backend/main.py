from fastapi import (
    FastAPI,
    Depends,
    HTTPException,
    UploadFile,
    File,
    Form,
)
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from typing import Optional

import models
import database

from ai_pipelines import (
    text_analyzer,
    url_analyzer,
    media_analyzer,
)
import io
import re

from pypdf import PdfReader

# ============================================================
# PDF ANALYZER
# ============================================================

def analyze_pdf(file_bytes: bytes) -> dict:
    """
    Extract text from an uploaded PDF and analyze it for
    common scam indicators.
    """

    if not file_bytes:
        return {
            "risk_score": 0.0,
            "category": "Safe",
            "evidence": ["No PDF content was provided."],
            "extracted_text": ""
        }

    try:
        pdf_stream = io.BytesIO(file_bytes)
        reader = PdfReader(pdf_stream)

        extracted_pages = []

        for page_number, page in enumerate(reader.pages, start=1):
            try:
                page_text = page.extract_text()

                if page_text:
                    page_text = page_text.strip()
                    if page_text:
                        extracted_pages.append(page_text)

            except Exception as page_error:
                print(
                    f"PDF page {page_number} "
                    f"text extraction failed: {page_error}"
                )

        extracted_text = "\n".join(extracted_pages).strip()

        if not extracted_text:
            return {
                "risk_score": 10.0,
                "category": "Safe",
                "evidence": [
                    f"PDF opened successfully with "
                    f"{len(reader.pages)} page(s).",
                    "No extractable text was found in the PDF."
                ],
                "extracted_text": ""
            }

        normalized_text = (
            extracted_text
            .lower()
            .replace("\n", " ")
        )

        normalized_text = re.sub(r"\s+", " ", normalized_text).strip()

        evidence = [
            f"Successfully extracted text from "
            f"{len(reader.pages)} PDF page(s)."
        ]

        risk_score = 5.0

        scam_keywords = {
            "urgent": 8,
            "immediately": 8,
            "act now": 10,
            "action required": 10,
            "final warning": 10,
            "verify": 6,
            "verify your account": 15,
            "verify your kyc": 15,
            "kyc": 8,
            "bank": 5,
            "bank account": 10,
            "banking": 5,
            "account suspended": 15,
            "account will be suspended": 15,
            "suspended": 10,
            "suspend": 8,
            "blocked": 8,
            "locked": 8,
            "deactivated": 10,
            "otp": 12,
            "one time password": 12,
            "password": 12,
            "pin": 10,
            "cvv": 15,
            "card number": 12,
            "account number": 10,
            "payment": 7,
            "payment required": 12,
            "pay now": 12,
            "transfer": 8,
            "refund": 6,
            "prize": 7,
            "winner": 7,
            "gift card": 8,
            "click here": 8,
            "click the link": 10,
            "security alert": 8,
            "legal action": 12,
            "police": 8,
            "penalty": 8,
            "claim": 6,
        }

        matched_keywords = []

        for keyword, weight in scam_keywords.items():
            if keyword in normalized_text:
                matched_keywords.append(keyword)
                risk_score += weight

        if matched_keywords:
            evidence.append(
                "Suspicious terms detected in PDF: "
                + ", ".join(matched_keywords[:15])
                + ("..." if len(matched_keywords) > 15 else "")
            )

        urls = re.findall(
            r"https?://[^\s<>'\"]+",
            extracted_text
        )

        if urls:
            risk_score += min(15.0, len(urls) * 5.0)

            evidence.append(
                f"Detected {len(urls)} URL(s) inside the PDF."
            )

            evidence.append(
                "Detected URL: " + urls[0][:200]
            )

        sensitive_patterns = [
            "share your otp",
            "send your otp",
            "provide your otp",
            "enter your otp",
            "share otp",
            "provide otp",
            "enter otp",
            "share your password",
            "send your password",
            "provide your password",
            "enter your password",
            "share cvv",
            "provide cvv",
            "enter cvv",
            "card number",
            "internet banking password",
            "bank account number",
        ]

        sensitive_matches = [
            pattern
            for pattern in sensitive_patterns
            if pattern in normalized_text
        ]

        if sensitive_matches:
            risk_score += min(
                25.0,
                len(sensitive_matches) * 8.0
            )

            evidence.append(
                "The PDF requests sensitive financial "
                "or authentication information: "
                + ", ".join(sensitive_matches[:10])
            )

        pressure_patterns = [
            "within 24 hours",
            "within 48 hours",
            "failure to",
            "do not ignore",
            "act immediately",
            "act now",
            "avoid suspension",
            "permanent suspension",
            "otherwise your account",
            "account will be blocked",
            "account will be suspended",
        ]

        pressure_matches = [
            pattern
            for pattern in pressure_patterns
            if pattern in normalized_text
        ]

        if pressure_matches:
            risk_score += min(
                20.0,
                len(pressure_matches) * 7.0
            )

            evidence.append(
                "Pressure or threat language detected: "
                + ", ".join(pressure_matches[:10])
            )

        risk_score = min(100.0, round(risk_score, 2))

        if risk_score <= 30:
            category = "Safe"
        elif risk_score <= 60:
            category = "Suspicious"
        else:
            category = "High Risk"

        if (
            not matched_keywords
            and not urls
            and not sensitive_matches
            and not pressure_matches
        ):
            evidence.append(
                "No common scam indicators were detected "
                "in the extracted PDF text."
            )

        return {
            "risk_score": risk_score,
            "category": category,
            "evidence": evidence,
            "extracted_text": extracted_text[:5000],
        }

    except Exception as e:
        print(f"PDF analysis failed: {e}")

        return {
            "risk_score": 30.0,
            "category": "Suspicious",
            "evidence": [
                "The PDF could not be fully analyzed.",
                f"Technical reason: {str(e)}",
            ],
            "extracted_text": "",
        }
# ============================================================
# QR CODE ANALYZER
# ============================================================

def analyze_qr(file_bytes: bytes) -> dict:
    """
    Decode a QR code from an uploaded image.

    If the QR contains a URL, the existing URL analyzer
    is used.

    If it contains normal text, the existing text analyzer
    is used.
    """

    if not file_bytes:

        return {
            "risk_score": 0.0,
            "category": "Safe",
            "evidence": [
                "No QR image was provided."
            ],
        }

    try:

        import cv2
        import numpy as np

        # ----------------------------------------------------
        # Convert uploaded bytes into an OpenCV image
        # ----------------------------------------------------

        image_array = np.frombuffer(
            file_bytes,
            dtype=np.uint8
        )

        image = cv2.imdecode(
            image_array,
            cv2.IMREAD_COLOR
        )

        if image is None:

            return {
                "risk_score": 30.0,
                "category": "Suspicious",
                "evidence": [
                    "The uploaded QR image could not be decoded."
                ],
            }

        # ----------------------------------------------------
        # QR detector
        # ----------------------------------------------------

        detector = cv2.QRCodeDetector()

        decoded_text = ""

        # ----------------------------------------------------
        # Try normal QR decoding first
        # ----------------------------------------------------

        try:

            decoded_text, points, _ = detector.detectAndDecode(
                image
            )

        except Exception as decode_error:

            print(
                f"QR decoding failed: {decode_error}"
            )

        # ----------------------------------------------------
        # Try enhanced image if first attempt fails
        # ----------------------------------------------------

        if not decoded_text:

            try:

                gray = cv2.cvtColor(
                    image,
                    cv2.COLOR_BGR2GRAY
                )

                # Increase contrast
                gray = cv2.equalizeHist(
                    gray
                )

                decoded_text, points, _ = (
                    detector.detectAndDecode(
                        gray
                    )
                )

            except Exception as enhanced_error:

                print(
                    f"Enhanced QR decoding failed: "
                    f"{enhanced_error}"
                )

        # ----------------------------------------------------
        # No QR detected
        # ----------------------------------------------------

        if not decoded_text:

            return {
                "risk_score": 20.0,
                "category": "Safe",
                "evidence": [
                    "No readable QR code was detected "
                    "in the uploaded image."
                ],
            }

        decoded_text = decoded_text.strip()

        evidence = [

            "QR code detected and decoded successfully.",

            f"Decoded QR content: {decoded_text[:300]}"
        ]

        # ----------------------------------------------------
        # Check whether QR contains a URL
        # ----------------------------------------------------

        extracted_url = url_analyzer.extract_url(
            decoded_text
        )

        # ====================================================
        # QR CONTAINS URL
        # ====================================================

        if extracted_url:

            url_result = url_analyzer.analyze(
                extracted_url
            )

            qr_score = float(
                url_result.get(
                    "risk_score",
                    0.0
                )
            )

            qr_category = url_result.get(
                "category",
                "Safe"
            )

            evidence.append(
                f"QR contains URL: {extracted_url}"
            )

            for item in url_result.get(
                "evidence",
                []
            ):

                evidence.append(
                    f"URL analysis: {item}"
                )

            return {

                "risk_score": min(
                    100.0,
                    round(
                        qr_score,
                        2
                    )
                ),

                "category": qr_category,

                "evidence": evidence,

                "decoded_content": decoded_text
            }

        # ====================================================
        # QR CONTAINS NORMAL TEXT
        # ====================================================

        text_result = text_analyzer.analyze(
            decoded_text
        )

        text_score = float(
            text_result.get(
                "risk_score",
                0.0
            )
        )

        text_category = text_result.get(
            "category",
            "Safe"
        )

        for item in text_result.get(
            "evidence",
            []
        ):

            evidence.append(
                f"QR text analysis: {item}"
            )

        return {

            "risk_score": min(
                100.0,
                round(
                    text_score,
                    2
                )
            ),

            "category": text_category,

            "evidence": evidence,

            "decoded_content": decoded_text
        }

    except ImportError:

        return {

            "risk_score": 30.0,

            "category": "Suspicious",

            "evidence": [

                "QR scanning requires OpenCV and NumPy.",

                "Install them with: "
                "pip install opencv-python numpy"
            ]
        }

    except Exception as e:

        print(
            f"QR analysis failed: {e}"
        )

        return {

            "risk_score": 30.0,

            "category": "Suspicious",

            "evidence": [

                "QR analysis could not be completed.",

                f"Technical reason: {str(e)}"
            ]
        }

# ============================================================
# DATABASE
# ============================================================

models.Base.metadata.create_all(bind=database.engine)


# ============================================================
# FASTAPI APP
# ============================================================

app = FastAPI(
    title="ShieldAI API",
    description="Core API for ShieldAI Platform",
)


# ============================================================
# CORS
# ============================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# ROOT
# ============================================================

@app.get("/")
def read_root():
    return {
        "message": "Welcome to ShieldAI API"
    }


# ============================================================
# ANALYZE PAYLOAD
# ============================================================

@app.post("/api/analyze")
async def analyze_payload(
    payload_type: str = Form(...),
    text_content: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None),
    db: Session = Depends(database.get_db),
):
    """
    Unified analysis endpoint.

    Supported:
        - text
        - url
        - image
        - audio
        - video

    The frontend sends either text_content or a file.
    """

    # --------------------------------------------------------
    # Normalize payload type
    # --------------------------------------------------------

    payload_type = payload_type.lower().strip()

    # --------------------------------------------------------
    # Basic validation
    # --------------------------------------------------------

    supported_types = [
        "text",
        "url",
        "image",
        "audio",
        "video",
        "pdf",
        "qr",
    ]

    if payload_type not in supported_types:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported payload type: {payload_type}",
        )

    # --------------------------------------------------------
    # Determine what was submitted
    # --------------------------------------------------------

    content_to_analyze = (
        text_content
        if text_content
        else (file.filename if file else "unknown")
    )

    # --------------------------------------------------------
    # Default result
    # --------------------------------------------------------

    result = {
        "risk_score": 0.0,
        "category": "Safe",
        "evidence": [],
    }


    # ========================================================
    # 1. TEXT ANALYSIS
    # ========================================================

    if payload_type == "text":

        raw_text = text_content or ""

        if not raw_text.strip():
            result = {
                "risk_score": 0.0,
                "category": "Safe",
                "evidence": [
                    "No text content was provided."
                ],
            }

        else:
            result = text_analyzer.analyze(raw_text)


    # ========================================================
    # 2. URL ANALYSIS
    # ========================================================

    elif payload_type == "url":

        raw_input = text_content or ""

        # ----------------------------------------------------
        # Extract URL from whatever the user entered
        #
        # This allows both:
        #
        # https://example.com
        #
        # and:
        #
        # Your account is suspended.
        # Verify immediately:
        # https://example.com
        # ----------------------------------------------------

        extracted_url = url_analyzer.extract_url(raw_input)

        # ----------------------------------------------------
        # No URL found
        # ----------------------------------------------------

        if not extracted_url:

            result = {
                "risk_score": 0.0,
                "category": "Safe",
                "evidence": [
                    "No valid HTTP/HTTPS URL was detected in the input."
                ],
            }

        # ----------------------------------------------------
        # URL found
        # ----------------------------------------------------

        else:

            # Analyze ONLY the URL first
            url_result = url_analyzer.analyze(
                extracted_url
            )

            # Remove URL from original message
            message_without_url = raw_input.replace(
                extracted_url,
                ""
            ).strip()

            # =================================================
            # URL ONLY
            # =================================================

            if not message_without_url:

                result = url_result

            # =================================================
            # MESSAGE + URL
            # =================================================

            else:

                # Analyze the surrounding message separately
                text_result = text_analyzer.analyze(
                    message_without_url
                )

                # ------------------------------------------------
                # Combine URL + message signals
                #
                # URL = 60%
                # Message = 40%
                # ------------------------------------------------

                url_score = float(
                    url_result.get("risk_score", 0.0)
                )

                text_score = float(
                    text_result.get("risk_score", 0.0)
                )

                combined_score = (
                    url_score * 0.60
                    + text_score * 0.40
                )

                combined_score = min(
                    100.0,
                    round(combined_score, 2)
                )

                # ------------------------------------------------
                # Determine category
                # ------------------------------------------------

                if combined_score <= 25:
                    category = "Safe"

                elif combined_score <= 50:
                    category = "Suspicious"

                elif combined_score <= 75:
                    category = "High Risk"

                else:
                    category = "Critical"

                # ------------------------------------------------
                # Build explainable evidence
                # ------------------------------------------------

                evidence = []

                evidence.append(
                    f"URL detected: {extracted_url}"
                )

                # URL evidence
                for item in url_result.get(
                    "evidence",
                    []
                ):
                    evidence.append(
                        f"URL analysis: {item}"
                    )

                # Message evidence
                for item in text_result.get(
                    "evidence",
                    []
                ):
                    evidence.append(
                        f"Message analysis: {item}"
                    )

                result = {
                    "risk_score": combined_score,
                    "category": category,
                    "evidence": evidence,
                }


    # ========================================================
    # 3. IMAGE / AUDIO / VIDEO ANALYSIS
    # ========================================================

    elif payload_type in [
        "image",
        "audio",
        "video",
    ]:

        # ----------------------------------------------------
        # File is required
        # ----------------------------------------------------

        if not file:

            result = {
                "risk_score": 0.0,
                "category": "Safe",
                "evidence": [
                    "No media file was provided."
                ],
            }

        else:

            # ------------------------------------------------
            # Read uploaded file into memory
            # ------------------------------------------------

            file_bytes = await file.read()

            if not file_bytes:

                result = {
                    "risk_score": 0.0,
                    "category": "Safe",
                    "evidence": [
                        "Uploaded file is empty."
                    ],
                }

            else:

                # ------------------------------------------------
                # IMPORTANT:
                #
                # analyze_media() currently accepts:
                #
                #     payload_type
                #     file_bytes
                #
                # NOT filename.
                #
                # ------------------------------------------------

                result = media_analyzer.analyze_media(
                    payload_type,
                    file_bytes,
                )


    # ========================================================
    # 4. PDF
    # ========================================================

    elif payload_type == "pdf":

        if not file:

            result = {
                "risk_score": 0.0,
                "category": "Safe",
                "evidence": [
                    "No PDF file was provided."
                ],
                "extracted_text": ""
            }

        else:

            file_bytes = await file.read()

            result = analyze_pdf(
                file_bytes
            )


    # ========================================================
    # 5. QR CODE
    # ========================================================

    elif payload_type == "qr":

        if not file:

            result = {
                "risk_score": 0.0,
                "category": "Safe",
                "evidence": [
                    "No QR image was provided."
                ],
            }

        else:

            file_bytes = await file.read()

            if not file_bytes:

                result = {
                    "risk_score": 0.0,
                    "category": "Safe",
                    "evidence": [
                        "Uploaded QR image is empty."
                    ],
                }

            else:

                result = analyze_qr(
                    file_bytes
                )


    # ========================================================
    # NORMALIZE RESULT
    # ========================================================

    risk_score = float(
        result.get("risk_score", 0.0)
    )

    category = result.get(
        "category",
        "Safe"
    )

    evidence = result.get(
        "evidence",
        []
    )

    # Make sure evidence is always a list
    if not isinstance(evidence, list):
        evidence = [str(evidence)]

    # Keep score within 0-100
    risk_score = min(
        100.0,
        max(
            0.0,
            round(risk_score, 2)
        )
    )


    # ========================================================
    # SAVE SCAN TO DATABASE
    # ========================================================

    scan = models.ScanHistory(
        payload_type=payload_type,
        payload_content=content_to_analyze,
        risk_score=risk_score,
        risk_category=category,
        evidence=evidence,
    )

    db.add(scan)
    db.commit()
    db.refresh(scan)


    # ========================================================
    # RETURN RESULT
    # ========================================================

    return scan


# ============================================================
# SCAN HISTORY
# ============================================================

@app.get("/api/history")
def get_history(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(database.get_db),
):

    return (
        db.query(models.ScanHistory)
        .order_by(
            models.ScanHistory.timestamp.desc()
        )
        .offset(skip)
        .limit(limit)
        .all()
    )
# ============================================================
# SECURITY OVERVIEW
# ============================================================

from datetime import datetime, timedelta


@app.get("/api/security-overview")
def get_security_overview(
    db: Session = Depends(database.get_db),
):
    """
    Return real-time security statistics based on
    actual scans stored in the database.

    Includes:
        - Total scans in the last 7 days
        - Safe scans
        - Suspicious scans
        - High Risk scans
        - Critical scans
        - Daily threat volume
        - Payload category distribution
    """

    try:

        # --------------------------------------------------------
        # TIME RANGE
        # --------------------------------------------------------

        now = datetime.utcnow()

        seven_days_ago = now - timedelta(days=7)

        # --------------------------------------------------------
        # GET REAL SCANS FROM DATABASE
        # --------------------------------------------------------

        scans = (
            db.query(models.ScanHistory)
            .filter(
                models.ScanHistory.timestamp >= seven_days_ago
            )
            .order_by(
                models.ScanHistory.timestamp.asc()
            )
            .all()
        )

        # --------------------------------------------------------
        # BASIC COUNTS
        # --------------------------------------------------------

        total_scans = len(scans)

        safe_scans = sum(
            1
            for scan in scans
            if scan.risk_category == "Safe"
        )

        suspicious_scans = sum(
            1
            for scan in scans
            if scan.risk_category == "Suspicious"
        )

        high_risk_scans = sum(
            1
            for scan in scans
            if scan.risk_category == "High Risk"
        )

        critical_scans = sum(
            1
            for scan in scans
            if scan.risk_category == "Critical"
        )

        # --------------------------------------------------------
        # THREAT COUNT
        # --------------------------------------------------------

        threat_scans = (
            suspicious_scans
            + high_risk_scans
            + critical_scans
        )

        # --------------------------------------------------------
        # SYSTEM HEALTH
        #
        # Simple real-time health indicator:
        #
        # 100 when there are no threats.
        #
        # The more threat scans there are compared with
        # total scans, the lower the health becomes.
        # --------------------------------------------------------

        if total_scans == 0:

            system_health = 100

        else:

            threat_percentage = (
                threat_scans / total_scans
            ) * 100

            system_health = round(
                max(
                    0,
                    100 - threat_percentage
                )
            )

        # --------------------------------------------------------
        # THREAT VOLUME FOR LAST 7 DAYS
        # --------------------------------------------------------

        threat_volume = []

        for day_offset in range(7):

            current_day = (
                seven_days_ago
                + timedelta(days=day_offset)
            ).date()

            safe_count = 0
            threat_count = 0

            for scan in scans:

                if not scan.timestamp:
                    continue

                scan_date = scan.timestamp.date()

                if scan_date != current_day:
                    continue

                if scan.risk_category == "Safe":

                    safe_count += 1

                else:

                    threat_count += 1

            threat_volume.append(
                {
                    "name": current_day.strftime("%a"),
                    "date": current_day.isoformat(),
                    "attacks": threat_count,
                    "safe": safe_count,
                }
            )

        # --------------------------------------------------------
        # PAYLOAD CATEGORY DATA
        # --------------------------------------------------------

        category_counts = {}

        for scan in scans:

            payload_type = (
                scan.payload_type or "unknown"
            ).lower()

            payload_type = payload_type.strip()

            if not payload_type:
                payload_type = "unknown"

            category_counts[payload_type] = (
                category_counts.get(
                    payload_type,
                    0
                )
                + 1
            )

        category_data = []

        for payload_type, count in category_counts.items():

            category_data.append(
                {
                    "name": payload_type.capitalize(),
                    "count": count,
                }
            )

        # --------------------------------------------------------
        # SORT CATEGORIES
        # --------------------------------------------------------

        category_data.sort(
            key=lambda item: item["count"],
            reverse=True
        )

        # --------------------------------------------------------
        # RETURN REAL DATA
        # --------------------------------------------------------

        return {
            "system_health": system_health,

            "total_scans": total_scans,

            "safe_scans": safe_scans,

            "suspicious_scans": suspicious_scans,

            "high_risk_scans": high_risk_scans,

            "critical_scans": critical_scans,

            "threat_scans": threat_scans,

            "threat_volume": threat_volume,

            "category_data": category_data,
        }

    except Exception as e:

        print(
            f"Security overview error: {e}"
        )

        raise HTTPException(
            status_code=500,
            detail="Unable to load security overview."
        )