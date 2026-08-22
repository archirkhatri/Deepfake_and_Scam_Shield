import logging
import io
import os
import tempfile
from typing import List

logger = logging.getLogger(__name__)

# ============================================================
# LAZY-LOADED MODELS
# ============================================================

_ocr_reader = None
_whisper_model = None


# ============================================================
# EASY OCR
# ============================================================

def get_ocr_reader():
    global _ocr_reader

    if _ocr_reader is None:
        try:
            import easyocr

            logger.info("Loading EasyOCR...")
            _ocr_reader = easyocr.Reader(
                ["en"],
                gpu=False
            )

            logger.info("EasyOCR loaded successfully.")

        except Exception as e:
            logger.error(f"Failed to load EasyOCR: {e}")
            return None

    return _ocr_reader


# ============================================================
# WHISPER
# ============================================================

def get_whisper_model():
    global _whisper_model

    if _whisper_model is None:
        try:
            from faster_whisper import WhisperModel

            logger.info("Loading faster-whisper model...")

            # CPU-friendly model.
            # The first run downloads the model.
            _whisper_model = WhisperModel(
                "base.en",
                device="cpu",
                compute_type="int8"
            )

            logger.info("Whisper model loaded successfully.")

        except Exception as e:
            logger.error(f"Failed to load Whisper: {e}")
            return None

    return _whisper_model


# ============================================================
# COMMON SCAM KEYWORDS
# ============================================================

SCAM_KEYWORDS = [
    "urgent",
    "immediately",
    "verify",
    "verification",
    "account",
    "suspended",
    "suspend",
    "password",
    "login",
    "otp",
    "one time password",
    "kyc",
    "bank",
    "banking",
    "payment",
    "pay now",
    "refund",
    "prize",
    "winner",
    "congratulations",
    "claim",
    "gift card",
    "crypto",
    "bitcoin",
    "investment",
    "transfer",
    "wire transfer",
    "click",
    "link",
    "security alert",
    "action required",
]


URGENCY_KEYWORDS = [
    "urgent",
    "immediately",
    "right now",
    "today",
    "within 24 hours",
    "act now",
    "action required",
    "final warning",
]


THREAT_KEYWORDS = [
    "suspended",
    "suspend",
    "blocked",
    "locked",
    "deactivated",
    "terminated",
    "penalty",
    "legal action",
    "police",
    "arrest",
]


SENSITIVE_KEYWORDS = [
    "otp",
    "password",
    "pin",
    "cvv",
    "card number",
    "bank account",
    "account number",
    "kyc",
    "verification",
]


# ============================================================
# KEYWORD HELPER
# ============================================================

def find_keywords(text: str, keywords: List[str]) -> List[str]:
    text_lower = text.lower()

    return [
        keyword
        for keyword in keywords
        if keyword.lower() in text_lower
    ]


# ============================================================
# OCR IMAGE
# ============================================================

def analyze_image(file_bytes: bytes) -> dict:
    reader = get_ocr_reader()

    evidence = []
    risk_score = 10.0

    if not reader:
        return {
            "risk_score": 50.0,
            "category": "Suspicious",
            "evidence": [
                "Image scanning engine (EasyOCR) unavailable.",
                "Unable to verify image contents."
            ]
        }

    try:
        results = reader.readtext(
            file_bytes,
            detail=0
        )

        extracted_text = " ".join(results).strip()

        evidence.append(
            f"Successfully extracted {len(extracted_text)} characters via OCR."
        )

        if not extracted_text:
            evidence.append(
                "No readable text was detected in the image."
            )

        else:
            matches = find_keywords(
                extracted_text,
                SCAM_KEYWORDS
            )

            if matches:
                risk_score += min(
                    60.0,
                    len(matches) * 15.0
                )

                evidence.append(
                    "Image contains suspicious keywords: "
                    + ", ".join(matches)
                    + "."
                )
            else:
                evidence.append(
                    "No common scam indicators were found in the extracted text."
                )

    except Exception as e:
        logger.error(f"OCR processing failed: {e}")

        risk_score += 30.0

        evidence.append(
            "Failed to process image. "
            "File may be corrupted or difficult to read."
        )

    risk_score = min(100.0, risk_score)

    if risk_score <= 30:
        category = "Safe"
    elif risk_score <= 60:
        category = "Suspicious"
    else:
        category = "High Risk"

    return {
        "risk_score": round(risk_score, 2),
        "category": category,
        "evidence": evidence
    }


# ============================================================
# VIDEO FRAME EXTRACTION + OCR
# ============================================================

def analyze_video_frames(file_bytes: bytes) -> dict:
    """
    Extract frames from the video and use EasyOCR
    to detect visible scam-related text.
    """

    try:
        import cv2
    except ImportError:
        return {
            "risk_score": 30.0,
            "evidence": [
                "OpenCV is not installed, so video frames could not be inspected."
            ]
        }

    reader = get_ocr_reader()

    if not reader:
        return {
            "risk_score": 30.0,
            "evidence": [
                "EasyOCR is unavailable, so visible video text could not be inspected."
            ]
        }

    temp_path = None

    try:
        # ----------------------------------------------------
        # Save uploaded bytes temporarily
        # ----------------------------------------------------

        with tempfile.NamedTemporaryFile(
            suffix=".mp4",
            delete=False
        ) as temp_file:

            temp_file.write(file_bytes)
            temp_path = temp_file.name

        # ----------------------------------------------------
        # Open video
        # ----------------------------------------------------

        cap = cv2.VideoCapture(temp_path)

        if not cap.isOpened():
            return {
                "risk_score": 35.0,
                "evidence": [
                    "Video could not be opened for frame analysis."
                ]
            }

        fps = cap.get(cv2.CAP_PROP_FPS)

        if not fps or fps <= 0:
            fps = 25.0

        total_frames = int(
            cap.get(cv2.CAP_PROP_FRAME_COUNT)
        )

        duration = total_frames / fps

        # Analyze approximately one frame per second.
        frame_interval = max(
            1,
            int(fps)
        )

        frame_number = 0
        analyzed_frames = 0

        all_text = []

        while True:

            success, frame = cap.read()

            if not success:
                break

            if frame_number % frame_interval == 0:

                try:
                    # Resize large frames to improve OCR speed.
                    height, width = frame.shape[:2]

                    max_width = 1280

                    if width > max_width:

                        scale = max_width / width

                        frame = cv2.resize(
                            frame,
                            (
                                int(width * scale),
                                int(height * scale)
                            )
                        )

                    results = reader.readtext(
                        frame,
                        detail=0
                    )

                    frame_text = " ".join(results).strip()

                    if frame_text:
                        all_text.append(frame_text)

                    analyzed_frames += 1

                except Exception as e:
                    logger.warning(
                        f"OCR failed for video frame: {e}"
                    )

            frame_number += 1

        cap.release()

        combined_text = " ".join(all_text)

        evidence = [
            f"Analyzed {analyzed_frames} video frames for visible text."
        ]

        if duration > 0:
            evidence.append(
                f"Video duration analyzed: {duration:.1f} seconds."
            )

        if combined_text:

            matches = find_keywords(
                combined_text,
                SCAM_KEYWORDS
            )

            if matches:

                risk_score = min(
                    70.0,
                    len(matches) * 12.0
                )

                evidence.append(
                    "Video contains suspicious on-screen keywords: "
                    + ", ".join(matches)
                    + "."
                )

            else:

                risk_score = 5.0

                evidence.append(
                    "Visible video text was inspected and "
                    "no common scam keywords were detected."
                )

        else:

            risk_score = 5.0

            evidence.append(
                "No readable text was detected in the sampled video frames."
            )

        return {
            "risk_score": risk_score,
            "evidence": evidence,
            "extracted_text": combined_text
        }

    except Exception as e:

        logger.error(
            f"Video frame analysis failed: {e}"
        )

        return {
            "risk_score": 30.0,
            "evidence": [
                "Video frame analysis could not be completed."
            ],
            "extracted_text": ""
        }

    finally:

        if temp_path and os.path.exists(temp_path):

            try:
                os.remove(temp_path)
            except Exception:
                pass


# ============================================================
# AUDIO / VIDEO SPEECH TRANSCRIPTION
# ============================================================

def transcribe_audio_file(file_bytes: bytes, suffix: str = ".wav") -> dict:
    """
    Transcribe an uploaded audio/video file using faster-whisper
    and analyze the transcript for scam indicators.
    """

    model = get_whisper_model()

    if not model:
        return {
            "risk_score": 30.0,
            "category": "Suspicious",
            "evidence": [
                "Speech-to-text model is unavailable."
            ],
            "transcript": ""
        }

    temp_path = None

    try:
        # --------------------------------------------------------
        # Save uploaded file temporarily
        # --------------------------------------------------------

        with tempfile.NamedTemporaryFile(
            suffix=suffix,
            delete=False
        ) as temp_file:

            temp_file.write(file_bytes)
            temp_file.flush()
            temp_path = temp_file.name

        logger.info(
            f"Transcribing media file: {temp_path}"
        )

        # --------------------------------------------------------
        # Transcribe
        # --------------------------------------------------------

        result = model.transcribe(
            temp_path,
            beam_size=5,
            vad_filter=True,
            condition_on_previous_text=False
        )

        # faster-whisper normally returns:
        # segments, info

        if not isinstance(result, tuple) or len(result) < 1:
            raise RuntimeError(
                "Unexpected transcription result returned by faster-whisper."
            )

        segments = result[0]

        transcript_parts = []

        for segment in segments:

            # Handle normal faster-whisper Segment objects
            if hasattr(segment, "text"):
                text = segment.text

            # Extra protection if another segment format is returned
            elif isinstance(segment, (tuple, list)) and len(segment) > 0:
                text = str(segment[-1])

            else:
                continue

            if text:
                text = str(text).strip()

                if text:
                    transcript_parts.append(text)

        transcript = " ".join(
            transcript_parts
        ).strip()

        # --------------------------------------------------------
        # No speech
        # --------------------------------------------------------

        if not transcript:

            return {
                "risk_score": 5.0,
                "category": "Safe",
                "evidence": [
                    "No speech was detected in the uploaded media."
                ],
                "transcript": ""
            }

        # --------------------------------------------------------
        # Evidence
        # --------------------------------------------------------

        evidence = [
            "Speech successfully transcribed using faster-whisper.",
            f"Transcript: {transcript[:500]}"
            + ("..." if len(transcript) > 500 else "")
        ]

        # --------------------------------------------------------
        # Scam keyword analysis
        # --------------------------------------------------------

        scam_matches = find_keywords(
            transcript,
            SCAM_KEYWORDS
        )

        urgency_matches = find_keywords(
            transcript,
            URGENCY_KEYWORDS
        )

        threat_matches = find_keywords(
            transcript,
            THREAT_KEYWORDS
        )

        sensitive_matches = find_keywords(
            transcript,
            SENSITIVE_KEYWORDS
        )

        # --------------------------------------------------------
        # Calculate risk
        # --------------------------------------------------------

        risk_score = 5.0

        if scam_matches:

            risk_score += min(
                40.0,
                len(scam_matches) * 10.0
            )

            evidence.append(
                "Speech contains suspicious keywords: "
                + ", ".join(scam_matches)
                + "."
            )

        if urgency_matches:

            risk_score += min(
                20.0,
                len(urgency_matches) * 10.0
            )

            evidence.append(
                "Speech creates urgency or pressure: "
                + ", ".join(urgency_matches)
                + "."
            )

        if threat_matches:

            risk_score += min(
                20.0,
                len(threat_matches) * 10.0
            )

            evidence.append(
                "Speech contains threatening account consequences: "
                + ", ".join(threat_matches)
                + "."
            )

        if sensitive_matches:

            risk_score += min(
                20.0,
                len(sensitive_matches) * 10.0
            )

            evidence.append(
                "Speech references sensitive information: "
                + ", ".join(sensitive_matches)
                + "."
            )

        risk_score = min(
            100.0,
            round(risk_score, 2)
        )

        # --------------------------------------------------------
        # Category
        # --------------------------------------------------------

        if risk_score <= 30:
            category = "Safe"

        elif risk_score <= 60:
            category = "Suspicious"

        else:
            category = "High Risk"

        # --------------------------------------------------------
        # Final evidence
        # --------------------------------------------------------

        if not scam_matches and not urgency_matches \
                and not threat_matches and not sensitive_matches:

            evidence.append(
                "No common scam indicators were detected "
                "in the transcribed speech."
            )

        return {
            "risk_score": risk_score,
            "category": category,
            "evidence": evidence,
            "transcript": transcript
        }

    except Exception as e:

        logger.exception(
            f"Speech transcription failed: {e}"
        )

        return {
            "risk_score": 30.0,
            "category": "Suspicious",
            "evidence": [
                "Speech transcription could not be completed.",
                f"Technical reason: {str(e)}"
            ],
            "transcript": ""
        }

    finally:

        if temp_path and os.path.exists(temp_path):

            try:
                os.remove(temp_path)

            except Exception:
                pass


# ============================================================
# AUDIO ANALYZER
# ============================================================

def analyze_audio(file_bytes: bytes) -> dict:
    """
    Analyze uploaded audio files.

    The current frontend is uploading WAV files, so WAV is used
    as the temporary file extension.
    """

    if not file_bytes:

        return {
            "risk_score": 0.0,
            "category": "Safe",
            "evidence": [
                "No audio file was provided."
            ],
            "transcript": ""
        }

    logger.info(
        "Starting audio analysis..."
    )

    result = transcribe_audio_file(
        file_bytes,
        suffix=".wav"
    )

    return result


# ============================================================
# VIDEO SPEECH ANALYSIS
# ============================================================

def analyze_video_audio(file_bytes: bytes) -> dict:
    """
    Extract and analyze speech from a video using faster-whisper.
    """

    if not file_bytes:

        return {
            "risk_score": 0.0,
            "category": "Safe",
            "evidence": [
                "No video file was provided."
            ],
            "transcript": ""
        }

    logger.info(
        "Starting video speech analysis..."
    )

    result = transcribe_audio_file(
        file_bytes,
        suffix=".mp4"
    )

    return result


# ============================================================
# VIDEO ANALYZER
# ============================================================

def analyze_video(file_bytes: bytes) -> dict:

    if not file_bytes:

        return {
            "risk_score": 0.0,
            "category": "Safe",
            "evidence": [
                "No video file was provided."
            ]
        }

    evidence = []

    # --------------------------------------------------------
    # 1. Analyze visible frames
    # --------------------------------------------------------

    frame_result = analyze_video_frames(
        file_bytes
    )

    frame_score = frame_result.get(
        "risk_score",
        0.0
    )

    evidence.extend(
        frame_result.get(
            "evidence",
            []
        )
    )

    # --------------------------------------------------------
    # 2. Analyze spoken audio
    # --------------------------------------------------------

    audio_result = analyze_video_audio(
        file_bytes
    )

    audio_score = audio_result.get(
        "risk_score",
        0.0
    )

    evidence.extend(
        audio_result.get(
            "evidence",
            []
        )
    )

    # --------------------------------------------------------
    # 3. Combine signals
    # --------------------------------------------------------

    if frame_score > 0 and audio_score > 0:

        combined_score = (
            frame_score * 0.45
            + audio_score * 0.55
        )

    elif frame_score > 0:

        combined_score = frame_score

    else:

        combined_score = audio_score

    combined_score = min(
        100.0,
        round(combined_score, 2)
    )

    # --------------------------------------------------------
    # 4. Category
    # --------------------------------------------------------

    if combined_score <= 30:

        category = "Safe"

    elif combined_score <= 60:

        category = "Suspicious"

    else:

        category = "High Risk"

    # --------------------------------------------------------
    # 5. Final explanation
    # --------------------------------------------------------

    if category == "Safe":

        evidence.append(
            "No strong scam indicators were detected "
            "in the available video text or speech."
        )

    elif category == "Suspicious":

        evidence.append(
            "Multiple indicators were detected, "
            "but the evidence does not conclusively "
            "indicate a scam."
        )

    else:

        evidence.append(
            "Multiple high-risk indicators were detected "
            "across the video's visual text and/or speech."
        )

    return {
        "risk_score": combined_score,
        "category": category,
        "evidence": evidence
    }


# ============================================================
# MAIN MEDIA DISPATCHER
# ============================================================

def analyze_media(
    payload_type: str,
    file_bytes: bytes
) -> dict:

    # --------------------------------------------------------
    # IMAGE
    # --------------------------------------------------------

    if payload_type == "image":

        return analyze_image(
            file_bytes
        )

    # --------------------------------------------------------
    # AUDIO
    # --------------------------------------------------------

    elif payload_type == "audio":

        logger.info(
            "Audio payload received. "
            "Starting audio analysis..."
        )

        return analyze_audio(
            file_bytes
        )

    # --------------------------------------------------------
    # VIDEO
    # --------------------------------------------------------

    elif payload_type == "video":

        logger.info(
            "Video payload received. "
            "Starting video analysis..."
        )

        return analyze_video(
            file_bytes
        )

    # --------------------------------------------------------
    # UNSUPPORTED
    # --------------------------------------------------------

    return {
        "risk_score": 50.0,
        "category": "Suspicious",
        "evidence": [
            "Unsupported media type for analysis."
        ]
    }