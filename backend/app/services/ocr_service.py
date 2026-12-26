"""Real OCR extraction & Nepal payment screenshot inconsistency analysis.

Engine priority:
1. Local Tesseract binary (if installed / configured via TESSERACT_CMD)
2. Windows native offline OCR (Windows.Media.Ocr via win_ocr.ps1 on Windows hosts)
3. Optional OCR.space REST API (if OCR_SPACE_API_KEY is set in backend/.env)

Never fabricates extracted text. Always states clearly that OCR extraction
cannot verify whether a real payment transaction occurred.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import httpx

from app.core.config import get_settings

_AMOUNT_RE = re.compile(r"(?:npr|rs\.?|रू\.?)\s*([0-9][0-9,]*(?:\.\d{1,2})?)", re.IGNORECASE)
_TXN_RE = re.compile(r"(?:txn|txnid|transaction\s*(?:id|no|ref|code)|ref(?:erence)?\s*(?:id|no|code)?)\s*[:#\-]?\s*([A-Z0-9\-]{5,32})", re.IGNORECASE)
_DATE_RE = re.compile(r"\b(\d{4}[/\-]\d{1,2}[/\-]\d{1,2}|\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4})\b")
_TIME_RE = re.compile(r"\b(\d{1,2}:\d{2}(?::\d{2})?\s*(?:am|pm)?)\b", re.IGNORECASE)
_PHONE_RE = re.compile(r"(?:\+?977[\s\-]?)?9[678]\d[\s\-]?\d{3}[\s\-]?\d{4}")
_SENDER_RE = re.compile(r"(?:from|sender|paid\s*by)\s*[:\-]\s*([^\n]{2,60})", re.IGNORECASE)
_RECIPIENT_RE = re.compile(r"(?:to|recipient|receiver|merchant|paid\s*to)\s*[:\-]\s*([^\n]{2,60})", re.IGNORECASE)

_PROVIDER_PATTERNS = {
    "eSewa": ("esewa", "e-sewa"),
    "Khalti": ("khalti",),
    "IME Pay": ("ime pay", "imepay"),
    "Fonepay": ("fonepay",),
    "ConnectIPS": ("connectips", "connect ips"),
    "Prabhu Pay": ("prabhu pay", "prabhupay"),
}

_STATUS_KEYWORDS = ("complete", "completed", "success", "successful", "paid", "pending", "failed", "processing")
_WIN_OCR_SCRIPT = Path(__file__).resolve().parent / "win_ocr.ps1"


def _find_tesseract() -> str | None:
    cfg = get_settings().tesseract_cmd.strip()
    if cfg and Path(cfg).is_file():
        return cfg
    found = shutil.which("tesseract")
    if found:
        return found
    for common in (
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
    ):
        if Path(common).is_file():
            return common
    return None


def _run_local_tesseract(image_bytes: bytes, ext: str, binary_path: str) -> dict[str, Any]:
    with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
        tmp.write(image_bytes)
        tmp_path = tmp.name
    try:
        proc = subprocess.run(
            [binary_path, tmp_path, "stdout", "--oem", "3", "--psm", "6"],
            capture_output=True,
            text=True,
            timeout=25,
        )
        if proc.returncode != 0:
            return {"status": "error", "engine": "tesseract", "text": "", "error": proc.stderr.strip()[:200] or "Tesseract returned non-zero exit status."}
        text = proc.stdout.strip()
        return {
            "status": "completed" if text else "low_confidence",
            "engine": "tesseract",
            "text": text,
            "error": None if text else "No readable text could be extracted from this image. Try a clearer screenshot.",
        }
    except Exception as exc:
        return {"status": "error", "engine": "tesseract", "text": "", "error": str(exc)[:200]}
    finally:
        Path(tmp_path).unlink(missing_ok=True)


def _run_windows_native_ocr(image_bytes: bytes, ext: str) -> dict[str, Any] | None:
    if os.name != "nt" or not _WIN_OCR_SCRIPT.is_file():
        return None
    with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
        tmp.write(image_bytes)
        tmp_path = tmp.name
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(_WIN_OCR_SCRIPT), "-ImagePath", tmp_path],
            capture_output=True,
            text=True,
            timeout=25,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        parsed = json.loads(proc.stdout.strip())
        if not parsed.get("ok"):
            return None
        text = str(parsed.get("text") or "").strip()
        return {
            "status": "completed" if len(text) >= 12 else "low_confidence",
            "engine": f"windows_ocr ({parsed.get('language', 'en')})",
            "text": text,
            "error": None if len(text) >= 12 else "Very little text could be extracted. Provide a clearer screenshot or review manually.",
        }
    except Exception:
        return None
    finally:
        Path(tmp_path).unlink(missing_ok=True)


def _run_ocr_space(image_bytes: bytes, content_type: str, api_key: str) -> dict[str, Any]:
    b64 = base64.b64encode(image_bytes).decode("ascii")
    try:
        with httpx.Client(timeout=25.0) as client:
            resp = client.post(
                "https://api.ocr.space/parse/image",
                data={
                    "apikey": api_key,
                    "base64Image": f"data:{content_type};base64,{b64}",
                    "language": "eng",
                    "OCREngine": "2",
                },
            )
        if resp.status_code != 200:
            return {"status": "error", "engine": "ocr_space", "text": "", "error": f"OCR API returned HTTP {resp.status_code}."}
        payload = resp.json()
        if payload.get("IsErroredOnProcessing"):
            msg = payload.get("ErrorMessage") or "OCR processing failed."
            return {"status": "error", "engine": "ocr_space", "text": "", "error": str(msg)[:200]}
        parsed = payload.get("ParsedResults") or []
        text = "\n".join(str(p.get("ParsedText") or "").strip() for p in parsed).strip()
        return {
            "status": "completed" if len(text) >= 12 else "low_confidence",
            "engine": "ocr_space",
            "text": text,
            "error": None if len(text) >= 12 else "No readable text found in screenshot.",
        }
    except httpx.HTTPError as exc:
        return {"status": "error", "engine": "ocr_space", "text": "", "error": f"OCR request failed: {type(exc).__name__}"}


def extract_payment_fields(raw_text: str) -> dict[str, Any]:
    """Parse structured payment fields and inconsistency cues from real OCR text."""
    lowered = raw_text.lower()
    provider = next((name for name, kws in _PROVIDER_PATTERNS.items() if any(k in lowered for k in kws)), None)
    amounts = _AMOUNT_RE.findall(raw_text)
    txn_ids = _TXN_RE.findall(raw_text)
    dates = _DATE_RE.findall(raw_text)
    times = _TIME_RE.findall(raw_text)
    phones = sorted({re.sub(r"\D", "", m) for m in _PHONE_RE.findall(raw_text)})
    senders = [m.strip() for m in _SENDER_RE.findall(raw_text)]
    recipients = [m.strip() for m in _RECIPIENT_RE.findall(raw_text)]
    statuses = [kw for kw in _STATUS_KEYWORDS if re.search(rf"\b{kw}\b", lowered)]

    inconsistencies: list[str] = []
    if not provider:
        inconsistencies.append("No recognized Nepal wallet/payment provider name was clearly detected in the extracted text.")
    if not txn_ids:
        inconsistencies.append("No clear transaction ID or reference number was found — legitimate receipts normally show one.")
    if not amounts:
        inconsistencies.append("No clear NPR/Rs. amount was detected.")
    if not dates:
        inconsistencies.append("No transaction date was detected.")
    if "pending" in statuses and any(s in statuses for s in ("complete", "completed", "success", "successful", "paid")):
        inconsistencies.append("Conflicting transaction statuses ('pending' and 'completed/success') appear in the same screenshot.")

    present_fields = sum(1 for v in (provider, amounts, txn_ids, dates, times, phones, statuses) if v)
    completeness_pct = round((present_fields / 7) * 100)

    return {
        "provider": provider,
        "amounts": amounts,
        "transaction_ids": txn_ids,
        "dates": dates,
        "times": times,
        "phones": phones,
        "senders": senders,
        "recipients": recipients,
        "visible_status": statuses,
        "inconsistencies": inconsistencies,
        "field_completeness_pct": completeness_pct,
        "present_fields_count": present_fields,
        "total_expected_fields": 7,
    }


def _estimate_ocr_confidence(text: str, fields: dict[str, Any] | None) -> int | None:
    """Estimate OCR text extraction quality (0-100) — NEVER a fraud probability."""
    if not text:
        return None
    alnum = sum(1 for ch in text if ch.isalnum())
    ratio = alnum / max(1, len(text))
    line_count = len([ln for ln in text.splitlines() if ln.strip()])
    field_bonus = (fields["present_fields_count"] * 7) if fields else 0
    score = round(min(98, 22 + min(30, line_count * 6) + min(25, ratio * 35) + field_bonus))
    return max(10, score)


def analyze_payment_screenshot(image_bytes: bytes, ext: str, content_type: str) -> dict[str, Any]:
    """Run real OCR via Tesseract, Windows Native OCR, or OCR.space and parse payment fields."""
    tesseract = _find_tesseract()
    ocr_key = get_settings().ocr_space_api_key.get_secret_value().strip()

    ocr: dict[str, Any] | None = None
    if tesseract:
        ocr = _run_local_tesseract(image_bytes, ext, tesseract)
    else:
        ocr = _run_windows_native_ocr(image_bytes, ext)
        if ocr is None and ocr_key:
            ocr = _run_ocr_space(image_bytes, content_type, ocr_key)

    if ocr is None:
        return {
            "ocr_status": "unavailable",
            "ocr_engine": None,
            "ocr_confidence": None,
            "extracted_text": "",
            "fields": None,
            "error": (
                "No OCR engine is available on this server. Install Tesseract OCR or set OCR_SPACE_API_KEY in backend/.env."
            ),
            "verification_warning": (
                "A screenshot alone cannot verify that a real payment occurred. "
                "Always confirm directly inside your official bank or digital wallet app."
            ),
        }

    text = ocr["text"]
    fields = extract_payment_fields(text) if text else None
    confidence = _estimate_ocr_confidence(text, fields)
    return {
        "ocr_status": ocr["status"],
        "ocr_engine": ocr["engine"],
        "ocr_confidence": confidence,
        "extracted_text": text,
        "fields": fields,
        "error": ocr["error"],
        "verification_warning": (
            "OCR extraction is NOT proof that a payment happened. "
            "Do not treat any eSewa, Khalti, or bank screenshot as verified without checking your official provider record."
        ),
    }
