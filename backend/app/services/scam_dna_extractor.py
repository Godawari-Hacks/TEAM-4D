"""Rule-based, transparent Scam DNA extractor (regex + normalization, no external AI)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

EXTRACTION_VERSION = "v1"

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b")
_URL_RE = re.compile(r"\b(?:https?://|www\.)[^\s<>\"'()]+", re.IGNORECASE)
_BARE_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
    r"(?:example|com|net|org|np|info|xyz|top|click|shop|link|site|online|co|io|app|me)\b",
    re.IGNORECASE,
)
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?977[\s\-]?)?(?:9[678]\d[\s\-]?\d{3}[\s\-]?\d{4}|0\d{1,2}[\s\-]?\d{6,7}|\+\d{1,3}[\s\-]?\d{6,14})(?!\w)")
_PAYMENT_HANDLE_RE = re.compile(
    r"\b(?:(?P<kind>esewa|khalti|imepay|ime\s*pay|fonepay|connectips|wallet|upi|bank|acct|account)\s*[:#=\-]\s*(?P<val>[A-Za-z0-9._@\-]{4,48}))",
    re.IGNORECASE,
)
_GENERIC_HANDLE_RE = re.compile(r"\b(?:wallet|pay|acct|demo\-wallet|demo\-acct)-[a-z0-9\-]{2,32}\b", re.IGNORECASE)
_DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
_LATIN_RE = re.compile(r"[A-Za-z]{2,}")

_PAYMENT_METHOD_RULES: dict[str, tuple[str, ...]] = {
    "digital_wallet": ("esewa", "khalti", "ime pay", "imepay", "wallet", "prabhu pay"),
    "qr_payment": ("qr", "scan to pay", "scan code", "refund qr"),
    "bank_transfer": ("bank", "connectips", "fonepay", "account number", "acct", "wire transfer", "swift", "ibft"),
    "crypto": ("usdt", "bitcoin", "btc", "crypto", "binance", "trc20"),
    "card": ("debit card", "credit card", "cvv", "atm pin", "card number"),
    "advance_fee": ("deposit", "registration fee", "clearance fee", "processing fee", "refundable fee"),
}

_ORGANIZATION_RULES: dict[str, tuple[str, ...]] = {
    "courier_service": ("courier", "parcel", "delivery", "customs", "package", "tracking", "post office", "cargo"),
    "digital_wallet_provider": ("esewa", "khalti", "ime pay", "imepay", "digital wallet", "wallet kyc"),
    "bank": ("bank", "connectips", "fonepay", "mobile banking", "atm", "nrb", "branch"),
    "telecom_operator": ("ntc", "ncell", "sim card", "telecom", "sim block", "sim kyc"),
    "government_agency": ("tax", "ird", "police", "cyber bureau", "ministry", "embassy", "government", "visa"),
    "ecommerce_marketplace": ("marketplace", "daraz", "hamrobazar", "buyer", "seller", "refund", "order"),
    "employer_recruiter": ("remote job", "micro-task", "microtask", "daily payout", "part-time", "recruiter", "hr team", "telegram task"),
}

_AUDIENCE_RULES: dict[str, tuple[str, ...]] = {
    "online_shoppers": ("parcel", "delivery", "order", "courier", "customs", "package", "tracking"),
    "wallet_users": ("wallet", "esewa", "khalti", "ime pay", "imepay", "kyc", "qr"),
    "marketplace_sellers": ("buyer", "seller", "marketplace", "hamrobazar", "refund qr", "listing"),
    "job_seekers": ("job", "task", "hiring", "salary", "recruiter", "part-time", "commission", "daily payout"),
    "bank_customers": ("bank", "account", "atm", "debit", "credit", "otp", "connectips", "mobile banking"),
    "investors": ("investment", "crypto", "guaranteed return", "profit", "trading", "usdt"),
}

_TACTIC_RULES: dict[str, tuple[str, ...]] = {
    "urgency": ("urgent", "immediately", "asap", "within 24", "within 2", "hurry", "today only", "last chance", "right now", "deadline"),
    "account_freeze_threat": ("suspend", "blocked", "freeze", "deactivate", "expire", "locked", "terminated", "kyc"),
    "authority_impersonation": ("official", "customs", "police", "officer", "agent", "representative", "verified team", "security team", "department"),
    "small_fee_lure": ("small fee", "clearance fee", "redelivery fee", "verification fee", "release fee", "rs. ", "npr "),
    "advance_fee": ("deposit", "refundable", "registration fee", "unlock payout", "top up", "recharge first"),
    "reward_lure": ("won", "winner", "prize", "lottery", "guaranteed", "bonus", "daily payout", "double your"),
    "otp_request": ("otp", "one-time password", "verification code", "pin", "cvv", "mpin"),
    "credential_harvest": ("login", "sign in", "password", "verify account", "update kyc", "form link"),
    "reverse_payment_qr": ("refund qr", "scan to receive", "scan qr", "enter pin to receive"),
    "social_proof": ("others earned", "group members", "screenshot proof", "testimonials", "already paid"),
    "shortened_link": ("bit.ly", "tinyurl", "short link", "t.co", "rb.gy", "is.gd"),
    "secrecy_pressure": ("don't tell", "do not share", "keep private", "confidential"),
}

_CHANNEL_MAP: dict[str, str] = {
    "sms": "sms",
    "text": "sms",
    "phone call": "phone_call",
    "call": "phone_call",
    "phone": "phone_call",
    "website": "website",
    "web": "website",
    "messaging app": "messaging_app",
    "whatsapp": "messaging_app",
    "viber": "messaging_app",
    "telegram": "messaging_app",
    "social media": "social_media",
    "facebook": "social_media",
    "instagram": "social_media",
    "tiktok": "social_media",
    "email": "email",
}

_CATEGORY_CANONICAL: dict[str, str] = {
    "phishing": "Phishing",
    "impersonation": "Impersonation",
    "advance fee": "Advance fee",
    "marketplace": "Marketplace",
    "investment": "Investment",
    "job scam": "Job scam",
    "lottery": "Lottery / Prize",
    "other": "Other",
}


def normalize_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    if digits.startswith("977") and len(digits) == 13:
        return f"+{digits}"
    if len(digits) == 10 and digits[:2] in {"96", "97", "98"}:
        return f"+977{digits}"
    if raw.strip().startswith("+") and 8 <= len(digits) <= 15:
        return f"+{digits}"
    return digits


def normalize_domain(raw: str) -> str | None:
    cleaned = raw.strip().rstrip(".,;:!?)]}>\"'").lower()
    if not cleaned:
        return None
    if cleaned.startswith(("http://", "https://")):
        host = (urlsplit(cleaned).hostname or "").lower()
    elif cleaned.startswith("www."):
        host = (urlsplit(f"https://{cleaned}").hostname or "").lower()
    else:
        host = cleaned.split("/", 1)[0].split(":", 1)[0].lower()
    if host.startswith("www."):
        host = host[4:]
    if "." not in host or len(host) < 4:
        return None
    return host


def normalize_payment_id(kind: str, value: str) -> str:
    norm_kind = re.sub(r"\s+", "_", kind.strip().lower())
    if norm_kind in {"imepay", "ime_pay", "esewa", "khalti", "fonepay", "connectips"}:
        norm_kind = "wallet"
    elif norm_kind in {"acct", "account", "bank"}:
        norm_kind = "bank"
    norm_val = value.strip().rstrip(".,;:!?)]}").lower()
    return f"{norm_kind}:{norm_val}"


def _dedupe_sorted(items: list[str]) -> list[str]:
    return sorted({item for item in items if item})


def detect_language(text: str) -> str:
    has_deva = bool(_DEVANAGARI_RE.search(text))
    has_latin = bool(_LATIN_RE.search(text))
    if has_deva and has_latin:
        return "Nepali / English"
    if has_deva:
        return "Nepali"
    return "English"


def normalize_channel(platform: str | None) -> str:
    if not platform:
        return "other"
    lowered = platform.strip().lower()
    for key, canonical in _CHANNEL_MAP.items():
        if key in lowered:
            return canonical
    return "other"


def extract_scam_dna(
    *,
    title: str,
    scam_type: str,
    platform: str | None,
    description: str,
    suspicious_identifiers: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Extract normalized, structured Scam DNA attributes from a report."""
    combined = f"{title}\n{description}"
    lowered = combined.lower()
    extra = suspicious_identifiers or {}

    # Emails first so we don't double-count email domains as standalone web domains.
    emails = [match.group(0).lower() for match in _EMAIL_RE.finditer(combined)]
    for val in extra.get("emails", []) if isinstance(extra.get("emails"), list) else []:
        if isinstance(val, str) and "@" in val:
            emails.append(val.strip().lower())
    email_set = set(emails)

    # URLs & domains
    urls: list[str] = []
    domains: list[str] = []
    for match in _URL_RE.finditer(combined):
        raw_url = match.group(0).rstrip(".,;:!?)]}>\"'")
        normalized_url = raw_url if raw_url.lower().startswith(("http://", "https://")) else f"https://{raw_url}"
        urls.append(normalized_url)
        dom = normalize_domain(normalized_url)
        if dom:
            domains.append(dom)

    # Remove email spans before scanning bare domains
    text_no_emails = _EMAIL_RE.sub(" ", combined)
    for match in _BARE_DOMAIN_RE.finditer(text_no_emails):
        dom = normalize_domain(match.group(0))
        if dom and dom not in email_set:
            domains.append(dom)
    for val in extra.get("domains", []) if isinstance(extra.get("domains"), list) else []:
        if isinstance(val, str):
            dom = normalize_domain(val)
            if dom:
                domains.append(dom)

    # Phone numbers
    phones: list[str] = []
    for match in _PHONE_RE.finditer(combined):
        norm = normalize_phone(match.group(0))
        if 8 <= len(re.sub(r"\D", "", norm)) <= 15:
            phones.append(norm)
    for val in extra.get("phones", []) if isinstance(extra.get("phones"), list) else []:
        if isinstance(val, str):
            norm = normalize_phone(val)
            if 8 <= len(re.sub(r"\D", "", norm)) <= 15:
                phones.append(norm)

    # Payment identifiers
    payment_ids: list[str] = []
    for match in _PAYMENT_HANDLE_RE.finditer(combined):
        payment_ids.append(normalize_payment_id(match.group("kind"), match.group("val")))
    for match in _GENERIC_HANDLE_RE.finditer(combined):
        raw_handle = match.group(0).lower()
        prefix = "bank" if "acct" in raw_handle else "wallet"
        payment_ids.append(f"{prefix}:{raw_handle}")
    for val in extra.get("payment_ids", []) if isinstance(extra.get("payment_ids"), list) else []:
        if isinstance(val, str) and val.strip():
            payment_ids.append(val.strip().lower())

    # Rule-based classifications
    payment_methods = [method for method, kws in _PAYMENT_METHOD_RULES.items() if any(k in lowered for k in kws)]
    organizations = [org for org, kws in _ORGANIZATION_RULES.items() if any(k in lowered for k in kws)]
    audiences = [aud for aud, kws in _AUDIENCE_RULES.items() if any(k in lowered for k in kws)]
    tactics = [tac for tac, kws in _TACTIC_RULES.items() if any(k in lowered for k in kws)]

    # Canonical category
    scam_key = (scam_type or "").strip().lower()
    category = _CATEGORY_CANONICAL.get(scam_key)
    if not category:
        if any(k in lowered for k in ("otp", "phish", "link", "login")):
            category = "Phishing"
        elif any(k in lowered for k in ("impersonat", "kyc", "official")):
            category = "Impersonation"
        elif any(k in lowered for k in ("deposit", "advance fee", "task")):
            category = "Advance fee"
        elif any(k in lowered for k in ("buyer", "seller", "marketplace", "refund")):
            category = "Marketplace"
        else:
            category = scam_type.strip() or "Other"

    return {
        "category": category,
        "target_audience": audiences[0] if audiences else "general_public",
        "impersonation_type": organizations[0] if organizations else None,
        "manipulation_tactics": _dedupe_sorted(tactics),
        "language": detect_language(combined),
        "extraction_version": EXTRACTION_VERSION,
        "extracted_indicators": {
            "phones": _dedupe_sorted(phones),
            "urls": _dedupe_sorted(urls),
            "domains": _dedupe_sorted(domains),
            "emails": _dedupe_sorted(emails),
            "payment_ids": _dedupe_sorted(payment_ids),
            "payment_methods": _dedupe_sorted(payment_methods),
            "organizations": _dedupe_sorted(organizations),
            "audiences": _dedupe_sorted(audiences) or ["general_public"],
            "channel": normalize_channel(platform),
        },
    }
