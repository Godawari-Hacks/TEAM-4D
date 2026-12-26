"""SSRF-safe real URL analyzer with redirect tracing, TLS/header inspection, and optional threat-intel hooks."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from app.core.config import get_settings

_MAX_REDIRECTS = 5
_MAX_BODY_BYTES = 256 * 1024  # Read at most 256 KB for <title> metadata
_TIMEOUT_SECONDS = 7.0
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

_URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "shorturl.at", "cutt.ly", "ow.ly", "goo.gl",
}
_SUSPICIOUS_TLDS = {".zip", ".mov", ".top", ".xyz", ".click", ".gq", ".tk", ".ml", ".cf", ".ga", ".rest"}
_IMPERSONATION_KEYWORDS = (
    "esewa", "khalti", "imepay", "fonepay", "connectips", "nrb", "nepalbank",
    "nabil", "nic-asia", "globalime", "customs", "parcel", "courier", "kyc", "verify", "secure-login",
)


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _resolve_and_check_host(hostname: str) -> tuple[bool, list[str], str | None]:
    """Resolve hostname DNS and block all non-public IP addresses to prevent SSRF."""
    lower = hostname.lower().rstrip(".")
    if lower in {"localhost", "metadata.google.internal"} or lower.endswith(".local"):
        return False, [], "Blocked local or internal hostname (SSRF protection)."

    try:
        addr_info = socket.getaddrinfo(lower, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False, [], "Hostname could not be resolved via DNS."

    ips = sorted({info[4][0] for info in addr_info if info[4]})
    if not ips:
        return False, [], "No IP addresses returned by DNS."

    for ip in ips:
        if not _is_public_ip(ip):
            return False, ips, f"Blocked non-public IP address ({ip}) for SSRF protection."

    return True, ips, None


def _check_threat_intel(url: str) -> dict[str, Any]:
    """Query configured threat-intelligence APIs honestly; never fake results."""
    settings = get_settings()
    gsb_key = settings.google_safe_browsing_api_key.get_secret_value().strip()
    vt_key = settings.virustotal_api_key.get_secret_value().strip()

    checks: list[dict[str, Any]] = []

    if gsb_key:
        try:
            with httpx.Client(timeout=6.0) as client:
                resp = client.post(
                    f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={gsb_key}",
                    json={
                        "client": {"clientId": "cyberchino-nepal", "clientVersion": "1.0"},
                        "threatInfo": {
                            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                            "platformTypes": ["ANY_PLATFORM"],
                            "threatEntryTypes": ["URL"],
                            "threatEntries": [{"url": url}],
                        },
                    },
                )
            if resp.status_code == 200:
                matches = resp.json().get("matches", [])
                checks.append({
                    "provider": "Google Safe Browsing",
                    "status": "matched" if matches else "no_match",
                    "threats": [m.get("threatType") for m in matches],
                })
            else:
                checks.append({
                    "provider": "Google Safe Browsing",
                    "status": "error",
                    "detail": f"HTTP {resp.status_code}",
                })
        except httpx.HTTPError as exc:
            checks.append({"provider": "Google Safe Browsing", "status": "error", "detail": str(exc)[:120]})
    else:
        checks.append({
            "provider": "Google Safe Browsing",
            "status": "not_configured",
            "detail": "Set GOOGLE_SAFE_BROWSING_API_KEY in backend/.env to enable.",
        })

    if vt_key:
        checks.append({
            "provider": "VirusTotal",
            "status": "configured_not_queried",
            "detail": "API key present; URL scan quota endpoint not invoked in quick check.",
        })
    else:
        checks.append({
            "provider": "VirusTotal",
            "status": "not_configured",
            "detail": "Set VIRUSTOTAL_API_KEY in backend/.env to enable.",
        })

    return {
        "any_configured": bool(gsb_key),
        "threat_detected": any(c.get("status") == "matched" for c in checks),
        "checks": checks,
    }


def analyze_url(raw_url: str) -> dict[str, Any]:
    """Perform SSRF-safe structural, DNS, TLS, redirect, metadata, and threat-intel URL analysis."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("Enter a website address starting with http:// or https://.")

    parsed = urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Enter a valid website address starting with http:// or https://.")

    hostname = parsed.hostname.lower().rstrip(".")
    signals: list[dict[str, str]] = []
    warnings_count = 0

    def add_signal(severity: str, code: str, message: str) -> None:
        nonlocal warnings_count
        signals.append({"severity": severity, "code": code, "message": message})
        if severity in {"medium", "high"}:
            warnings_count += 1

    # Structural heuristics
    if parsed.scheme == "http":
        add_signal("medium", "no_https", "URL uses HTTP instead of HTTPS — traffic is not encrypted.")
    if parsed.username or parsed.password:
        add_signal("high", "embedded_credentials", "URL contains embedded userinfo (@) before the host, a common phishing obfuscation.")
    if hostname.startswith("xn--") or ".xn--" in hostname:
        add_signal("medium", "punycode", "Hostname uses punycode (internationalized labels) which can mimic familiar domains.")
    try:
        ipaddress.ip_address(hostname)
        add_signal("medium", "raw_ip", "Host is a raw IP address instead of a registered domain name.")
    except ValueError:
        pass
    if parsed.port and not ((parsed.scheme == "http" and parsed.port == 80) or (parsed.scheme == "https" and parsed.port == 443)):
        add_signal("low", "non_default_port", f"URL uses non-default port {parsed.port}.")
    if hostname.count(".") >= 4:
        add_signal("low", "deep_subdomain", "Hostname has many subdomain levels — verify the true registered domain.")
    if len(cleaned) > 140:
        add_signal("low", "long_url", "Unusually long URL — check carefully for hidden parameters or redirection.")
    if hostname in _URL_SHORTENERS:
        add_signal("medium", "url_shortener", "URL uses a link shortener that hides the final destination.")
    if any(hostname.endswith(tld) for tld in _SUSPICIOUS_TLDS):
        add_signal("low", "uncommon_tld", "Domain uses a top-level domain frequently abused in phishing campaigns.")

    matched_keywords = [kw for kw in _IMPERSONATION_KEYWORDS if kw in hostname]
    if matched_keywords:
        add_signal(
            "low",
            "brand_keyword",
            f"Hostname includes sensitive service keyword(s): {', '.join(matched_keywords)}. Confirm you are on the official domain.",
        )

    # DNS & SSRF-safe live inspection
    redirects: list[str] = []
    final_url = cleaned
    final_host = hostname
    status_code: int | None = None
    content_type: str | None = None
    page_title: str | None = None
    tls_valid: bool | None = None
    inspection_status = "completed"
    inspection_error: str | None = None

    current_url = cleaned
    is_public, resolved_ips, dns_error = _resolve_and_check_host(hostname)
    if not is_public:
        inspection_status = "blocked_or_unresolved"
        inspection_error = dns_error
    else:
        try:
            with httpx.Client(timeout=_TIMEOUT_SECONDS, follow_redirects=False, verify=True, headers={"User-Agent": "CyberchinoNepal-URLChecker/1.0"}) as client:
                for _hop in range(_MAX_REDIRECTS + 1):
                    cur_parsed = urlsplit(current_url)
                    if cur_parsed.scheme not in {"http", "https"} or not cur_parsed.hostname:
                        inspection_status = "blocked_redirect"
                        inspection_error = "Redirect pointed to an unsupported URL scheme."
                        break
                    ok, _, hop_err = _resolve_and_check_host(cur_parsed.hostname)
                    if not ok:
                        inspection_status = "blocked_redirect"
                        inspection_error = hop_err
                        break

                    with client.stream("GET", current_url) as resp:
                        status_code = resp.status_code
                        content_type = resp.headers.get("content-type", "")
                        if cur_parsed.scheme == "https":
                            tls_valid = True

                        if status_code in {301, 302, 303, 307, 308}:
                            location = resp.headers.get("location")
                            if not location:
                                break
                            next_url = urljoin(current_url, location)
                            redirects.append(next_url)
                            current_url = next_url
                            final_url = next_url
                            final_host = (urlsplit(next_url).hostname or final_host).lower()
                            continue

                        final_url = current_url
                        final_host = cur_parsed.hostname.lower().rstrip(".")
                        if "text/html" in content_type.lower():
                            body = b""
                            for chunk in resp.iter_bytes():
                                body += chunk
                                if len(body) >= _MAX_BODY_BYTES:
                                    break
                            text = body.decode("utf-8", errors="ignore")
                            m = _TITLE_RE.search(text)
                            if m:
                                page_title = re.sub(r"\s+", " ", m.group(1)).strip()[:140]
                        break
        except ssl.SSLError as exc:
            tls_valid = False
            inspection_status = "tls_error"
            inspection_error = f"TLS certificate verification failed: {str(exc)[:140]}"
            add_signal("high", "invalid_tls", "HTTPS certificate could not be verified.")
        except httpx.HTTPError as exc:
            inspection_status = "unreachable"
            inspection_error = f"Could not reach destination: {type(exc).__name__}"

    if len(redirects) >= 3:
        add_signal("medium", "redirect_chain", f"URL followed {len(redirects)} redirects before stopping.")
    if redirects and final_host != hostname:
        add_signal("low", "cross_domain_redirect", f"URL redirected from {hostname} to {final_host}.")

    threat_intel = _check_threat_intel(final_url)
    if threat_intel["threat_detected"]:
        add_signal("high", "threat_intel_hit", "Configured threat-intelligence service flagged this URL.")

    # Risk classification based strictly on observed signals (no fake percentages)
    high_count = sum(1 for s in signals if s["severity"] == "high")
    med_count = sum(1 for s in signals if s["severity"] == "medium")
    if threat_intel["threat_detected"] or high_count >= 2:
        risk_level = "critical" if threat_intel["threat_detected"] and high_count >= 1 else "high"
    elif high_count == 1 or med_count >= 2:
        risk_level = "high" if high_count == 1 else "medium"
    elif med_count == 1 or signals:
        risk_level = "low"
    else:
        risk_level = "unknown"

    recommendations = [
        "Verify the domain spelling carefully against the official organization website.",
        "Never enter OTPs, wallet PINs, or passwords after following an unexpected link.",
    ]
    if risk_level in {"high", "critical"}:
        recommendations.insert(0, "Avoid opening or submitting any information to this URL.")
    if not threat_intel["any_configured"]:
        recommendations.append("External threat-intelligence feeds are not configured — treat 'no suspicious signals' as incomplete, not verified safe.")

    return {
        "normalized_url": cleaned,
        "hostname": hostname,
        "final_url": final_url,
        "final_hostname": final_host,
        "scheme": parsed.scheme,
        "resolved_ips": resolved_ips,
        "inspection_status": inspection_status,
        "inspection_error": inspection_error,
        "http_status": status_code,
        "content_type": content_type,
        "page_title": page_title,
        "tls_valid": tls_valid,
        "redirects": redirects,
        "signals": signals,
        "threat_intel": threat_intel,
        "risk_level": risk_level,
        "recommendations": recommendations,
        "safety_note": (
            "No suspicious signals found does NOT mean a website is verified safe. "
            "New phishing domains frequently look normal and evade automated checks."
        ),
    }
