"""SSRF-safe real URL analyzer with RDAP, DNS/hosting, TLS, redirect tracing, query/structure checks, and threat-intel hooks."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import re
import socket
import ssl
from typing import Any
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx

from app.core.config import get_settings

_MAX_REDIRECTS = 5
_MAX_BODY_BYTES = 256 * 1024  # Read at most 256 KB for <title> metadata
_TIMEOUT_SECONDS = 7.0
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_NUMERIC_MIRROR_RE = re.compile(r"^[a-z0-9]*[a-z]+[-_]\d{3,}$|^[a-z]+\d{4,}$")
_CLICKUNDER_TOKENS = ("clickunder", "popunder", "pop_under", "directlink")
_SECOND_LEVEL_CCTLDS = {"co.uk", "org.uk", "com.np", "org.np", "gov.np", "edu.np", "net.np", "com.au", "co.in", "com.br"}

_URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "shorturl.at", "cutt.ly", "ow.ly", "goo.gl",
}
_SUSPICIOUS_TLDS = {".zip", ".mov", ".top", ".xyz", ".click", ".gq", ".tk", ".ml", ".cf", ".ga", ".rest"}
_IMPERSONATION_KEYWORDS = (
    "esewa", "khalti", "imepay", "fonepay", "connectips", "nrb", "nepalbank",
    "nabil", "nic-asia", "globalime", "customs", "parcel", "courier", "kyc", "verify", "secure-login",
)


def _canonical_host(host: str) -> str:
    h = host.lower().rstrip(".")
    return h[4:] if h.startswith("www.") else h


def _registrable_domain(host: str) -> str:
    h = _canonical_host(host)
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    if ".".join(parts[-2:]) in _SECOND_LEVEL_CCTLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_same_site(host_a: str, host_b: str) -> bool:
    a = _canonical_host(host_a)
    b = _canonical_host(host_b)
    if a == b:
        return True
    return a.endswith(f".{b}") or b.endswith(f".{a}")


def _extract_vcard_fn(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn" and isinstance(item[3], str):
            return item[3].strip() or None
    return None


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def _fetch_rdap_domain(hostname: str) -> dict[str, Any]:
    """Query public RDAP for domain registration age and registrar without fabricating missing fields."""
    try:
        ipaddress.ip_address(hostname)
        return {"status": "not_applicable", "detail": "Raw IP address has no domain RDAP record."}
    except ValueError:
        pass

    domain = _registrable_domain(hostname)
    try:
        with httpx.Client(timeout=5.0, follow_redirects=True, verify=True) as client:
            resp = client.get(f"https://rdap.org/domain/{domain}", headers={"Accept": "application/rdap+json, application/json"})
        if resp.status_code != 200:
            return {"status": "unavailable", "domain": domain, "detail": f"RDAP returned HTTP {resp.status_code}."}
        data = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        return {"status": "error", "domain": domain, "detail": f"RDAP lookup failed: {type(exc).__name__}"}

    reg_dt = None
    exp_dt = None
    for ev in data.get("events") or []:
        action = (ev.get("eventAction") or "").lower()
        if action == "registration" and reg_dt is None:
            reg_dt = _parse_iso_dt(ev.get("eventDate"))
        elif action == "expiration" and exp_dt is None:
            exp_dt = _parse_iso_dt(ev.get("eventDate"))

    registrar = None
    for ent in data.get("entities") or []:
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "registrar" in roles:
            registrar = _extract_vcard_fn(ent) or ent.get("handle")
            if registrar:
                break

    age_days = None
    if reg_dt is not None:
        age_days = max(0, (datetime.now(timezone.utc) - reg_dt.astimezone(timezone.utc)).days)

    return {
        "status": "completed",
        "domain": data.get("ldhName") or domain,
        "registration_date": reg_dt.isoformat() if reg_dt else None,
        "expiration_date": exp_dt.isoformat() if exp_dt else None,
        "domain_age_days": age_days,
        "registrar": registrar,
        "rdap_status": data.get("status") or [],
    }


def _fetch_hosting_info(ips: list[str]) -> dict[str, Any]:
    """Inspect reverse DNS and RDAP network/hosting metadata for the primary resolved public IP."""
    if not ips:
        return {"status": "unavailable", "detail": "No public IP resolved."}
    primary_ip = ips[0]
    reverse_dns = None
    try:
        reverse_dns = socket.gethostbyaddr(primary_ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        pass

    try:
        with httpx.Client(timeout=4.5, follow_redirects=True, verify=True) as client:
            resp = client.get(f"https://rdap.org/ip/{primary_ip}", headers={"Accept": "application/rdap+json, application/json"})
        if resp.status_code != 200:
            return {
                "status": "partial" if reverse_dns else "unavailable",
                "ip": primary_ip,
                "reverse_dns": reverse_dns,
                "detail": f"IP RDAP returned HTTP {resp.status_code}.",
            }
        data = resp.json()
        owner = None
        for ent in data.get("entities") or []:
            owner = _extract_vcard_fn(ent)
            if owner:
                break
        return {
            "status": "completed",
            "ip": primary_ip,
            "reverse_dns": reverse_dns,
            "network_name": data.get("name"),
            "country": data.get("country"),
            "cidr_or_handle": data.get("handle"),
            "owner": owner,
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {
            "status": "partial" if reverse_dns else "error",
            "ip": primary_ip,
            "reverse_dns": reverse_dns,
            "detail": f"IP RDAP lookup failed: {type(exc).__name__}",
        }


def _fetch_tls_certificate_info(hostname: str, port: int = 443) -> dict[str, Any] | None:
    """Read verified TLS certificate issuer and validity dates."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=4.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        if not cert:
            return None
        issuer_parts = dict(x[0] for x in cert.get("issuer", ()) if x)
        subject_parts = dict(x[0] for x in cert.get("subject", ()) if x)
        return {
            "issuer": issuer_parts.get("organizationName") or issuer_parts.get("commonName"),
            "subject_cn": subject_parts.get("commonName"),
            "not_before": cert.get("notBefore"),
            "not_after": cert.get("notAfter"),
            "san_count": len(cert.get("subjectAltName") or ()),
        }
    except (OSError, ssl.SSLError, ValueError):
        return None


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


def normalize_url_input(raw_url: str) -> str:
    """Validate and safely normalize user-supplied URLs (supports domains without protocol)."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("Enter a website address (for example, https://example.com or example.com).")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("URLs cannot contain spaces.")

    if "://" in cleaned:
        scheme = cleaned.split("://", 1)[0].lower()
        if scheme not in {"http", "https"}:
            raise ValueError("Only http:// and https:// website URLs are supported.")
        candidate = cleaned
    elif re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*:", cleaned):
        # Explicit non-http(s) scheme like javascript:, data:, mailto:, etc.
        raise ValueError("Only http:// and https:// website URLs are supported.")
    else:
        candidate = f"https://{cleaned}"

    try:
        parsed = urlsplit(candidate)
    except ValueError:
        raise ValueError("Enter a valid website address (for example, https://example.com or example.com).")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme not in {"http", "https"} or not hostname:
        raise ValueError("Enter a valid website address (for example, https://example.com or example.com).")

    is_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        pass

    if not is_ip:
        if "." not in hostname or ".." in hostname or hostname.startswith("."):
            raise ValueError("Enter a valid website domain or URL (for example, https://example.com or example.com).")

    return candidate


def analyze_url(raw_url: str) -> dict[str, Any]:
    """Perform SSRF-safe structural, DNS, TLS, redirect, metadata, and threat-intel URL analysis."""
    cleaned = normalize_url_input(raw_url)
    parsed = urlsplit(cleaned)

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

    # Numeric/mirror domain label check (e.g., rotating clone domains like brand-9075.tld)
    reg_label = _registrable_domain(hostname).split(".")[0]
    if _NUMERIC_MIRROR_RE.match(reg_label):
        add_signal(
            "low",
            "numeric_mirror_domain",
            f"Domain label '{reg_label}' uses a letter+number mirror pattern commonly used by rotating clone or mirror sites.",
        )

    # Query string, affiliate tracking, and clickunder indicator analysis
    raw_query = parsed.query or ""
    lower_query_and_path = f"{parsed.path}?{raw_query}".lower()
    query_params = parse_qs(raw_query, keep_blank_values=True)
    clickunder_hits = [tok for tok in _CLICKUNDER_TOKENS if tok in lower_query_and_path]
    if clickunder_hits:
        add_signal(
            "medium",
            "clickunder_ad_indicator",
            f"URL contains ad-redirect/clickunder tracking token(s) ({', '.join(clickunder_hits)}), commonly used in aggressive ad redirects and unverified traffic funnels.",
        )
    has_bracket_delims = "[]" in raw_query or "||" in raw_query
    has_null_tokens = raw_query.lower().count("null") >= 2
    has_dense_tracking = len(raw_query) > 60 and any(len(v) > 40 and v.count("_") >= 4 for vals in query_params.values() for v in vals)
    if has_bracket_delims or has_null_tokens or has_dense_tracking:
        add_signal(
            "low",
            "unusual_tracking_query",
            "Query string contains unusual bracketed/null delimiters or dense opaque affiliate tracking parameters.",
        )

    # DNS & SSRF-safe live inspection
    redirects: list[str] = []
    redirect_hops: list[dict[str, Any]] = []
    final_url = cleaned
    final_host = hostname
    status_code: int | None = None
    content_type: str | None = None
    page_title: str | None = None
    tls_valid: bool | None = None
    inspection_status = "completed"
    inspection_error: str | None = None
    downgrade_detected = False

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
                            next_parsed = urlsplit(next_url)
                            next_host = (next_parsed.hostname or final_host).lower().rstrip(".")
                            cur_host = cur_parsed.hostname.lower().rstrip(".")
                            if cur_parsed.scheme == "https" and next_parsed.scheme == "http":
                                hop_kind = "https_downgrade"
                                downgrade_detected = True
                            elif _canonical_host(cur_host) == _canonical_host(next_host):
                                hop_kind = "canonical"
                            elif _is_same_site(cur_host, next_host):
                                hop_kind = "same_site"
                            else:
                                hop_kind = "cross_domain"

                            redirects.append(next_url)
                            redirect_hops.append({
                                "from": current_url,
                                "to": next_url,
                                "destination_hostname": next_host,
                                "status_code": status_code,
                                "classification": hop_kind,
                            })
                            current_url = next_url
                            final_url = next_url
                            final_host = next_host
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

    # Only non-canonical / suspicious redirects increase risk.
    non_canonical_hops = [h for h in redirect_hops if h["classification"] != "canonical"]
    if downgrade_detected:
        add_signal("high", "https_downgrade", "HTTPS URL redirected to an unencrypted HTTP destination.")
    if len(non_canonical_hops) >= 3:
        add_signal("medium", "redirect_chain", f"URL followed {len(non_canonical_hops)} non-canonical redirects before stopping.")
    if redirects and not _is_same_site(hostname, final_host):
        add_signal("medium", "cross_domain_redirect", f"URL redirected across unrelated domains ({hostname} → {final_host}).")

    # HTTP->HTTPS upgrade on the same site cancels out the initial 'no_https' warning if final TLS is valid.
    if parsed.scheme == "http" and urlsplit(final_url).scheme == "https" and tls_valid and _is_same_site(hostname, final_host):
        signals[:] = [s for s in signals if s["code"] != "no_https"]

    # Real RDAP domain age, IP/hosting metadata, and TLS certificate details
    rdap_domain = _fetch_rdap_domain(hostname)
    age_days = rdap_domain.get("domain_age_days") if rdap_domain.get("status") == "completed" else None
    if isinstance(age_days, int):
        if age_days < 30:
            add_signal("medium", "newly_registered_domain", f"Domain was registered {age_days} day(s) ago (RDAP), which carries elevated phishing/scam risk.")
        elif age_days < 365:
            add_signal("low", "young_domain", f"Domain was registered {age_days} day(s) ago (under 1 year old via RDAP).")

    hosting_info = _fetch_hosting_info(resolved_ips) if is_public else {"status": "unavailable", "detail": dns_error or "No public IP resolved."}
    tls_details = _fetch_tls_certificate_info(final_host, urlsplit(final_url).port or 443) if tls_valid else None

    threat_intel = _check_threat_intel(final_url)
    if threat_intel["threat_detected"]:
        add_signal("high", "threat_intel_hit", "Configured threat-intelligence service flagged this URL.")

    # Evidence-based risk classification (never marks unknown/uninspected URLs as "safe").
    high_count = sum(1 for s in signals if s["severity"] == "high")
    med_count = sum(1 for s in signals if s["severity"] == "medium")
    low_count = sum(1 for s in signals if s["severity"] == "low")
    if threat_intel["threat_detected"] or high_count >= 2:
        risk_level = "critical" if threat_intel["threat_detected"] and high_count >= 1 else "high"
    elif high_count == 1 or med_count >= 2 or (med_count == 1 and low_count >= 2):
        risk_level = "high" if high_count == 1 else "medium"
    elif med_count == 1 or signals:
        risk_level = "low"
    else:
        risk_level = "unknown"

    # Distinguish confirmed malicious vs suspicious technical indicators vs no significant indicators vs insufficient data.
    if threat_intel["threat_detected"]:
        assessment_category = "confirmed_malicious"
        assessment_summary = "External threat-intelligence provider(s) flagged this URL as malicious."
    elif signals:
        assessment_category = "suspicious_indicators"
        assessment_summary = (
            f"Detected {len(signals)} suspicious technical indicator(s) (not confirmed malicious without external threat-intel or Scam DNA match)."
        )
    elif inspection_status == "completed":
        assessment_category = "no_significant_indicators"
        assessment_summary = (
            "No significant local technical indicators were detected, but unconfigured external threat-intelligence feeds mean reputation is unverified."
            if not threat_intel["any_configured"]
            else "No suspicious technical indicators or configured threat-intelligence matches were found."
        )
    else:
        assessment_category = "insufficient_data"
        assessment_summary = inspection_error or "Destination could not be inspected cleanly."

    # Separate detection confidence & reputation coverage from risk severity.
    if inspection_status == "completed" and threat_intel["any_configured"]:
        detection_confidence = "high"
    elif inspection_status == "completed":
        detection_confidence = "medium"
    elif signals:
        detection_confidence = "low"
    else:
        detection_confidence = "none"

    checks_unavailable = [
        f"{c['provider']} ({c['status']})"
        for c in threat_intel["checks"]
        if c.get("status") in {"not_configured", "configured_not_queried", "error"}
    ]
    if rdap_domain.get("status") not in {"completed", "not_applicable"}:
        checks_unavailable.append(f"RDAP Domain ({rdap_domain.get('status')})")
    if hosting_info.get("status") != "completed":
        checks_unavailable.append(f"RDAP IP/Hosting ({hosting_info.get('status')})")

    provider_coverage = {
        "threat_intel": threat_intel["checks"],
        "rdap_domain": rdap_domain.get("status"),
        "rdap_ip_hosting": hosting_info.get("status"),
        "tls_certificate": "completed" if tls_details else ("failed" if tls_valid is False else "not_applicable"),
        "ip_reputation": "unavailable",
    }

    reputation_coverage = {
        "external_feeds_configured": threat_intel["any_configured"],
        "external_feeds_status": "active" if threat_intel["any_configured"] else "unavailable",
        "checks_unavailable": checks_unavailable,
        "provider_coverage": provider_coverage,
        "note": (
            "External threat-intelligence feeds were queried."
            if threat_intel["any_configured"]
            else "External threat-intelligence feeds (Google Safe Browsing / VirusTotal) and IP reputation are not configured. Reputation is unverified."
        ),
    }

    recommendations = [
        "Verify the domain spelling carefully against the official organization website.",
        "Never enter OTPs, wallet PINs, or passwords after following an unexpected link.",
    ]
    if risk_level in {"medium", "high", "critical"}:
        recommendations.insert(0, "Exercise caution — avoid entering credentials, OTPs, or payment details on this URL.")
    if not threat_intel["any_configured"]:
        recommendations.append("External threat-intelligence feeds are unavailable — absence of local signals does not verify this domain is safe.")

    # Documented, transparent weights (each signal contributes once, capped at 100 per bucket).
    SIGNAL_WEIGHTS = {"high": 50, "medium": 30, "low": 15}
    structure_codes = {
        "embedded_credentials", "punycode", "raw_ip", "non_default_port", "deep_subdomain",
        "long_url", "url_shortener", "uncommon_tld", "numeric_mirror_domain",
        "clickunder_ad_indicator", "unusual_tracking_query", "newly_registered_domain", "young_domain",
    }
    tls_codes = {"no_https", "invalid_tls"}
    redirect_codes = {"https_downgrade", "redirect_chain", "cross_domain_redirect"}
    brand_codes = {"brand_keyword"}

    def bucket_score(codes: set[str]) -> int:
        return min(100, sum(SIGNAL_WEIGHTS.get(s["severity"], 15) for s in signals if s["code"] in codes))

    structure_score = bucket_score(structure_codes)
    tls_score = bucket_score(tls_codes)
    redirect_score = bucket_score(redirect_codes)
    brand_score = bucket_score(brand_codes)
    intel_score: int | None = (100 if threat_intel["threat_detected"] else 0) if threat_intel["any_configured"] else None

    raw_index = min(100, sum(SIGNAL_WEIGHTS.get(s["severity"], 15) for s in signals))
    has_actionable_evidence = len(signals) > 0 or (inspection_status == "completed" and threat_intel["any_configured"])
    risk_index = raw_index if has_actionable_evidence else None

    canonical_note = (
        f"{len(redirect_hops)} canonical/same-site redirect(s) (normal)"
        if redirects and redirect_score == 0
        else f"{len(redirects)} redirect hop(s) observed"
    )

    inspected = inspection_status == "completed"
    signal_bars = [
        {
            "label": "URL, Query & Domain Age",
            "value": structure_score,
            "status": "signal_detected" if structure_score > 0 else ("zero_risk_detected" if inspected else "no_evidence_found"),
            "detail": "Structure, query tracking, mirror pattern & RDAP age",
        },
        {
            "label": "HTTPS / TLS",
            "value": tls_score if inspected or tls_score > 0 else None,
            "status": "signal_detected" if tls_score > 0 else ("zero_risk_detected" if inspected else "not_performed"),
            "detail": "HTTPS encryption & certificate verification" if inspected or tls_score > 0 else "Not performed (destination unreachable/blocked)",
        },
        {
            "label": "Redirects",
            "value": redirect_score if inspected or redirect_score > 0 else None,
            "status": "signal_detected" if redirect_score > 0 else ("zero_risk_detected" if inspected else "not_performed"),
            "detail": canonical_note if inspected or redirect_score > 0 else "Not performed (destination unreachable/blocked)",
        },
        {
            "label": "Brand Impersonation",
            "value": brand_score,
            "status": "signal_detected" if brand_score > 0 else "no_evidence_found",
            "detail": f"{len(matched_keywords)} sensitive keyword(s) in host",
        },
        {
            "label": "Threat Intelligence",
            "value": intel_score,
            "status": ("signal_detected" if (intel_score or 0) > 0 else "no_evidence_found") if threat_intel["any_configured"] else "unavailable",
            "detail": "External feed queried" if threat_intel["any_configured"] else "Unavailable (no API key configured)",
        },
    ]
    radar_axes = [
        {"axis": "Structure/Query", "value": structure_score},
        {"axis": "HTTPS/TLS", "value": tls_score},
        {"axis": "Redirects", "value": redirect_score},
        {"axis": "Brand", "value": brand_score},
        {"axis": "Intel", "value": intel_score or 0},
    ]

    return {
        "normalized_url": cleaned,
        "hostname": hostname,
        "final_url": final_url,
        "final_hostname": final_host,
        "scheme": parsed.scheme,
        "resolved_ips": resolved_ips,
        "rdap_domain": rdap_domain,
        "hosting_info": hosting_info,
        "tls_details": tls_details,
        "inspection_status": inspection_status,
        "inspection_error": inspection_error,
        "http_status": status_code,
        "content_type": content_type,
        "page_title": page_title,
        "tls_valid": tls_valid,
        "redirects": redirects,
        "redirect_hops": redirect_hops,
        "destination_hostnames": sorted({h["destination_hostname"] for h in redirect_hops if h.get("destination_hostname")}),
        "signals": signals,
        "threat_intel": threat_intel,
        "risk_level": risk_level,
        "assessment_category": assessment_category,
        "assessment_summary": assessment_summary,
        "detection_confidence": detection_confidence,
        "checks_unavailable": checks_unavailable,
        "reputation_coverage": reputation_coverage,
        "recommendations": recommendations,
        "visual_analytics": {
            "risk_index": risk_index,
            "risk_index_label": (
                "Evidence Signal Index (not fraud probability)"
                if risk_index is not None
                else "Insufficient data / External feeds unavailable"
            ),
            "signal_weights": SIGNAL_WEIGHTS,
            "signal_bars": signal_bars,
            "radar_axes": radar_axes,
        },
        "safety_note": (
            "No suspicious signals found does NOT mean a website is verified safe. "
            "New or unindexed domains may look normal while external reputation feeds are unavailable."
        ),
    }
