"""Backend unit tests for evidence-aware Scam DNA + URL Analyzer risk integration."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient

from app.main import app
from app.services.scam_dna_matcher import DnaRecord, assess_match_risk, build_dna_graph


def _make_record(
    rec_id: str,
    *,
    domain: str = "example.com",
    source_kind: str = "verified_incident",
    source_risk_level: str | None = None,
    category: str = "Phishing",
    tactics: tuple[str, ...] = ("Fake Login", "Urgency"),
    audience: str = "general_public",
    impersonation: str | None = "eSewa",
) -> DnaRecord:
    return DnaRecord(
        id=rec_id,
        code=f"TST-{rec_id[:4].upper()}",
        title=f"Incident {rec_id}",
        category=category,
        platform="Website",
        district="Kathmandu",
        incident_date="2026-12-01",
        language="English",
        target_audience=audience,
        impersonation_type=impersonation,
        manipulation_tactics=tactics,
        extracted_indicators={"domains": [domain] if domain else [], "phones": [], "emails": [], "payment_ids": []},
        is_demo=False,
        summary="",
        source_kind=source_kind,
        source_risk_level=source_risk_level,
    )


def test_exact_match_to_confirmed_malicious_evidence():
    target = _make_record("target", domain="evil-phish.example")
    verified = _make_record("ver1", domain="evil-phish.example", source_kind="verified_incident")
    graph = build_dna_graph(target, [verified], dataset="genuine", include_cross_links=False)
    risk = assess_match_risk(graph["comparisons"])
    assert risk["level"] == "high"
    assert risk["match_basis"] == "exact_verified_identifier"

    # Two independent verified incidents with exact match -> critical
    verified2 = _make_record("ver2", domain="evil-phish.example", source_kind="verified_incident")
    graph2 = build_dna_graph(target, [verified, verified2], dataset="genuine", include_cross_links=False)
    risk2 = assess_match_risk(graph2["comparisons"])
    assert risk2["level"] == "critical"


def test_exact_match_to_unverified_community_report():
    target = _make_record("target", domain="unverified-report.example")
    unverified = _make_record("pub1", domain="unverified-report.example", source_kind="community_unverified")
    graph = build_dna_graph(target, [unverified], dataset="genuine", include_cross_links=False)
    risk = assess_match_risk(graph["comparisons"])
    assert risk["level"] == "medium"
    assert risk["label"] == "Suspicious / Needs Verification"
    assert risk["match_basis"] == "exact_unverified_community"


def test_partial_scam_dna_similarity_match():
    target = _make_record("target", domain="brand-new.example", category="Phishing", tactics=("Fake Login",), impersonation=None)
    historical = _make_record("hist1", domain="other-scam.example", category="Phishing", tactics=("Fake Login",), impersonation=None)
    graph = build_dna_graph(target, [historical], dataset="genuine", include_cross_links=False)
    risk = assess_match_risk(graph["comparisons"])
    assert risk["level"] == "medium"  # category(20) + tactic(10) + audience(15) = 45 >= 45
    assert risk["match_basis"] == "similarity_only"
    assert "supporting context" in risk["explanation"].lower()


def test_no_scam_dna_match():
    target = _make_record("target", domain="unique-site.example", category="Other", tactics=(), audience="general_public", impersonation=None)
    unrelated = _make_record("hist2", domain="other.example", category="Lottery", tactics=("Advance Fee",), audience="students", impersonation="Ncell")
    graph = build_dna_graph(target, [unrelated], dataset="genuine", include_cross_links=False)
    risk = assess_match_risk(graph["comparisons"])
    assert risk["level"] == "none"
    assert risk["match_basis"] == "no_match"


def test_clean_https_and_redirects_do_not_cancel_malicious_match_and_unavailable_intel():
    clean_url_result = {
        "normalized_url": "https://clean-https-scam.example",
        "hostname": "clean-https-scam.example",
        "final_url": "https://clean-https-scam.example",
        "final_hostname": "clean-https-scam.example",
        "scheme": "https",
        "resolved_ips": ["93.184.216.34"],
        "inspection_status": "completed",
        "inspection_error": None,
        "http_status": 200,
        "content_type": "text/html",
        "page_title": "Portal",
        "tls_valid": True,
        "redirects": [],
        "redirect_hops": [],
        "signals": [],
        "threat_intel": {
            "any_configured": False,
            "threat_detected": False,
            "checks": [
                {"provider": "Google Safe Browsing", "status": "not_configured"},
                {"provider": "VirusTotal", "status": "not_configured"},
            ],
        },
        "risk_level": "unknown",
        "detection_confidence": "medium",
        "reputation_coverage": {"external_feeds_configured": False, "external_feeds_status": "unavailable", "note": "Unavailable"},
        "recommendations": [],
        "visual_analytics": {
            "risk_index": None,
            "risk_index_label": "Insufficient data / External feeds unavailable",
            "signal_weights": {"high": 50, "medium": 30, "low": 15},
            "signal_bars": [
                {"label": "URL, Query & Domain Age", "value": 0, "status": "zero_risk_detected", "detail": "Clean"},
                {"label": "HTTPS / TLS", "value": 0, "status": "zero_risk_detected", "detail": "Valid"},
                {"label": "Redirects", "value": 0, "status": "zero_risk_detected", "detail": "0 hops"},
                {"label": "Brand Impersonation", "value": 0, "status": "no_evidence_found", "detail": "0 keywords"},
                {"label": "Threat Intelligence", "value": None, "status": "unavailable", "detail": "Unavailable"},
            ],
            "radar_axes": [
                {"axis": "Structure/Query", "value": 0},
                {"axis": "HTTPS/TLS", "value": 0},
                {"axis": "Redirects", "value": 0},
                {"axis": "Brand", "value": 0},
                {"axis": "Intel", "value": 0},
            ],
        },
        "safety_note": "No suspicious signals found does NOT mean a website is verified safe.",
    }
    verified_match = _make_record("ver_clean", domain="clean-https-scam.example", source_kind="verified_incident")

    client = TestClient(app)
    with (
        patch("app.api.analysis.analyze_url", return_value=clean_url_result),
        patch("app.api.analysis._load_real_intelligence_pool", return_value=([verified_match], 1, 0)),
    ):
        resp = client.post("/api/analyze/url", json={"url": "https://clean-https-scam.example"})

    assert resp.status_code == 200
    body = resp.json()
    # Clean HTTPS + 0 redirects must NOT cancel verified Scam DNA match
    assert body["risk_level"] == "high"
    assert body["risk_breakdown"]["final_risk_level"] == "high"
    assert body["risk_breakdown"]["scam_dna_match_basis"] == "exact_verified_identifier"
    assert body["visual_analytics"]["risk_index"] == 80
    ti_bar = next(b for b in body["visual_analytics"]["signal_bars"] if b["label"] == "Threat Intelligence")
    assert ti_bar["value"] is None
    assert ti_bar["status"] == "unavailable"


if __name__ == "__main__":
    tests = [
        test_exact_match_to_confirmed_malicious_evidence,
        test_exact_match_to_unverified_community_report,
        test_partial_scam_dna_similarity_match,
        test_no_scam_dna_match,
        test_clean_https_and_redirects_do_not_cancel_malicious_match_and_unavailable_intel,
    ]
    for fn in tests:
        fn()
        print(f"PASS: {fn.__name__}")
    print(f"All {len(tests)} tests passed.")
