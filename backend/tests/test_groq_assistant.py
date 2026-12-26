"""Backend unit tests for CYBERCHINO assistant branding and Groq error handling."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import httpx
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.core.config import Settings, get_settings
from app.main import app


def _settings_without_key() -> Settings:
    return Settings(groq_api_key=SecretStr(""), groq_model="llama-3.3-70b-versatile")


def _settings_with_key() -> Settings:
    return Settings(
        groq_api_key=SecretStr("gsk_test_groq_key"),
        groq_model="llama-3.3-70b-versatile",
        groq_base_url="https://api.groq.com/openai/v1",
    )


def _mock_client_returning(status_code: int, json_body: dict | None = None, side_effect=None):
    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    if side_effect is not None:
        mock_client.post.side_effect = side_effect
    else:
        mock_resp = MagicMock()
        mock_resp.status_code = status_code
        mock_resp.json.return_value = json_body or {}
        mock_resp.text = "raw upstream secret error"
        mock_client.post.return_value = mock_resp
    return mock_client


def test_missing_api_key_returns_503():
    app.dependency_overrides[get_settings] = _settings_without_key
    try:
        resp = TestClient(app).post("/api/assistant/chat", json={"messages": [{"role": "user", "content": "Hi"}]})
        assert resp.status_code == 503
        assert "groq" not in resp.json()["detail"].lower()
    finally:
        app.dependency_overrides.clear()


def test_valid_response_branded_cyberchino():
    app.dependency_overrides[get_settings] = _settings_with_key
    mc = _mock_client_returning(200, {"choices": [{"message": {"content": "Check the domain carefully."}}]})
    try:
        with patch("app.api.assistant.httpx.AsyncClient", return_value=mc):
            resp = TestClient(app).post("/api/assistant/chat", json={"messages": [{"role": "user", "content": "Check link"}]})
        assert resp.status_code == 200
        body = resp.json()
        assert body["source"] == "cyberchino"
        assert "model" not in body
        assert mc.post.call_args.args[0] == "https://api.groq.com/openai/v1/chat/completions"
    finally:
        app.dependency_overrides.clear()


def test_http_401_safe_message():
    app.dependency_overrides[get_settings] = _settings_with_key
    mc = _mock_client_returning(401)
    try:
        with patch("app.api.assistant.httpx.AsyncClient", return_value=mc):
            resp = TestClient(app).post("/api/assistant/chat", json={"messages": [{"role": "user", "content": "Hi"}]})
        assert resp.status_code == 502
        assert resp.json()["detail"] == "AI service authentication failed. Please try again later."
    finally:
        app.dependency_overrides.clear()


def test_http_402_insufficient_balance_message():
    app.dependency_overrides[get_settings] = _settings_with_key
    mc = _mock_client_returning(402)
    try:
        with patch("app.api.assistant.httpx.AsyncClient", return_value=mc):
            resp = TestClient(app).post("/api/assistant/chat", json={"messages": [{"role": "user", "content": "Hi"}]})
        assert resp.status_code == 402
        assert resp.json()["detail"] == "AI service temporarily unavailable due to insufficient API balance."
    finally:
        app.dependency_overrides.clear()


def test_http_429_rate_limit_message():
    app.dependency_overrides[get_settings] = _settings_with_key
    mc = _mock_client_returning(429)
    try:
        with patch("app.api.assistant.httpx.AsyncClient", return_value=mc):
            resp = TestClient(app).post("/api/assistant/chat", json={"messages": [{"role": "user", "content": "Hi"}]})
        assert resp.status_code == 429
        assert resp.json()["detail"] == "CYBERCHINO is receiving too many requests. Please try again shortly."
    finally:
        app.dependency_overrides.clear()


def test_timeout_and_network_errors():
    app.dependency_overrides[get_settings] = _settings_with_key
    try:
        mc_to = _mock_client_returning(0, side_effect=httpx.ReadTimeout("timeout"))
        with patch("app.api.assistant.httpx.AsyncClient", return_value=mc_to):
            r1 = TestClient(app).post("/api/assistant/chat", json={"messages": [{"role": "user", "content": "Hi"}]})
        assert r1.status_code == 504
        assert r1.json()["detail"] == "CYBERCHINO is temporarily unreachable. Please try again."

        mc_net = _mock_client_returning(0, side_effect=httpx.ConnectError("dns fail"))
        with patch("app.api.assistant.httpx.AsyncClient", return_value=mc_net):
            r2 = TestClient(app).post("/api/assistant/chat", json={"messages": [{"role": "user", "content": "Hi"}]})
        assert r2.status_code == 502
        assert r2.json()["detail"] == "CYBERCHINO is temporarily unreachable. Please try again."
    finally:
        app.dependency_overrides.clear()


def test_generic_provider_error_hides_raw_details():
    app.dependency_overrides[get_settings] = _settings_with_key
    mc = _mock_client_returning(500)
    try:
        with patch("app.api.assistant.httpx.AsyncClient", return_value=mc):
            resp = TestClient(app).post("/api/assistant/chat", json={"messages": [{"role": "user", "content": "Hi"}]})
        assert resp.status_code == 502
        detail = resp.json()["detail"]
        assert detail == "CYBERCHINO is temporarily unavailable. Please try again."
        assert "raw upstream" not in detail
        assert "groq" not in detail.lower()
    finally:
        app.dependency_overrides.clear()


if __name__ == "__main__":
    tests = [
        test_missing_api_key_returns_503,
        test_valid_response_branded_cyberchino,
        test_http_401_safe_message,
        test_http_402_insufficient_balance_message,
        test_http_429_rate_limit_message,
        test_timeout_and_network_errors,
        test_generic_provider_error_hides_raw_details,
    ]
    for fn in tests:
        fn()
        print(f"PASS: {fn.__name__}")
    print(f"All {len(tests)} assistant tests passed.")
