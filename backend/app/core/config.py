from functools import lru_cache
import json
from pathlib import Path
from typing import Annotated

from pydantic import SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

BACKEND_ENV_FILE = Path(__file__).resolve().parents[2] / ".env"


class Settings(BaseSettings):
    app_name: str = "CYBERCHINO NEPAL API"
    app_environment: str = "development"
    database_url: str = (
        "postgresql+psycopg://cyberchino:local-dev-password@localhost:5432/cyberchino"
    )
    cors_origins: Annotated[list[str], NoDecode] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    demo_mode: bool = False
    demo_aayush_username: str = ""
    demo_aayush_password: SecretStr = SecretStr("")
    demo_sakshyam_username: str = ""
    demo_sakshyam_password: SecretStr = SecretStr("")
    demo_sujal_username: str = ""
    demo_sujal_password: SecretStr = SecretStr("")
    demo_session_secret: SecretStr = SecretStr("")
    demo_session_ttl_seconds: int = 3600
    ai_provider: str = "groq"
    ai_model: str = "llama-3.3-70b-versatile"
    ai_api_key: SecretStr = SecretStr("")
    ai_base_url: str = "https://api.groq.com/openai/v1"
    ai_request_timeout_seconds: int = 35
    groq_api_key: SecretStr = SecretStr("")
    groq_model: str = "llama-3.3-70b-versatile"
    groq_base_url: str = "https://api.groq.com/openai/v1"
    # Optional real external security & OCR integrations (never exposed to frontend)
    google_safe_browsing_api_key: SecretStr = SecretStr("")
    virustotal_api_key: SecretStr = SecretStr("")
    ocr_space_api_key: SecretStr = SecretStr("")
    tesseract_cmd: str = ""
    evidence_storage_dir: str = str(Path(__file__).resolve().parents[2] / "storage" / "evidence")
    max_upload_bytes: int = 5 * 1024 * 1024  # 5 MB per image
    # Optional Nepal payment gateway credentials (never exposed to frontend)
    esewa_merchant_code: str = ""
    esewa_secret_key: SecretStr = SecretStr("")
    esewa_base_url: str = "https://rc-epay.esewa.com.np"
    khalti_secret_key: SecretStr = SecretStr("")
    khalti_base_url: str = "https://a.khalti.com"
    frontend_base_url: str = "http://localhost:5173"

    model_config = SettingsConfigDict(env_file=BACKEND_ENV_FILE, env_file_encoding="utf-8", extra="ignore")

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: object) -> object:
        if isinstance(value, str):
            raw = value.strip()
            if raw.startswith("["):
                return json.loads(raw)
            return [origin.strip() for origin in raw.split(",") if origin.strip()]
        return value

    @model_validator(mode="after")
    def validate_demo_configuration(self) -> "Settings":
        if self.demo_session_ttl_seconds < 60 or self.demo_session_ttl_seconds > 86400:
            raise ValueError("DEMO_SESSION_TTL_SECONDS must be between 60 and 86400")
        if self.ai_request_timeout_seconds < 5 or self.ai_request_timeout_seconds > 90:
            raise ValueError("AI_REQUEST_TIMEOUT_SECONDS must be between 5 and 90")
        if self.demo_mode and self.app_environment.lower() not in {"development", "local", "test"}:
            raise ValueError("DEMO_MODE is only allowed in development, local, or test environments")
        if self.demo_mode:
            credentials = (
                ("DEMO_AAYUSH_USERNAME", self.demo_aayush_username, self.demo_aayush_password),
                ("DEMO_SAKSHYAM_USERNAME", self.demo_sakshyam_username, self.demo_sakshyam_password),
                ("DEMO_SUJAL_USERNAME", self.demo_sujal_username, self.demo_sujal_password),
            )
            missing = [
                key for key, username, password in credentials
                if not username or not password.get_secret_value()
            ]
            if missing:
                raise ValueError(
                    "DEMO_MODE=true but demo credentials are missing from the backend environment: "
                    + ", ".join(missing)
                )
            usernames = [username for _, username, _ in credentials]
            if set(usernames) != {"aayush", "sakshyam", "sujal"} or len(usernames) != 3:
                raise ValueError("Demo mode requires usernames aayush, sakshyam, and sujal")
            if len(self.demo_session_secret.get_secret_value()) < 32:
                raise ValueError("DEMO_SESSION_SECRET must be at least 32 characters when demo mode is enabled")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
