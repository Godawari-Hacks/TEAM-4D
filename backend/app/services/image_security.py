"""Secure image upload validation and private server-side storage.

Never trusts file extensions or client-provided MIME types.
Validates real image magic bytes, enforces max size, generates UUID filenames,
and stores files outside any publicly served static directory.
"""

from __future__ import annotations

import hashlib
import os
import re
import uuid
from pathlib import Path
from typing import Any

from fastapi import UploadFile

from app.core.config import get_settings

# Magic byte signatures -> (canonical_ext, safe_content_type)
def detect_image_type(data: bytes) -> tuple[str, str] | None:
    if len(data) < 12:
        return None
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return ".png", "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return ".jpg", "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp", "image/webp"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return ".gif", "image/gif"
    return None


def get_storage_root() -> Path:
    root = Path(get_settings().evidence_storage_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


async def validate_and_read_image(upload: UploadFile) -> tuple[bytes, str, str]:
    """Read uploaded bytes and verify size + real image magic header."""
    max_bytes = get_settings().max_upload_bytes
    chunks: list[bytes] = []
    total = 0

    while True:
        chunk = await upload.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"Image exceeds the maximum allowed size of {max_bytes // (1024 * 1024)} MB.")
        chunks.append(chunk)

    data = b"".join(chunks)
    if not data:
        raise ValueError("Uploaded file is empty.")

    detected = detect_image_type(data)
    if detected is None:
        raise ValueError("Unsupported or invalid image file. Only valid PNG, JPEG, WEBP, or GIF images are accepted.")

    ext, content_type = detected
    return data, ext, content_type


def save_private_evidence(data: bytes, ext: str, content_type: str, original_name: str | None = None) -> dict[str, Any]:
    """Persist validated image bytes under a random UUID filename in private storage."""
    safe_ext = ext if ext in {".png", ".jpg", ".webp", ".gif"} else ".bin"
    stored_name = f"{uuid.uuid4().hex}{safe_ext}"
    root = get_storage_root()
    target = (root / stored_name).resolve()
    if target.parent != root:
        raise ValueError("Invalid storage path.")

    with open(target, "wb") as fh:
        fh.write(data)

    # Keep only sanitized basename metadata for display; never use it for filesystem paths.
    safe_display = re.sub(r"[^A-Za-z0-9._\- ]+", "_", os.path.basename(original_name or "evidence"))[:80]
    return {
        "stored_name": stored_name,
        "display_name": safe_display or "evidence",
        "content_type": content_type,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def resolve_private_evidence(stored_name: str) -> Path | None:
    """Resolve a stored evidence file safely without allowing path traversal."""
    if not re.fullmatch(r"[0-9a-f]{32}\.(png|jpg|webp|gif)", stored_name):
        return None
    root = get_storage_root()
    candidate = (root / stored_name).resolve()
    if candidate.parent != root or not candidate.is_file():
        return None
    return candidate
