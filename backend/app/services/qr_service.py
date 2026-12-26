"""Real server-side QR code decoding using Pillow + zxing-cpp."""

from __future__ import annotations

import io
from typing import Any

from PIL import Image, UnidentifiedImageError
import zxingcpp


def decode_qr_image_bytes(image_bytes: bytes) -> dict[str, Any]:
    """Decode QR code(s) directly from validated image bytes."""
    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            rgb = img.convert("RGB")
            results = zxingcpp.read_barcodes(rgb, formats=zxingcpp.BarcodeFormat.QRCode)
    except UnidentifiedImageError:
        return {"decoded": False, "payload": "", "error": "Image could not be opened as a valid raster image."}
    except Exception as exc:
        return {"decoded": False, "payload": "", "error": f"QR decoding failed: {type(exc).__name__}"}

    if not results:
        return {
            "decoded": False,
            "payload": "",
            "error": "No readable QR code was found in this image. Ensure the code is sharp, well-lit, and uncropped.",
        }

    payload = (results[0].text or "").replace("\x00", "").strip()
    if not payload:
        return {
            "decoded": False,
            "payload": "",
            "error": "QR code was detected but contained empty text.",
        }

    return {"decoded": True, "payload": payload, "format": "QRCode", "error": None}
