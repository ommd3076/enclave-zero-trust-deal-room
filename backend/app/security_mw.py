"""HTTP security headers middleware and safe filename sanitization."""

from __future__ import annotations

import re

from fastapi import Request, Response

SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_filename(raw: str, fallback: str = "document.bin") -> str:
    """Strip directory traversal components and unsafe header characters."""
    base = raw.replace("\\", "/").split("/")[-1].strip()
    cleaned = SAFE_NAME_RE.sub("_", base).strip("._")
    return cleaned[:100] if cleaned else fallback


async def apply_security_headers(request: Request, call_next) -> Response:
    response: Response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response
