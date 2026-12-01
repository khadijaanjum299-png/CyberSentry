import hmac
import re
from pathlib import Path
from typing import Any, Dict, List

from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader

from app.core.config import get_settings

API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)

ALLOWED_UPLOAD_EXTENSIONS = {".json", ".csv", ".log", ".txt"}

# Patterns for redacting potentially sensitive secrets/PII before sending evidence to external AI
_REDACTION_PATTERNS = [
    (re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|authorization)\s*[:=]\s*[^\s,;\"']+"), r"\1=[REDACTED]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
]


async def verify_api_key(api_key: str | None = Security(API_KEY_HEADER)) -> None:
    """Protect API endpoints when API_ACCESS_KEY is configured in the environment."""
    settings = get_settings()
    expected = (settings.API_ACCESS_KEY or "").strip()
    if not expected:
        return
    if not api_key or not hmac.compare_digest(api_key.strip(), expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key header.",
        )


def validate_uploaded_file(filename: str, content: bytes, max_size_mb: int) -> str:
    """Validate extension, filename safety, size, and UTF-8 readability of uploaded logs."""
    if not filename:
        raise HTTPException(status_code=400, detail="Uploaded file must have a filename.")

    safe_name = Path(filename).name
    if safe_name != filename and (".." in filename or "/" in filename or "\\" in filename):
        # Use basename safely only if no path traversal attempt; reject explicit traversal
        if ".." in filename:
            raise HTTPException(status_code=400, detail="Invalid filename detected.")

    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{ext}'. Allowed extensions: {', '.join(sorted(ALLOWED_UPLOAD_EXTENSIONS))}.",
        )

    max_bytes = max_size_mb * 1024 * 1024
    if len(content) == 0:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(content) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds maximum allowed size of {max_size_mb} MB.",
        )

    try:
        content.decode("utf-8")
    except UnicodeDecodeError:
        try:
            content.decode("latin-1")
        except UnicodeDecodeError:
            raise HTTPException(status_code=400, detail="Uploaded file is not readable text.")

    return safe_name


def sanitize_text_for_ai(text: str, max_length: int = 300) -> str:
    """Strip secrets, credentials, and personal identifiers before sending text to external AI."""
    if not text:
        return ""
    cleaned = text
    for pattern, replacement in _REDACTION_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    cleaned = " ".join(cleaned.split())
    return cleaned[:max_length]


def sanitize_incident_for_ai(incident_data: Dict[str, Any]) -> Dict[str, Any]:
    """Build a minimal, privacy-preserving evidence payload for external AI analysis."""
    events_in: List[Dict[str, Any]] = incident_data.get("event_summary", [])[:8]
    sanitized_events = []
    for ev in events_in:
        sanitized_events.append(
            {
                "timestamp": str(ev.get("timestamp", "")),
                "event_id": ev.get("event_id"),
                "source": ev.get("source"),
                "outcome": ev.get("outcome"),
                "source_ip": ev.get("source_ip") or "unknown",
                "username": ev.get("username") or "unknown",
                "host": ev.get("host") or "unknown",
                "logon_type": ev.get("logon_type"),
                "message": sanitize_text_for_ai(str(ev.get("message", "")), max_length=220),
            }
        )

    return {
        "incident_id": incident_data.get("incident_id"),
        "rule_id": incident_data.get("rule_id"),
        "rule_name": incident_data.get("rule_name"),
        "preliminary_severity": incident_data.get("severity"),
        "source_ip": incident_data.get("source_ip") or "unknown",
        "username": incident_data.get("username") or "unknown",
        "host": incident_data.get("host") or "unknown",
        "event_count": incident_data.get("event_count", len(sanitized_events)),
        "mitre_techniques": [
            {"id": t.get("id"), "name": t.get("name"), "tactic": t.get("tactic")}
            for t in incident_data.get("mitre_techniques", [])
        ],
        "evidence_events": sanitized_events,
    }
