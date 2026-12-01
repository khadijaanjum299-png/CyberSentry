import asyncio
import csv
import hashlib
import io
import json
import logging
import platform
import re
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import get_settings

logger = logging.getLogger("cybersentry.collector")

# Regex patterns for Linux auth.log / syslog parsing
_SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^:\[]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SSH_FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>(?:\d{1,3}\.){3}\d{1,3})"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>(?:\d{1,3}\.){3}\d{1,3})"
)
_SUDO_DENIED_RE = re.compile(
    r"(?P<user>\S+)\s*:\s*user NOT in sudoers.*COMMAND=(?P<cmd>.+)$"
)
_SUDO_EXEC_RE = re.compile(r"(?P<user>\S+)\s*:.*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$")


def compute_event_uid(event: Dict[str, Any]) -> str:
    """Create a deterministic SHA-256 fingerprint to prevent duplicate ingestion."""
    parts = [
        str(event.get("timestamp", "")),
        str(event.get("source", "")),
        str(event.get("event_id", "")),
        str(event.get("host", "")),
        str(event.get("username", "")),
        str(event.get("source_ip", "")),
        str(event.get("message", ""))[:180],
    ]
    raw = "|".join(parts).encode("utf-8", errors="ignore")
    return hashlib.sha256(raw).hexdigest()[:32]


def parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not value:
        return datetime.now(timezone.utc)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    for fmt in (
        None,
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
    ):
        try:
            dt = datetime.fromisoformat(text) if fmt is None else datetime.strptime(text, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return datetime.now(timezone.utc)


def _infer_outcome(event_id: Any, message: str) -> str:
    eid = str(event_id)
    msg_lower = message.lower()
    if eid in {"4625", "4771", "4740", "SSH_FAILED", "PAM_AUTH_FAIL", "SUDO_DENIED"}:
        return "failure"
    if eid in {"1102", "4720", "4732", "4728", "4672", "SUDO_ROOT"}:
        return "warning"
    if eid in {"4624", "SSH_ACCEPTED"}:
        return "success"
    if any(word in msg_lower for word in ("failed", "failure", "invalid", "denied", "locked out")):
        return "failure"
    if any(word in msg_lower for word in ("cleared", "created", "privilege", "sudoers")):
        return "warning"
    if any(word in msg_lower for word in ("accepted", "successfully logged on", "succeeded")):
        return "success"
    return "info"


def normalize_event(raw: Dict[str, Any], default_source: str, default_channel: str, is_demo: bool = False) -> Dict[str, Any]:
    ts = parse_timestamp(raw.get("timestamp") or raw.get("TimeCreated") or raw.get("time"))
    event_id = raw.get("event_id") or raw.get("EventID") or raw.get("id") or "LOG"
    message = str(raw.get("message") or raw.get("Message") or raw.get("msg") or "").strip()
    source_ip = str(raw.get("source_ip") or raw.get("IpAddress") or raw.get("ip") or "").strip()
    if not source_ip:
        ip_match = _IP_RE.search(message)
        source_ip = ip_match.group(0) if ip_match else "0.0.0.0"

    username = str(raw.get("username") or raw.get("TargetUserName") or raw.get("user") or "unknown").strip() or "unknown"
    host = str(raw.get("host") or raw.get("Computer") or "localhost").strip() or "localhost"
    source = str(raw.get("source") or default_source)
    channel = str(raw.get("channel") or default_channel)
    outcome = raw.get("outcome") or _infer_outcome(event_id, message)
    category = str(raw.get("category") or ("audit" if str(event_id) == "1102" else "authentication"))

    doc: Dict[str, Any] = {
        "timestamp": ts,
        "event_id": event_id,
        "source": source,
        "channel": channel,
        "host": host,
        "username": username,
        "source_ip": source_ip,
        "logon_type": raw.get("logon_type") or raw.get("LogonType"),
        "category": category,
        "outcome": outcome,
        "message": message or f"Security event {event_id}",
        "is_demo": bool(raw.get("is_demo", is_demo)),
        "raw_excerpt": (message[:240] if message else ""),
        "ingested_at": datetime.now(timezone.utc),
        "processed": False,
    }
    doc["event_uid"] = raw.get("event_uid") or compute_event_uid(doc)
    return doc


def parse_linux_auth_lines(lines: List[str], channel: str = "auth.log", is_demo: bool = False) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    current_year = datetime.now(timezone.utc).year

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        match = _SYSLOG_PREFIX_RE.match(stripped)
        if not match:
            events.append(
                normalize_event(
                    {"event_id": "SYSLOG", "message": stripped, "timestamp": datetime.now(timezone.utc)},
                    default_source="linux_auth",
                    default_channel=channel,
                    is_demo=is_demo,
                )
            )
            continue

        ts_str = f"{current_year} {match.group('month')} {match.group('day')} {match.group('time')}"
        try:
            ts = datetime.strptime(ts_str, "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            ts = datetime.now(timezone.utc)

        host = match.group("host")
        proc = match.group("proc").strip()
        msg = match.group("msg").strip()

        event_id: str = proc.upper()
        user = "unknown"
        ip = "0.0.0.0"

        if m := _SSH_FAILED_RE.search(msg):
            event_id = "SSH_FAILED"
            user = m.group("user")
            ip = m.group("ip")
        elif m := _SSH_ACCEPTED_RE.search(msg):
            event_id = "SSH_ACCEPTED"
            user = m.group("user")
            ip = m.group("ip")
        elif m := _SUDO_DENIED_RE.search(msg):
            event_id = "SUDO_DENIED"
            user = m.group("user")
        elif m := _SUDO_EXEC_RE.search(msg):
            event_id = "SUDO_ROOT"
            user = m.group("user")
        elif "authentication failure" in msg.lower():
            event_id = "PAM_AUTH_FAIL"
            if ip_m := _IP_RE.search(msg):
                ip = ip_m.group(0)

        events.append(
            normalize_event(
                {
                    "timestamp": ts,
                    "event_id": event_id,
                    "host": host,
                    "username": user,
                    "source_ip": ip,
                    "message": f"{proc}: {msg}",
                    "category": "privilege" if "SUDO" in event_id else "authentication",
                },
                default_source="linux_auth",
                default_channel=channel,
                is_demo=is_demo,
            )
        )
    return events


def parse_uploaded_log_bytes(filename: str, content: bytes, is_demo: bool = False) -> List[Dict[str, Any]]:
    """Parse uploaded .json, .csv, .log, or .txt security log files."""
    text = content.decode("utf-8", errors="replace").strip()
    ext = Path(filename).suffix.lower()
    channel = f"upload:{Path(filename).name}"

    if ext == ".json":
        try:
            parsed = json.loads(text)
            records = parsed.get("events", []) if isinstance(parsed, dict) else parsed
            if not isinstance(records, list):
                raise ValueError("JSON root must be a list of events or an object with an 'events' list.")
        except json.JSONDecodeError:
            # Try NDJSON (one JSON object per line)
            records = [json.loads(line) for line in text.splitlines() if line.strip()]
        return [
            normalize_event(rec, default_source="uploaded_file", default_channel=channel, is_demo=is_demo)
            for rec in records
            if isinstance(rec, dict)
        ]

    if ext == ".csv":
        reader = csv.DictReader(io.StringIO(text))
        return [
            normalize_event(dict(row), default_source="uploaded_file", default_channel=channel, is_demo=is_demo)
            for row in reader
        ]

    # .log or .txt
    lines = text.splitlines()
    return parse_linux_auth_lines(lines, channel=channel, is_demo=is_demo)


def _parse_windows_xml_events(xml_output: str, channel: str) -> List[Dict[str, Any]]:
    """Parse wevtutil XML event fragments into normalized SecurityEvent dicts."""
    if not xml_output.strip():
        return []
    wrapped = f"<Events>{xml_output}</Events>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError as exc:
        logger.warning("Failed to parse Windows Event XML: %s", exc)
        return []

    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    events: List[Dict[str, Any]] = []

    for ev_el in root.findall("e:Event", ns):
        sys_el = ev_el.find("e:System", ns)
        if sys_el is None:
            continue
        eid_el = sys_el.find("e:EventID", ns)
        time_el = sys_el.find("e:TimeCreated", ns)
        comp_el = sys_el.find("e:Computer", ns)
        prov_el = sys_el.find("e:Provider", ns)

        event_id: Any = eid_el.text.strip() if eid_el is not None and eid_el.text else "0"
        try:
            event_id = int(event_id)
        except ValueError:
            pass

        ts = time_el.attrib.get("SystemTime") if time_el is not None else None
        host = comp_el.text.strip() if comp_el is not None and comp_el.text else "localhost"
        provider = prov_el.attrib.get("Name", "Windows-EventLog") if prov_el is not None else "Windows-EventLog"

        data_map: Dict[str, str] = {}
        ed_el = ev_el.find("e:EventData", ns)
        if ed_el is not None:
            for idx, item in enumerate(ed_el.findall("e:Data", ns)):
                key = item.attrib.get("Name") or f"Data{idx}"
                if item.text:
                    data_map[key] = item.text.strip()

        username = data_map.get("TargetUserName") or data_map.get("SubjectUserName") or "system"
        source_ip = data_map.get("IpAddress") or data_map.get("WorkstationName") or "127.0.0.1"
        if source_ip in {"-", "::1"}:
            source_ip = "127.0.0.1"
        logon_type = data_map.get("LogonType")

        summary_bits = [f"{k}={v}" for k, v in list(data_map.items())[:5]]
        message = f"{provider} Event {event_id}" + (f" ({', '.join(summary_bits)})" if summary_bits else "")

        events.append(
            normalize_event(
                {
                    "timestamp": ts,
                    "event_id": event_id,
                    "source": "windows_eventlog",
                    "channel": channel,
                    "host": host,
                    "username": username,
                    "source_ip": source_ip,
                    "logon_type": logon_type,
                    "message": message,
                },
                default_source="windows_eventlog",
                default_channel=channel,
                is_demo=False,
            )
        )
    return events


def _collect_windows_events_sync(channel: str, max_events: int = 25) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Collect recent Windows Event Log entries via wevtutil (with graceful permission handling)."""
    cmd = ["wevtutil", "qe", channel, f"/c:{max_events}", "/rd:true", "/f:xml"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
    except FileNotFoundError:
        return [], "wevtutil command not available on this system."
    except subprocess.TimeoutExpired:
        return [], f"Timed out reading Windows '{channel}' event log."

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        if "access is denied" in err.lower() or "privilege" in err.lower():
            return [], (
                f"Windows '{channel}' event log requires Administrator privileges. "
                "Run backend as Administrator, switch channel to 'Application'/'System', or upload/watch log files."
            )
        return [], f"Windows event log read error ({channel}): {err[:180]}"

    events = _parse_windows_xml_events(proc.stdout, channel=channel)
    return events, None


def _collect_file_events_sync(path_str: str, max_lines: int = 100) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    path = Path(path_str)
    if not path.exists() or not path.is_file():
        return [], f"Configured log file not found: {path_str}"
    try:
        content = path.read_bytes()
        ext = path.suffix.lower()
        if ext in {".json", ".csv"}:
            return parse_uploaded_log_bytes(path.name, content), None
        lines = content.decode("utf-8", errors="replace").splitlines()[-max_lines:]
        return parse_linux_auth_lines(lines, channel=path.name), None
    except PermissionError:
        return [], f"Permission denied reading log file: {path_str}"
    except Exception as exc:
        return [], f"Failed reading log file {path_str}: {exc}"


async def collect_system_logs(
    source_mode: str,
    windows_channel: str,
    linux_auth_path: str,
    watched_log_file: Optional[str],
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Collect events from the active OS / configured log source without blocking the event loop."""
    if source_mode == "none":
        return [], None

    if watched_log_file:
        events, err = await asyncio.to_thread(_collect_file_events_sync, watched_log_file)
        if events or source_mode == "file":
            return events, err

    sys_name = platform.system().lower()
    effective_mode = source_mode
    if effective_mode == "auto":
        if sys_name == "windows":
            effective_mode = "windows"
        elif sys_name == "linux":
            effective_mode = "linux"
        else:
            effective_mode = "file" if watched_log_file else "none"

    if effective_mode == "windows":
        if sys_name != "windows":
            return [], "Windows event log collection is only available on Windows hosts."
        return await asyncio.to_thread(_collect_windows_events_sync, windows_channel)

    if effective_mode == "linux":
        return await asyncio.to_thread(_collect_file_events_sync, linux_auth_path)

    return [], None
