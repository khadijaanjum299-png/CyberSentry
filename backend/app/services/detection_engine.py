import hashlib
import logging
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from motor.motor_asyncio import AsyncIOMotorDatabase
from pymongo.errors import DuplicateKeyError

from app.core.config import get_settings
from app.services.classifier import classify_incident, map_rule_to_mitre

logger = logging.getLogger("cybersentry.detection")

FAILED_AUTH_IDS = {"4625", "4771", "SSH_FAILED", "PAM_AUTH_FAIL"}
SUCCESS_AUTH_IDS = {"4624", "SSH_ACCEPTED"}
UNUSUAL_EVENT_IDS = {"1102", "4720", "4732", "4728", "4672", "SUDO_DENIED"}


def _hour_bucket(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.strftime("%Y%m%d%H")


def _make_dedup_key(rule_id: str, source_ip: str, username: str, bucket: str) -> str:
    raw = f"{rule_id}|{source_ip}|{username}|{bucket}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _summarize_events(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [
        {
            "event_uid": ev["event_uid"],
            "timestamp": ev["timestamp"].isoformat() if isinstance(ev["timestamp"], datetime) else str(ev["timestamp"]),
            "event_id": ev["event_id"],
            "source": ev["source"],
            "host": ev.get("host", "localhost"),
            "username": ev.get("username", "unknown"),
            "source_ip": ev.get("source_ip", "0.0.0.0"),
            "logon_type": ev.get("logon_type"),
            "outcome": ev.get("outcome", "info"),
            "message": ev.get("message", ""),
        }
        for ev in events[:12]
    ]


async def run_detection_rules(db: AsyncIOMotorDatabase) -> List[Dict[str, Any]]:
    """
    Evaluate unprocessed events against Python threat detection rules,
    preventing duplicate incident creation via deterministic dedup keys.
    """
    settings = get_settings()
    unprocessed = (
        await db.events.find({"processed": False})
        .sort("timestamp", 1)
        .limit(500)
        .to_list(length=500)
    )
    if not unprocessed:
        return []

    # Load recent historical window for correlation across batches
    window_start = datetime.now(timezone.utc) - timedelta(days=30)
    recent_events = (
        await db.events.find({"timestamp": {"$gte": window_start}})
        .sort("timestamp", 1)
        .limit(1500)
        .to_list(length=1500)
    )

    # Combine recent events indexed by IP and user
    by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    by_user: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in recent_events:
        ip = str(ev.get("source_ip") or "0.0.0.0")
        user = str(ev.get("username") or "unknown")
        by_ip[ip].append(ev)
        by_user[user].append(ev)

    candidates: List[Dict[str, Any]] = []
    suspicious_ips = settings.suspicious_ips
    threshold = settings.FAILED_LOGIN_THRESHOLD
    win_delta = timedelta(minutes=settings.FAILED_LOGIN_WINDOW_MINUTES)

    # 1. RULE-001: Multiple failed login attempts from same IP within window
    for ip, evs in by_ip.items():
        if ip in {"0.0.0.0", "127.0.0.1", "unknown"}:
            continue
        failed = [e for e in evs if str(e.get("event_id")) in FAILED_AUTH_IDS]
        # Only trigger if at least one failed event in this group is newly unprocessed
        if len(failed) >= threshold and any(not e.get("processed", False) for e in failed):
            newest = failed[-1]["timestamp"]
            window_failed = [e for e in failed if newest - e["timestamp"] <= win_delta]
            if len(window_failed) >= threshold:
                primary_user = window_failed[-1].get("username", "unknown")
                candidates.append(
                    {
                        "rule_id": "RULE-001",
                        "rule_name": "Multiple Failed Login Attempts",
                        "title": f"Potential Brute Force: {len(window_failed)} failed logins from {ip}",
                        "base_severity": "High",
                        "source_ip": ip,
                        "username": primary_user,
                        "host": window_failed[-1].get("host", "localhost"),
                        "detected_at": newest,
                        "events": window_failed,
                    }
                )

    # 2. RULE-002: Suspicious login patterns (success after repeated failures, or off-hours remote logon)
    for ev in unprocessed:
        eid = str(ev.get("event_id"))
        if eid not in SUCCESS_AUTH_IDS:
            continue
        ip = str(ev.get("source_ip") or "0.0.0.0")
        user = str(ev.get("username") or "unknown")
        ts = ev["timestamp"]
        prior_failures = [
            f
            for f in by_ip.get(ip, [])
            if str(f.get("event_id")) in FAILED_AUTH_IDS and timedelta(0) <= (ts - f["timestamp"]) <= timedelta(minutes=20)
        ]
        is_off_hours = ts.hour < 5 or ts.hour >= 23
        is_remote = str(ev.get("logon_type")) in {"10", "3"} or eid == "SSH_ACCEPTED"
        is_external = ip not in {"0.0.0.0", "127.0.0.1"} and not ip.startswith("10.") and not ip.startswith("192.168.")

        if len(prior_failures) >= 3 or (is_off_hours and is_remote and is_external):
            related = prior_failures + [ev]
            candidates.append(
                {
                    "rule_id": "RULE-002",
                    "rule_name": "Suspicious Login Pattern",
                    "title": (
                        f"Suspicious authentication for '{user}' from {ip} after {len(prior_failures)} failed attempts"
                        if prior_failures
                        else f"Off-hours remote authentication for '{user}' from {ip}"
                    ),
                    "base_severity": "Critical" if len(prior_failures) >= 3 else "Medium",
                    "source_ip": ip,
                    "username": user,
                    "host": ev.get("host", "localhost"),
                    "detected_at": ts,
                    "events": related,
                }
            )

    # 3. RULE-003: Repeated authentication failures (lockouts, Kerberos pre-auth, or multi-user spraying)
    for ip, evs in by_ip.items():
        if ip in {"0.0.0.0", "127.0.0.1"}:
            continue
        if not any(not e.get("processed", False) for e in evs):
            continue
        lockouts = [e for e in evs if str(e.get("event_id")) in {"4740", "4771"}]
        failed_users = {str(e.get("username")) for e in evs if str(e.get("event_id")) in FAILED_AUTH_IDS}
        if lockouts or len(failed_users) >= 3:
            related = lockouts + [e for e in evs if str(e.get("event_id")) in FAILED_AUTH_IDS]
            candidates.append(
                {
                    "rule_id": "RULE-003",
                    "rule_name": "Repeated Authentication Failures",
                    "title": (
                        f"Account lockout / repeated auth failure activity from {ip}"
                        if lockouts
                        else f"Potential password spraying across {len(failed_users)} accounts from {ip}"
                    ),
                    "base_severity": "High",
                    "source_ip": ip,
                    "username": ", ".join(sorted(failed_users)[:3]) or "multiple",
                    "host": related[-1].get("host", "localhost"),
                    "detected_at": related[-1]["timestamp"],
                    "events": related,
                }
            )

    # 4. RULE-004: Suspicious IP addresses (watchlist / threat-intel indicator)
    for ip, evs in by_ip.items():
        if ip in suspicious_ips and any(not e.get("processed", False) for e in evs):
            candidates.append(
                {
                    "rule_id": "RULE-004",
                    "rule_name": "Suspicious IP Address Detected",
                    "title": f"Traffic involving watchlisted external IP {ip}",
                    "base_severity": "High",
                    "source_ip": ip,
                    "username": evs[-1].get("username", "unknown"),
                    "host": evs[-1].get("host", "localhost"),
                    "detected_at": evs[-1]["timestamp"],
                    "events": evs,
                }
            )

    # 5. RULE-005: Unusual security events (1102 log clear, 4720 user create, 4732/4728 admin group add, 4672 special privs, SUDO_DENIED)
    for ev in unprocessed:
        eid = str(ev.get("event_id"))
        if eid not in UNUSUAL_EVENT_IDS:
            continue
        ip = str(ev.get("source_ip") or "0.0.0.0")
        user = str(ev.get("username") or "unknown")
        # For 4672 (Special Privileges), skip noisy system accounts unless paired with remote IP
        if eid == "4672" and user.lower() in {"system", "local service", "network service", "dwm-1"}:
            continue

        title_map = {
            "1102": f"Security audit log cleared on {ev.get('host', 'host')} by '{user}'",
            "4720": f"New user account '{user}' created on {ev.get('host', 'host')}",
            "4732": f"Account '{user}' added to privileged local group on {ev.get('host', 'host')}",
            "4728": f"Account '{user}' added to global security group on {ev.get('host', 'host')}",
            "4672": f"Special administrative privileges assigned to '{user}' from {ip}",
            "SUDO_DENIED": f"Unauthorized sudo attempt by '{user}' on {ev.get('host', 'host')}",
        }
        base_sev = "Critical" if eid in {"1102", "4732"} else "High"
        candidates.append(
            {
                "rule_id": "RULE-005",
                "rule_name": "Unusual Security Event",
                "title": title_map.get(eid, f"Unusual security event ({eid}) for '{user}'"),
                "base_severity": base_sev,
                "source_ip": ip,
                "username": user,
                "host": ev.get("host", "localhost"),
                "detected_at": ev["timestamp"],
                "events": [ev],
            }
        )

    created_incidents: List[Dict[str, Any]] = []

    for cand in candidates:
        evs = cand["events"]
        event_ids = [str(e.get("event_id")) for e in evs]
        source_ip = cand["source_ip"]
        username = cand["username"]
        bucket = _hour_bucket(cand["detected_at"])
        dedup_key = _make_dedup_key(cand["rule_id"], source_ip, username, bucket)

        existing = await db.incidents.find_one({"dedup_key": dedup_key})
        if existing:
            # Update event count and linked UIDs without duplicating the incident
            new_uids = list(dict.fromkeys(existing.get("event_uids", []) + [e["event_uid"] for e in evs]))
            await db.incidents.update_one(
                {"_id": existing["_id"]},
                {
                    "$set": {
                        "event_uids": new_uids,
                        "event_count": len(new_uids),
                        "updated_at": datetime.now(timezone.utc),
                    }
                },
            )
            continue

        tactics, techniques = map_rule_to_mitre(cand["rule_id"], event_ids)
        severity, certainty = classify_incident(
            rule_id=cand["rule_id"],
            base_severity=cand["base_severity"],
            event_count=len(evs),
            has_suspicious_ip=(source_ip in suspicious_ips),
            event_ids=event_ids,
        )

        inc_id = f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        now = datetime.now(timezone.utc)
        incident_doc: Dict[str, Any] = {
            "incident_id": inc_id,
            "dedup_key": dedup_key,
            "title": cand["title"],
            "rule_id": cand["rule_id"],
            "rule_name": cand["rule_name"],
            "severity": severity,
            "status": "Open - Pending Review",
            "evidence_certainty": certainty,
            "source_ip": source_ip,
            "username": username,
            "host": cand["host"],
            "detected_at": cand["detected_at"],
            "event_count": len({e["event_uid"] for e in evs}),
            "event_uids": list(dict.fromkeys(e["event_uid"] for e in evs)),
            "event_summary": _summarize_events(evs),
            "mitre_tactics": tactics,
            "mitre_techniques": techniques,
            "ai_investigation": None,
            "report_id": None,
            "analyst_notes": None,
            "is_demo": any(bool(e.get("is_demo", False)) for e in evs),
            "updated_at": now,
        }
        try:
            await db.incidents.insert_one(incident_doc)
            created_incidents.append(incident_doc)
        except DuplicateKeyError:
            logger.debug("Duplicate incident skipped for dedup_key=%s", dedup_key)

    # Mark processed events
    processed_uids = [ev["event_uid"] for ev in unprocessed]
    await db.events.update_many(
        {"event_uid": {"$in": processed_uids}},
        {"$set": {"processed": True}},
    )
    return created_incidents
