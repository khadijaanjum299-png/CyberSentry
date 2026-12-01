import pytest

from app.core.security import sanitize_incident_for_ai, sanitize_text_for_ai
from app.db.database import db_manager
from app.services.ai_investigator import investigate_incident
from app.services.detection_engine import run_detection_rules
from app.services.log_collector import normalize_event


def test_pii_and_secret_sanitization():
    raw = "Failed login for user@example.com password=MySecret123! api_key=sk-abcdefghijklmnopqrstuv"
    cleaned = sanitize_text_for_ai(raw)
    assert "MySecret123" not in cleaned
    assert "user@example.com" not in cleaned
    assert "sk-abcdefghijklmnopqrstuv" not in cleaned
    assert "[REDACTED]" in cleaned

    inc = {
        "incident_id": "INC-TEST-1",
        "rule_id": "RULE-001",
        "rule_name": "Multiple Failed Login Attempts",
        "severity": "High",
        "source_ip": "185.220.101.42",
        "username": "admin",
        "host": "DC-01",
        "event_count": 5,
        "mitre_techniques": [{"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"}],
        "event_summary": [{"timestamp": "2026-11-27T08:00:00Z", "message": raw}],
    }
    payload = sanitize_incident_for_ai(inc)
    assert "MySecret123" not in payload["evidence_events"][0]["message"]


@pytest.mark.asyncio
async def test_detection_rules_and_offline_ai(test_client):
    db = db_manager.db
    events = [
        normalize_event(
            {
                "timestamp": f"2026-11-27T10:00:0{i}Z",
                "event_id": 4625,
                "host": "SRV-01",
                "username": "admin",
                "source_ip": "203.0.113.55",
                "message": "An account failed to log on.",
            },
            default_source="test",
            default_channel="Security",
        )
        for i in range(6)
    ]
    for ev in events:
        await db.events.insert_one(ev)

    incidents = await run_detection_rules(db)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["rule_id"] == "RULE-001"
    assert inc["severity"] in {"High", "Critical"}
    assert inc["evidence_certainty"] == "suspicious_indicator"

    ai = await investigate_incident(inc)
    assert ai["analysis_source"] == "offline_rule_based"
    assert ai["recommended_actions"]
    assert all(a["requires_human_approval"] is True for a in ai["recommended_actions"])
