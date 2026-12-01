import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List

from openai import AsyncOpenAI

from app.core.config import get_settings
from app.core.security import sanitize_incident_for_ai

logger = logging.getLogger("cybersentry.ai")

SYSTEM_PROMPT = """You are a senior Tier-2 SOC Analyst assisting in an automated threat investigation pipeline.
Analyze the sanitized security log evidence and return STRICT JSON matching this schema:
{
  "possible_attack_type": "string (hedged, e.g. 'Potential Brute Force / Credential Guessing' - never claim confirmed breach unless direct tampering like 1102 is present)",
  "why_suspicious": "string explaining specific indicators in the evidence",
  "threat_assessment": "string assessing potential impact, scope, and uncertainty",
  "confidence_level": "Low" | "Moderate" | "High",
  "recommended_actions": [
    {
      "action": "string (non-destructive action requiring human approval)",
      "priority": "Immediate" | "High" | "Medium" | "Low",
      "requires_human_approval": true,
      "rationale": "string"
    }
  ]
}
Rules:
1. Never claim an attack is confirmed if the evidence only shows suspicious attempts or anomalies.
2. Every recommended containment action MUST be advisory and require human analyst approval.
3. Keep explanations concise, accurate, and grounded strictly in the provided evidence."""


def _offline_rule_based_analysis(
    incident: Dict[str, Any], sanitized_payload: Dict[str, Any]
) -> Dict[str, Any]:
    """Deterministic, zero-API fallback investigation when OpenAI is unavailable."""
    rule_id = incident.get("rule_id", "")
    ip = incident.get("source_ip", "unknown")
    user = incident.get("username", "unknown")
    host = incident.get("host", "localhost")
    count = incident.get("event_count", 1)
    event_ids = {str(e.get("event_id")) for e in sanitized_payload.get("evidence_events", [])}

    if rule_id == "RULE-001":
        attack_type = "Suspected Brute Force / Password Guessing Activity"
        why = (
            f"Detected {count} repeated authentication failures from source IP {ip} targeting account '{user}' "
            f"on host {host} within a short time window. This volume exceeds normal user typo thresholds."
        )
        assessment = (
            "Indicators strongly suggest automated credential guessing; however, failed attempts alone do not "
            "confirm account compromise unless correlated with a subsequent successful logon."
        )
        confidence = "High" if count >= 5 else "Moderate"
        actions = [
            {
                "action": f"Verify with network/IAM team whether IP {ip} belongs to an authorized user or VPN.",
                "priority": "Immediate",
                "requires_human_approval": True,
                "rationale": "Confirms whether traffic is benign misconfiguration or unauthorized probing.",
            },
            {
                "action": f"Recommend temporary IP block for {ip} at perimeter firewall upon analyst approval.",
                "priority": "High",
                "requires_human_approval": True,
                "rationale": "Mitigates ongoing automated login attempts without altering local host state blindly.",
            },
            {
                "action": f"Check successful logons for account '{user}' and enforce MFA if not already enabled.",
                "priority": "High",
                "requires_human_approval": True,
                "rationale": "Prevents credential stuffing or guessed password reuse.",
            },
        ]
    elif rule_id == "RULE-002":
        attack_type = "Potential Unauthorized Access Following Failed Logons"
        why = (
            f"A successful authentication event was observed for account '{user}' from IP {ip} on {host} "
            f"shortly after repeated failed attempts or during unusual remote hours."
        )
        assessment = (
            "This sequence is a high-priority suspicious indicator of credential compromise or unauthorized "
            "remote access, warranting immediate human verification with the account owner."
        )
        confidence = "High"
        actions = [
            {
                "action": f"Contact owner of account '{user}' out-of-band to verify legitimacy of logon from {ip}.",
                "priority": "Immediate",
                "requires_human_approval": True,
                "rationale": "Quickly separates legitimate late-night admin work from compromised credentials.",
            },
            {
                "action": f"If unauthorized, approve session revocation and password reset for '{user}'.",
                "priority": "Immediate",
                "requires_human_approval": True,
                "rationale": "Contains potential unauthorized session while preserving forensic evidence.",
            },
            {
                "action": f"Audit post-login actions on {host} (process creation, group changes, file access).",
                "priority": "High",
                "requires_human_approval": True,
                "rationale": "Determines whether any persistence or lateral movement occurred.",
            },
        ]
    elif rule_id == "RULE-003":
        attack_type = "Suspected Password Spraying or Credential Lockout Event"
        why = (
            f"Source IP {ip} triggered account lockout / Kerberos pre-auth failures or targeted multiple accounts "
            f"({user}) across {count} observed events."
        )
        assessment = (
            "Behavior resembles password spraying or misconfigured service credentials. Availability impact "
            "(account lockouts) is likely even if unauthorized access has not occurred."
        )
        confidence = "Moderate"
        actions = [
            {
                "action": f"Inspect scheduled tasks or services on {host} for stale credentials before blocking {ip}.",
                "priority": "High",
                "requires_human_approval": True,
                "rationale": "Rules out broken service accounts causing repeated lockouts.",
            },
            {
                "action": f"Review identity provider logs for {ip} and consider rate-limiting upon SOC lead approval.",
                "priority": "High",
                "requires_human_approval": True,
                "rationale": "Reduces brute-force exposure across multiple directory accounts.",
            },
        ]
    elif rule_id == "RULE-004":
        attack_type = "Communication or Authentication Attempt from Watchlisted IP"
        why = (
            f"Source IP {ip} appears on the configured suspicious IP watchlist and generated {count} security events "
            f"against host {host}."
        )
        assessment = (
            "Watchlist hits indicate elevated risk of automated scanning or threat-actor infrastructure, though "
            "watchlist presence alone requires correlation with host activity to assess impact."
        )
        confidence = "Moderate"
        actions = [
            {
                "action": f"Correlate {ip} against internal firewall/proxy logs and threat-intel feeds.",
                "priority": "High",
                "requires_human_approval": True,
                "rationale": "Validates reputation and scope of external IP contact.",
            },
            {
                "action": f"Recommend perimeter block for {ip} pending SOC analyst sign-off.",
                "priority": "High",
                "requires_human_approval": True,
                "rationale": "Halts further external probing while maintaining human oversight.",
            },
        ]
    else:
        detail = (
            "audit log clearing (Event ID 1102)"
            if "1102" in event_ids
            else "privileged account creation/modification or unauthorized sudo attempt"
        )
        attack_type = f"Suspicious Privileged Activity / Defense Evasion Indicator ({detail})"
        why = (
            f"Observed high-sensitivity security event(s) ({', '.join(sorted(event_ids))}) involving '{user}' "
            f"on host {host} from {ip}."
        )
        assessment = (
            "These events alter security posture or audit visibility. Unless linked to an approved change ticket, "
            "they represent a critical investigation priority."
        )
        confidence = "High" if "1102" in event_ids or "4732" in event_ids else "Moderate"
        actions = [
            {
                "action": f"Cross-check change-management records for '{user}' on {host}.",
                "priority": "Immediate",
                "requires_human_approval": True,
                "rationale": "Verifies whether privileged changes were authorized maintenance.",
            },
            {
                "action": f"Preserve volatile and central SIEM logs for {host} before further triage.",
                "priority": "Immediate",
                "requires_human_approval": True,
                "rationale": "Protects forensic chain of custody if log tampering occurred.",
            },
            {
                "action": f"Review memberships of Administrators/sudoers on {host} with system owner approval.",
                "priority": "High",
                "requires_human_approval": True,
                "rationale": "Ensures no unauthorized persistence accounts remain.",
            },
        ]

    return {
        "status": "completed",
        "analysis_source": "offline_rule_based",
        "model_used": "cybersentry-offline-expert-v1",
        "possible_attack_type": attack_type,
        "why_suspicious": why,
        "threat_assessment": assessment,
        "confidence_level": confidence,
        "recommended_actions": actions,
        "investigated_at": datetime.now(timezone.utc),
        "sanitized_payload_used": sanitized_payload,
    }


async def investigate_incident(incident: Dict[str, Any]) -> Dict[str, Any]:
    """
    Send sanitized incident evidence to OpenAI API for automated SOC investigation.
    Falls back cleanly to offline rule-based investigation if API key is missing or call fails.
    """
    settings = get_settings()
    sanitized_payload = sanitize_incident_for_ai(incident)

    if not settings.openai_configured:
        return _offline_rule_based_analysis(incident, sanitized_payload)

    try:
        client = AsyncOpenAI(
    api_key=settings.OPENAI_API_KEY,
    base_url=settings.OPENAI_BASE_URL or None,
    timeout=float(settings.OPENAI_TIMEOUT_SECONDS)
)
        response = await client.chat.completions.create(
            model=settings.OPENAI_MODEL,
            temperature=0.2,
            response_format={"type": "json_object"},
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": (
                        "Analyze the following sanitized SOC alert evidence:\n"
                        + json.dumps(sanitized_payload, indent=2)
                    ),
                },
            ],
        )
        raw_content = response.choices[0].message.content or "{}"
        parsed = json.loads(raw_content)

        actions: List[Dict[str, Any]] = []
        for item in parsed.get("recommended_actions", [])[:5]:
            if isinstance(item, dict) and item.get("action"):
                actions.append(
                    {
                        "action": str(item["action"]),
                        "priority": item.get("priority") if item.get("priority") in {"Immediate", "High", "Medium", "Low"} else "High",
                        "requires_human_approval": True,
                        "rationale": str(item.get("rationale") or "Requires SOC analyst review."),
                    }
                )
        if not actions:
            actions = _offline_rule_based_analysis(incident, sanitized_payload)["recommended_actions"]

        confidence = parsed.get("confidence_level", "Moderate")
        if confidence not in {"Low", "Moderate", "High"}:
            confidence = "Moderate"

        return {
            "status": "completed",
            "analysis_source": "openai",
            "model_used": settings.OPENAI_MODEL,
            "possible_attack_type": str(
                parsed.get("possible_attack_type") or f"Suspicious Activity ({incident.get('rule_name')})"
            ),
            "why_suspicious": str(parsed.get("why_suspicious") or "Matched automated detection rule."),
            "threat_assessment": str(
                parsed.get("threat_assessment") or "Suspicious indicators require human analyst review."
            ),
            "confidence_level": confidence,
            "recommended_actions": actions,
            "investigated_at": datetime.now(timezone.utc),
            "sanitized_payload_used": sanitized_payload,
        }
    except Exception as exc:
        logger.warning("OpenAI investigation failed (%s); falling back to offline analyzer.", exc)
        fallback = _offline_rule_based_analysis(incident, sanitized_payload)
        fallback["threat_assessment"] += f" (Note: OpenAI API fallback triggered: {type(exc).__name__})"
        return fallback
