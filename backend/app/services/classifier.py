from typing import Dict, List, Tuple


MITRE_CATALOG: Dict[str, Dict[str, str]] = {
    "T1110": {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "T1110.001": {
        "id": "T1110.001",
        "name": "Password Guessing",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/001/",
    },
    "T1110.003": {
        "id": "T1110.003",
        "name": "Password Spraying",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/003/",
    },
    "T1078": {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access / Persistence",
        "url": "https://attack.mitre.org/techniques/T1078/",
    },
    "T1070.001": {
        "id": "T1070.001",
        "name": "Clear Windows Event Logs",
        "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1070/001/",
    },
    "T1098": {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Persistence",
        "url": "https://attack.mitre.org/techniques/T1098/",
    },
    "T1136": {
        "id": "T1136",
        "name": "Create Account",
        "tactic": "Persistence",
        "url": "https://attack.mitre.org/techniques/T1136/",
    },
    "T1548.003": {
        "id": "T1548.003",
        "name": "Sudo and Sudo Caching",
        "tactic": "Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1548/003/",
    },
    "T1595": {
        "id": "T1595",
        "name": "Active Scanning",
        "tactic": "Reconnaissance",
        "url": "https://attack.mitre.org/techniques/T1595/",
    },
}


def map_rule_to_mitre(rule_id: str, event_ids: List[str]) -> Tuple[List[str], List[Dict[str, str]]]:
    """Map detection rules and event indicators to MITRE ATT&CK techniques."""
    technique_ids: List[str] = []

    if rule_id == "RULE-001":  # Multiple Failed Login Attempts
        technique_ids = ["T1110", "T1110.001"]
    elif rule_id == "RULE-002":  # Suspicious Login Pattern
        technique_ids = ["T1078", "T1110"]
    elif rule_id == "RULE-003":  # Repeated Auth Failures / Lockout / Spray
        technique_ids = ["T1110.003", "T1110"]
    elif rule_id == "RULE-004":  # Suspicious IP Address
        technique_ids = ["T1595", "T1078"]
    elif rule_id == "RULE-005":  # Unusual Security Event
        if "1102" in event_ids:
            technique_ids.append("T1070.001")
        if "4720" in event_ids:
            technique_ids.append("T1136")
        if "4732" in event_ids or "4728" in event_ids or "4672" in event_ids:
            technique_ids.append("T1098")
        if "SUDO_DENIED" in event_ids or "SUDO_ROOT" in event_ids:
            technique_ids.append("T1548.003")
        if not technique_ids:
            technique_ids = ["T1098"]

    techniques = [MITRE_CATALOG[tid] for tid in technique_ids if tid in MITRE_CATALOG]
    tactics = list(dict.fromkeys(t["tactic"] for t in techniques))
    return tactics, techniques


def classify_incident(
    rule_id: str,
    base_severity: str,
    event_count: int,
    has_suspicious_ip: bool,
    event_ids: List[str],
) -> Tuple[str, str]:
    """
    Determine severity (Low/Medium/High/Critical) and evidence certainty.
    Avoids claiming confirmed compromise when evidence only indicates suspicious behavior.
    """
    severity_order = ["Low", "Medium", "High", "Critical"]
    idx = severity_order.index(base_severity) if base_severity in severity_order else 1

    # Escalate based on high volume or high-impact security events
    if "1102" in event_ids or "4732" in event_ids:
        idx = max(idx, 3)  # Critical
    elif event_count >= 10 and idx < 3:
        idx += 1
    elif has_suspicious_ip and idx < 2:
        idx += 1

    # Corroborated anomaly if multiple signals align, otherwise suspicious indicator
    certainty = (
        "corroborated_anomaly"
        if (has_suspicious_ip and event_count >= 3) or "1102" in event_ids or "4732" in event_ids
        else "suspicious_indicator"
    )
    return severity_order[min(idx, 3)], certainty
