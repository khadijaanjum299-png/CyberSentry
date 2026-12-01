from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


SeverityLevel = Literal["Low", "Medium", "High", "Critical"]
IncidentStatus = Literal[
    "Open - Pending Review",
    "Investigated - Pending Human Approval",
    "Approved for Containment",
    "Resolved",
    "False Positive",
]


class SecurityEvent(BaseModel):
    event_uid: str
    timestamp: datetime
    event_id: str | int
    source: str
    channel: str
    host: str = "localhost"
    username: str = "unknown"
    source_ip: str = "0.0.0.0"
    logon_type: Optional[int | str] = None
    category: str = "authentication"
    outcome: Literal["success", "failure", "warning", "info"] = "info"
    message: str
    is_demo: bool = False
    raw_excerpt: str = ""
    ingested_at: datetime
    processed: bool = False


class MitreTechnique(BaseModel):
    id: str
    name: str
    tactic: str
    url: str


class RecommendedAction(BaseModel):
    action: str
    priority: Literal["Immediate", "High", "Medium", "Low"] = "High"
    requires_human_approval: bool = True
    rationale: str


class AIInvestigation(BaseModel):
    status: Literal["completed", "pending", "failed"] = "completed"
    analysis_source: Literal["openai", "offline_rule_based"] = "offline_rule_based"
    model_used: str = "offline-rule-engine"
    possible_attack_type: str
    why_suspicious: str
    threat_assessment: str
    confidence_level: Literal["Low", "Moderate", "High"] = "Moderate"
    recommended_actions: List[RecommendedAction] = Field(default_factory=list)
    investigated_at: datetime
    sanitized_payload_used: Dict[str, Any] = Field(default_factory=dict)


class Incident(BaseModel):
    incident_id: str
    dedup_key: str
    title: str
    rule_id: str
    rule_name: str
    severity: SeverityLevel
    status: IncidentStatus = "Investigated - Pending Human Approval"
    evidence_certainty: Literal["suspicious_indicator", "corroborated_anomaly"] = (
        "suspicious_indicator"
    )
    source_ip: str = "unknown"
    username: str = "unknown"
    host: str = "unknown"
    detected_at: datetime
    event_count: int = 1
    event_uids: List[str] = Field(default_factory=list)
    event_summary: List[Dict[str, Any]] = Field(default_factory=list)
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[MitreTechnique] = Field(default_factory=list)
    ai_investigation: Optional[AIInvestigation] = None
    report_id: Optional[str] = None
    analyst_notes: Optional[str] = None
    is_demo: bool = False
    updated_at: datetime


class IncidentStatusUpdate(BaseModel):
    status: IncidentStatus
    analyst_notes: Optional[str] = Field(default=None, max_length=1500)


class ReportRecord(BaseModel):
    report_id: str
    incident_id: str
    title: str
    severity: SeverityLevel
    source_ip: str
    generated_at: datetime
    file_name: str
    file_path: str
    file_size_bytes: int
    auto_generated: bool = True
    is_demo: bool = False


class MonitorConfigUpdate(BaseModel):
    interval_seconds: Optional[int] = Field(default=None, ge=5, le=3600)
    source_mode: Optional[Literal["auto", "windows", "linux", "file", "none"]] = None
    windows_channel: Optional[Literal["Security", "Application", "System"]] = None
    watched_log_file: Optional[str] = None


class MonitorStatusResponse(BaseModel):
    enabled: bool
    running_now: bool
    interval_seconds: int
    source_mode: str
    windows_channel: str
    watched_log_file: Optional[str] = None
    os_platform: str
    last_run_at: Optional[datetime] = None
    last_status: str = "idle"
    last_error: Optional[str] = None
    total_cycles: int = 0
    events_collected_last_cycle: int = 0
    incidents_created_last_cycle: int = 0
    ai_mode: str = "offline_rule_based"
    db_mode: str = "disconnected"
