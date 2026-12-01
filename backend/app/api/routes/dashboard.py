from collections import Counter, defaultdict
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.api.deps import require_db
from app.core.security import verify_api_key

router = APIRouter(
    prefix="/dashboard",
    tags=["Dashboard"],
    dependencies=[Depends(verify_api_key)],
)


def _serialize_doc(doc: dict) -> dict:
    doc = dict(doc)
    doc.pop("_id", None)
    return doc


@router.get("/stats")
async def get_dashboard_stats(db: AsyncIOMotorDatabase = Depends(require_db)):
    total_events = await db.events.count_documents({})
    demo_events = await db.events.count_documents({"is_demo": True})
    total_incidents = await db.incidents.count_documents({})
    total_reports = await db.reports.count_documents({})

    incidents = await db.incidents.find({}).sort("detected_at", -1).to_list(length=500)
    events = await db.events.find({}).sort("timestamp", -1).limit(500).to_list(length=500)

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    rule_counts: Counter[str] = Counter()
    pending_review = 0
    ip_counts: Counter[str] = Counter()

    for inc in incidents:
        sev = inc.get("severity", "Low")
        if sev in severity_counts:
            severity_counts[sev] += 1
        rule_counts[inc.get("rule_name", "Unknown Rule")] += 1
        if "Pending" in str(inc.get("status", "")):
            pending_review += 1
        ip = inc.get("source_ip")
        if ip and ip not in {"0.0.0.0", "127.0.0.1", "unknown"}:
            ip_counts[ip] += inc.get("event_count", 1)

    outcome_counts = {"success": 0, "failure": 0, "warning": 0, "info": 0}
    timeline_buckets: dict[str, dict] = defaultdict(
        lambda: {"label": "", "events": 0, "failures": 0, "alerts": 0}
    )

    for ev in events:
        out = ev.get("outcome", "info")
        if out in outcome_counts:
            outcome_counts[out] += 1
        ts = ev.get("timestamp")
        if isinstance(ts, datetime):
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            bucket = ts.strftime("%m-%d %H:00")
            timeline_buckets[bucket]["label"] = bucket
            timeline_buckets[bucket]["events"] += 1
            if out == "failure":
                timeline_buckets[bucket]["failures"] += 1

    for inc in incidents:
        ts = inc.get("detected_at")
        if isinstance(ts, datetime):
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            bucket = ts.strftime("%m-%d %H:00")
            timeline_buckets[bucket]["label"] = bucket
            timeline_buckets[bucket]["alerts"] += 1

    timeline = [timeline_buckets[k] for k in sorted(timeline_buckets.keys())][-16:]

    severity_chart = [
        {"name": k, "count": v} for k, v in severity_counts.items()
    ]
    rule_chart = [
        {"name": name, "count": count} for name, count in rule_counts.most_common(6)
    ]
    top_source_ips = [
        {"ip": ip, "events": count} for ip, count in ip_counts.most_common(5)
    ]

    recent_incidents = [_serialize_doc(i) for i in incidents[:5]]

    return {
        "summary": {
            "total_events": total_events,
            "live_events": total_events - demo_events,
            "demo_events": demo_events,
            "threats_detected": total_incidents,
            "critical_incidents": severity_counts["Critical"],
            "high_incidents": severity_counts["High"],
            "pending_human_review": pending_review,
            "reports_generated": total_reports,
        },
        "severity_distribution": severity_chart,
        "outcome_distribution": outcome_counts,
        "rule_breakdown": rule_chart,
        "top_source_ips": top_source_ips,
        "timeline": timeline,
        "recent_incidents": recent_incidents,
    }
