from pathlib import Path

import pytest

from app.core.config import get_settings


@pytest.mark.asyncio
async def test_health_and_empty_dashboard(test_client):
    res = await test_client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["ai_mode"] == "offline_rule_based"

    dash = await test_client.get("/api/dashboard/stats")
    assert dash.status_code == 200
    stats = dash.json()
    assert stats["summary"]["total_events"] == 0
    assert stats["summary"]["threats_detected"] == 0


@pytest.mark.asyncio
async def test_upload_json_pipeline_and_deduplication(test_client):
    sample = Path(__file__).resolve().parents[2] / "sample_logs" / "windows_security_sample.json"
    raw = sample.read_bytes()

    # Upload first time
    res1 = await test_client.post(
        "/api/monitoring/upload",
        files={"file": ("windows_security_sample.json", raw, "application/json")},
    )
    assert res1.status_code == 200
    data1 = res1.json()
    assert data1["events_inserted"] == 8
    assert data1["incidents_created"] >= 3
    assert data1["reports_generated"] >= 3

    # Upload exact same file again -> zero duplicate events or incidents
    res2 = await test_client.post(
        "/api/monitoring/upload",
        files={"file": ("windows_security_sample.json", raw, "application/json")},
    )
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["events_inserted"] == 0
    assert data2["incidents_created"] == 0

    # Verify incidents, events, and PDF download
    inc_res = await test_client.get("/api/incidents")
    assert inc_res.status_code == 200
    incidents = inc_res.json()["items"]
    assert len(incidents) >= 3
    first_inc = incidents[0]
    assert first_inc["ai_investigation"]["status"] == "completed"
    assert first_inc["mitre_techniques"]

    # Human-in-the-loop status update
    patch_res = await test_client.patch(
        f"/api/incidents/{first_inc['incident_id']}/status",
        json={"status": "Approved for Containment", "analyst_notes": "SOC analyst verified IP block."},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "Approved for Containment"

    # Verify reports list & PDF download
    rpt_res = await test_client.get("/api/reports")
    assert rpt_res.status_code == 200
    reports = rpt_res.json()["items"]
    assert len(reports) >= 3
    pdf_res = await test_client.get(f"/api/reports/{reports[0]['report_id']}/download")
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content.startswith(b"%PDF")


@pytest.mark.asyncio
async def test_demo_inject_and_clear(test_client):
    res = await test_client.post("/api/monitoring/demo-inject")
    assert res.status_code == 200
    body = res.json()
    assert body["is_demo"] is True
    assert body["events_inserted"] > 0
    assert body["incidents_created"] > 0

    clear_res = await test_client.delete("/api/monitoring/demo-data")
    assert clear_res.status_code == 200
    assert clear_res.json()["deleted_events"] > 0
    assert clear_res.json()["deleted_incidents"] > 0


@pytest.mark.asyncio
async def test_upload_validation_rejects_bad_extension(test_client):
    res = await test_client.post(
        "/api/monitoring/upload",
        files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
    )
    assert res.status_code == 400


@pytest.mark.asyncio
async def test_api_key_protection_when_configured(test_client, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "API_ACCESS_KEY", "super-secret-soc-key")

    unauth = await test_client.get("/api/incidents")
    assert unauth.status_code == 401

    auth = await test_client.get(
        "/api/incidents",
        headers={"X-API-Key": "super-secret-soc-key"},
    )
    assert auth.status_code == 200

    # Health remains accessible
    health = await test_client.get("/api/health")
    assert health.status_code == 200
