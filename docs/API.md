# CyberSentry REST API Documentation

Base URL (local development): `http://127.0.0.1:8000/api`  
Interactive OpenAPI / Swagger UI: `http://127.0.0.1:8000/docs`

## Authentication
When `API_ACCESS_KEY` is configured in `backend/.env`, all `/api/*` endpoints (except `/api/health`) require:
```http
X-API-Key: <your-configured-api-access-key>
```

---

## Endpoints

### Health
- `GET /api/health` — Returns service health, database connection mode (`mongodb` or `in_memory_fallback`), AI engine mode (`openai` or `offline_rule_based`), and monitoring status.

### Dashboard
- `GET /api/dashboard/stats` — Aggregates real metrics from MongoDB: total/live/demo events, threats detected, critical incidents, severity distribution, rule breakdown, top source IPs, timeline series, and recent incidents.

### Automated Monitoring & Ingestion
- `GET /api/monitoring/status` — Current background worker state, interval, OS platform, cycle counters, and last error/warning.
- `POST /api/monitoring/start` — Start the periodic background monitoring worker.
- `POST /api/monitoring/stop` — Pause the background monitoring worker.
- `POST /api/monitoring/run-once` — Execute one immediate collection → detection → AI investigation → PDF report cycle.
- `PUT /api/monitoring/config` — Update `interval_seconds`, `source_mode` (`auto|windows|linux|file|none`), `windows_channel` (`Security|Application|System`), or `watched_log_file`.
- `POST /api/monitoring/upload` — Multipart upload (`file`, optional query `is_demo=false`). Validates extension (`.json`, `.csv`, `.log`, `.txt`) and size, parses events, deduplicates, and runs full detection/AI/reporting pipeline.
- `POST /api/monitoring/demo-inject` — Injects clearly labeled `is_demo=true` sample attack events and runs the full pipeline.
- `DELETE /api/monitoring/demo-data` — Deletes demo events, demo incidents, and demo PDF files/records.

### Security Events
- `GET /api/events` — Query collected logs with `limit`, `skip`, `source`, `outcome`, `is_demo`, and `search`.

### Threat Incidents & AI Investigation
- `GET /api/incidents` — List detected incidents with `severity`, `status`, `is_demo`, and `search` filters.
- `GET /api/incidents/{incident_id}` — Fetch full incident details, linked event evidence, MITRE ATT&CK mapping, and AI investigation.
- `POST /api/incidents/{incident_id}/investigate` — Re-run AI investigation on an incident.
- `PATCH /api/incidents/{incident_id}/status` — Record human analyst review (`Approved for Containment`, `Resolved`, `False Positive`, etc.) and `analyst_notes`. Never executes automated destructive OS/firewall actions.

### PDF Reports
- `GET /api/reports` — List generated PDF report metadata records.
- `POST /api/reports/generate/{incident_id}` — Generate or regenerate a ReportLab PDF report for an incident.
- `GET /api/reports/{report_id}/download` — Download the generated PDF file safely (`application/pdf`).
