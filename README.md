# CyberSentry — AI-Powered Automated Threat Detection and Incident Analysis System

CyberSentry is a lightweight, full-stack Security Operations Center (SOC) analyst application built for automated log monitoring, rule-based threat detection, AI-assisted incident investigation, MITRE ATT&CK classification, and PDF incident reporting.

---

## Architecture Overview

- **Frontend (`frontend/`)**: React.js, Vite, Tailwind CSS, Recharts, Lucide Icons
- **Backend (`backend/`)**: Python, FastAPI, Uvicorn, Async Background Monitor Worker
- **Database**: MongoDB (`motor` async driver, with optional `mongomock-motor` in-memory fallback for local student testing when a MongoDB daemon is not yet running)
- **AI Engine**: OpenAI API (`AsyncOpenAI`, privacy-sanitized evidence payloads) + deterministic offline rule-based fallback
- **Reporting**: ReportLab enterprise PDF generator

---

## Core Capabilities

1. **Automated Log Monitoring (`backend/app/services/log_collector.py`, `monitor_worker.py`)**
   - Polls Windows Event Logs (`wevtutil` for `Security`, `Application`, or `System` channels) or Linux authentication logs (`/var/log/auth.log`), or a watched file at configurable intervals.
   - Supports manual upload and validation of `.json`, `.csv`, `.log`, and `.txt` security log files.
   - Uses SHA-256 `event_uid` fingerprinting so duplicate log lines are never re-ingested.

2. **Automated Threat Detection (`backend/app/services/detection_engine.py`)**
   - `RULE-001`: Multiple failed login attempts (Windows `4625` / SSH `Failed password`)
   - `RULE-002`: Suspicious login patterns (successful login following failures, or off-hours remote logon)
   - `RULE-003`: Repeated authentication failures / account lockouts (`4740`, `4771`, password spraying)
   - `RULE-004`: Suspicious IP addresses (configurable watchlist)
   - `RULE-005`: Unusual security events (`1102` audit log cleared, `4720` account created, `4732`/`4728` privileged group add, `4672` special privileges, `SUDO_DENIED`)
   - Prevents duplicate incident creation using a unique `dedup_key` index in MongoDB.

3. **AI Threat Investigation (`backend/app/services/ai_investigator.py`)**
   - Strips credentials, emails, API keys, and PII before sending structured evidence to the OpenAI API.
   - Explains why the activity is suspicious, identifies possible attack types, assesses threat scope without overclaiming confirmed breaches, and provides non-destructive recommendations requiring human analyst approval.
   - Automatically uses an offline rule-based expert engine if `OPENAI_API_KEY` is not set.

4. **Threat Classification & MITRE ATT&CK Mapping (`backend/app/services/classifier.py`)**
   - Classifies incidents as `Low`, `Medium`, `High`, or `Critical`.
   - Maps behaviors to MITRE ATT&CK techniques (`T1110`, `T1110.001`, `T1110.003`, `T1078`, `T1070.001`, `T1098`, `T1136`, `T1548.003`, `T1595`).

5. **Automated PDF Incident Reporting (`backend/app/services/report_generator.py`)**
   - Automatically generates downloadable PDF reports with ReportLab containing Incident ID, detection timestamp, source IP, event table, MITRE classification, AI investigation, and human-approved remediation steps.

---

## Project Structure

```text
CyberSentry/
├── .env.example
├── docker-compose.yml
├── README.md
├── docs/
│   ├── API.md
│   └── MONGODB_SETUP.md
├── sample_logs/
│   ├── windows_security_sample.json
│   ├── windows_security_sample.csv
│   ├── linux_auth_sample.log
│   └── demo_attack_scenario.json
├── backend/
│   ├── .env.example
│   ├── requirements.txt
│   ├── pytest.ini
│   ├── reports/
│   ├── app/
│   │   ├── main.py
│   │   ├── core/        # Settings, API auth, upload validation, PII sanitization
│   │   ├── db/          # Motor MongoDB client, index creation, fallback
│   │   ├── models/      # Pydantic schemas
│   │   ├── services/    # Collectors, detection rules, AI, classifier, PDFs, worker
│   │   └── api/routes/  # FastAPI endpoints
│   └── tests/
└── frontend/
    ├── .env.example
    ├── package.json
    ├── vite.config.js
    ├── tailwind.config.js
    └── src/
        ├── api/client.js
        ├── components/
        └── pages/       # Dashboard, Live Monitoring, Threat Alerts, AI Investigation, Reports
```

---

## Step-by-Step Installation & Execution

### Prerequisites
- Python 3.10+ (tested on Python 3.14)
- Node.js 18+ and npm
- MongoDB 7.0+ (local MongoDB Community, Docker via `docker-compose.yml`, or MongoDB Atlas) — *Note: if MongoDB is not running yet, CyberSentry can start in in-memory Mongo-compatible fallback mode when `MONGODB_ALLOW_IN_MEMORY_FALLBACK=true`.*
- Optional: OpenAI API key

### 1. Configure Environment Variables

Copy `backend/.env.example` to `backend/.env`:
```powershell
Copy-Item backend\.env.example backend\.env
```
Edit `backend/.env` to set:
- `MONGODB_URI` (e.g., `mongodb://localhost:27017`)
- `OPENAI_API_KEY` (optional — leave blank to use offline rule-based AI fallback)
- `API_ACCESS_KEY` (optional — set a strong key to enforce `X-API-Key` header on all `/api/*` endpoints; if set, also set `VITE_API_KEY` in `frontend/.env`)

### 2. Start MongoDB (Recommended)

Using Docker:
```powershell
docker compose up -d mongodb
```
Or install MongoDB Community Server locally and start the `MongoDB` Windows service. See [docs/MONGODB_SETUP.md](docs/MONGODB_SETUP.md).

### 3. Setup & Run the Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
- FastAPI interactive Swagger docs: `http://127.0.0.1:8000/docs`
- Health check: `http://127.0.0.1:8000/api/health`

> **Windows Security Log Note**: Reading the Windows `Security` event log (`wevtutil qe Security`) requires launching the terminal as **Administrator**. Without elevation, CyberSentry logs a friendly warning and continues running cleanly; you can switch the channel to `Application` / `System` in **Live Monitoring** or upload files from `sample_logs/`.

### 4. Setup & Run the Frontend

Open a second terminal:
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser.

---

## Running Automated Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Testing With Sample & Demo Logs

1. Use the **Load Sample Demo Attack** button on the **Dashboard** to inject clearly labeled `DEMO` security events, trigger rules, run AI analysis, and auto-generate PDFs (and **Clear Demo Data** to remove them).
2. Or go to **Live Monitoring** and upload any file from `sample_logs/`:
   - `sample_logs/windows_security_sample.json`
   - `sample_logs/windows_security_sample.csv`
   - `sample_logs/linux_auth_sample.log`
   - `sample_logs/demo_attack_scenario.json`
