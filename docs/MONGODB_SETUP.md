# CyberSentry MongoDB Configuration Guide

## Collections & Indexes

CyberSentry automatically creates the following collections and indexes on startup (`backend/app/db/database.py`):

1. **`events`**
   - Unique index: `event_uid` (SHA-256 fingerprint preventing duplicate event ingestion)
   - Indexes: `timestamp` (desc), `source_ip`, `processed`
2. **`incidents`**
   - Unique indexes: `incident_id`, `dedup_key` (prevents duplicate incident creation for the same rule + source + hour window)
   - Indexes: `detected_at` (desc), `severity`, `status`
3. **`reports`**
   - Unique index: `report_id`
   - Indexes: `incident_id`, `generated_at` (desc)
4. **`monitor_state`**
   - Document `_id: "default"` storing worker configuration, last run timestamp, cycle count, and status.

## Option A: Local MongoDB with Docker (Easiest)
From the `CyberSentry/` root directory:
```powershell
docker compose up -d mongodb
```
Use in `backend/.env`:
```env
MONGODB_URI=mongodb://localhost:27017
MONGODB_DB_NAME=cybersentry
MONGODB_ALLOW_IN_MEMORY_FALLBACK=false
```

## Option B: Windows MongoDB Community Server
1. Install MongoDB Community Server (`mongod`) and MongoDB Compass.
2. Verify the `MongoDB` service is running:
   ```powershell
   Get-Service MongoDB
   ```
3. Set `MONGODB_URI=mongodb://localhost:27017` in `backend/.env`.

## Option C: MongoDB Atlas (Cloud)
1. Create a free M0 cluster on MongoDB Atlas.
2. Allow your IP in Network Access and create a database user.
3. Set `MONGODB_URI=mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority` in `backend/.env`.

## Option D: Student Testing Fallback
If `MONGODB_ALLOW_IN_MEMORY_FALLBACK=true` is set and no MongoDB instance is reachable on `MONGODB_URI`, CyberSentry uses `mongomock-motor` (an in-memory MongoDB-compatible engine) so you can still evaluate all endpoints and dashboard features immediately. Data in fallback mode is non-persistent across server restarts.
