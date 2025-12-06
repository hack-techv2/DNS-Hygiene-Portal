# DNS Hygiene Portal (DHP) - Implementation Plan

## Goal Description
Build a "Public Good" web application that scans a target domain for **"Digital Waste"** (subdomain takeovers). Unlike standard scanners, this tool uses a **3-Stage Pipeline (Discovery -> Fingerprinting -> API Verification)** to eliminate false positives and provides non-technical **Remediation Wizards** for SME owners.

## User Review Required
> [!IMPORTANT]
> **Tech Stack Selection Updates**:
> - **Frontend**: React (Vite) + **Tailwind CSS**.
>   *Reason:* Vanilla CSS is too slow for a 24h hackathon. Tailwind allows rapid creation of "GovTech/Clean" layouts.
> - **Backend**: Python (FastAPI) + **Asyncio Subprocess**.
>   *Reason:* We need to run external binaries (`subfinder`, `nuclei`) without blocking the main thread.
> - **Core Engine**: **Wrappers for `subfinder` & `nuclei`** + Custom **`aiohttp`** verification.
>   *Reason:* Writing a DNS enumerator from scratch (`dnspython`) is reinventing the wheel. We wrap best-in-class tools and build our logic *on top* of them.
> - **Persistence**: SQLite (SQLModel).

## Proposed Changes

### Project Structure
Root directory:
- `backend/`: Python server & orchestration logic.
- `frontend/`: React client code.
- `tools/`: Directory to hold/install external binaries (`subfinder`, `nuclei`).

### Backend (The Logic Layer)
- `backend/main.py`: FastAPI entry point.
    - `POST /api/scan`: Initiates background task, returns `scan_id`.
    - `GET /api/scan/{scan_id}`: Polling endpoint for status/results.
- `backend/orchestrator.py` [NEW]:
    - Wraps `subfinder` (Discovery) and `nuclei` (Fingerprinting).
    - Manages the piping of data between these tools.
- `backend/verifier.py` [CRITICAL NEW]:
    - **The "TrueClaim" Engine.**
    - Contains the custom logic to hit AWS/Heroku/GitHub APIs to confirm if a "Lead" from Nuclei is actually claimable.
- `backend/remediation.py` [NEW]:
    - Logic to map "Provider" + "Vulnerability" -> "Human Readable Fix Instructions" (e.g., specific GoDaddy/Cloudflare steps).
- `backend/database.py`: SQLite connection.
- `backend/models.py`: DB Models (`Scan`, `Vulnerability`, `RemediationStep`).

### Frontend (The Trust Layer)
- `frontend/src/pages/Home.jsx`:
    - "GovTech" style landing page.
    - **Ownership Verification Modal**: Simple "Check TXT Record" or "Send Email" mock-up to prove safety focus.
- `frontend/src/pages/Report.jsx`:
    - **Status Bar**: "Scanning Infrastructure... Verifying Clouds... Generatng Report."
    - **The "Traffic Light" Dashboard**: Green (Safe) vs Red (Critical).
- `frontend/src/components/RemediationCard.jsx`:
    - The "Fix-It Ticket". Displays the specific steps to delete the record.
- `frontend/src/components/HistoryTimeline.jsx`:
    - Visualizes *when* the record likely became dangling (Mock data based on domain age if real data unavailable).

## Verification Plan

### 1. The "False Positive" Test
- **Setup:** Create a dummy CNAME `test.sme.sg` pointing to `google.com` (which returns 404 but is NOT vulnerable).
- **Test:** Run the scanner.
- **Success Criteria:** Nuclei might flag it, but the **`verifier.py`** must successfully reject it as "Safe".

### 2. The "True Positive" Test
- **Setup:** Create a dummy CNAME `vuln.sme.sg` pointing to a **dead Heroku app** (or use a known vulnerable testing domain).
- **Test:** Run the scanner.
- **Success Criteria:** The system flags it as **CRITICAL** and the `RemediationCard` shows "Heroku" specific instructions.

### 3. The Performance Test
- **Setup:** Input a large domain (e.g., `nus.edu.sg` - *only if authorized*, otherwise use a mid-sized authorized target).
- **Test:** Ensure `subfinder` runs in the background and the frontend loading state doesn't timeout/crash while waiting for the 3-minute scan.

---

### External Tool Dependencies (Install these first!)
You must install these on your machine/container for the backend to work:
1.  **Subfinder:** `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest`
2.  **Nuclei:** `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`
3.  **Nuclei Templates:** `nuclei -update-templates`
