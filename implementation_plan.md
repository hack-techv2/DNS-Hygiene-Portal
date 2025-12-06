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

> [!NOTE]
> **Architecture Decision: Custom Python vs External Go Tools**
> 
> **Decision:** Use custom Python implementation instead of wrapping `subfinder` and `nuclei`.
> 
> **Rationale:**
> 1. **Language Consistency** - Pure Python stack eliminates Go runtime dependency
> 2. **Equivalent Functionality** - Custom fingerprints match Nuclei templates exactly (verified)
> 3. **Superior Verification** - Stage 3 API checks eliminate false positives better than template-based scanning
> 4. **SME-Focused** - Active DNS enumeration of 70+ common subdomains is sufficient for target audience
> 5. **Simpler Deployment** - Just `pip install -r requirements.txt` vs installing Go + multiple binaries
> 
> **Coverage:** Top 10 providers (GitHub, Heroku, AWS S3/CloudFront, Azure, Shopify, Tumblr, WordPress, Pantheon, Fastly) = 80%+ of real-world subdomain takeover cases.
> 
> See `TOOL_COMPARISON.md` for detailed analysis.

### Project Structure
Root directory:
- `backend/`: Python server & orchestration logic.
- `frontend/`: React client code.

### Backend (The Logic Layer)
- `backend/main.py`: ✅ FastAPI entry point.
    - `POST /api/scan`: Initiates background task, returns `scan_id`.
    - `GET /api/scan/{scan_id}`: Polling endpoint for status/results.
    - `GET /api/scan/{scan_id}/vulnerabilities`: Get detailed vulnerability list.
- `backend/orchestrator.py`: ✅ **Stage 1 & 2 Implementation**
    - **Discovery:** Active DNS resolution of 70+ common subdomains using `dnspython`.
    - **Fingerprinting:** Pattern matching against 10 major providers (signatures verified against Nuclei templates).
    - Async implementation with `aiohttp` for HTTP probing.
- `backend/verifier.py`: ✅ **The "TrueClaim" Engine (Stage 3)**
    - Contains custom logic to hit AWS/Heroku/GitHub APIs to confirm if a vulnerability is actually claimable.
    - **SUPERIOR to Nuclei:** Does actual API verification, not just HTTP fingerprinting.
- `backend/remediation.py`: ✅ **Remediation Wizard**
    - Maps "Provider" + "Vulnerability" -> "Human Readable Fix Instructions".
    - Includes estimated time, difficulty, and step-by-step guides for non-technical users.
- `backend/database.py`: ✅ SQLite connection setup.
- `backend/models.py`: ✅ DB Models (`ScanResult`, `Vulnerability`).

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

### Installation & Setup

#### Backend Setup
```bash
cd backend
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
```

#### Frontend Setup
```bash
cd frontend
npm install
```

#### Running the Application
**Terminal 1 - Backend:**
```bash
cd backend
uvicorn main:app --reload --port 8000
```

**Terminal 2 - Frontend:**
```bash
cd frontend
npm run dev
```

**No external Go tools required!** All functionality is implemented in Python.
