# DNS Hygiene Portal - Implementation Plan

## Goal Description
Build a web application for DNS hygiene. Users input a URL, the backend performs scans, assigns a unique UUID, and redirects the user to a permanent report page showing the score and details.

## User Review Required
> [!IMPORTANT]
> **Tech Stack Selection**:
> - **Frontend**: React (Vite) with Vanilla CSS (focusing on high-end aesthetics).
> - **Backend**: Python (FastAPI) for asynchronous scanning and easy integration with DNS libraries.
> - **Persistence**: SQLite (via SQLModel/SQLAlchemy) for storing scan results to allow revisiting reports via UUID.
> 
> Please confirm if this stack is acceptable.

## Proposed Changes

### Project Structure
Root directory will contain:
- `backend/`: Python server code.
- `frontend/`: React client code.

### Backend [NEW]
- `backend/main.py`: FastAPI entry point. endpoints: `POST /scan` (returns UUID), `GET /report/{uuid}`.
- `backend/models.py`: Database models (ScanResult) using SQLModel.
- `backend/database.py`: DB connection/session management (SQLite).
- `backend/scanner.py`: Core logic for DNS enumeration using libraries (e.g., `dnspython`) and custom parsing.
- `backend/requirements.txt`: Python dependencies.

### Frontend [NEW]
- `frontend/`: Vite + React scaffold.
- `frontend/src/App.jsx`: Main application logic with React Router.
- `frontend/src/pages/Home.jsx`: Landing page with InputForm.
- `frontend/src/pages/Report.jsx`: Result page capable of fetching data by ID from URL params.
- `frontend/src/components/InputForm.jsx`: URL input component.
- `frontend/src/components/ScoreCard.jsx`: Visual component for the hygiene score.
- `frontend/src/components/ResultsDashboard.jsx`: Detailed results.
- `frontend/src/index.css`: Global styles (Dark mode, glassmorphism, animations).

## Verification Plan

### Automated Tests
- Backend: Unit tests for the scanner logic (checking known domains).
- Frontend: Smoke test to ensure UI renders and submits requests.

### Manual Verification
- Start backend (`uvicorn main:app`).
- Start frontend (`npm run dev`).
- Input a domain (e.g., `example.com`) and verify results appear.
