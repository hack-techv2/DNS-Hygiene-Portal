from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from sqlmodel import Session, select, SQLModel
from contextlib import asynccontextmanager
import uuid
import json

from .database import create_db_and_tables, get_session, engine
from .models import ScanResult
from .scanner import scan_url

@asynccontextmanager
async def lifespan(app: FastAPI):
    create_db_and_tables()
    yield

app = FastAPI(title="DNS Hygiene Portal", lifespan=lifespan)

# CORS setup
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], # Allow all for development
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def process_scan(scan_id: uuid.UUID, url: str):
    try:
        results = scan_url(url)
        with Session(engine) as db:
            scan = db.get(ScanResult, scan_id)
            if scan:
                scan.status = "completed"
                scan.score = results.get("score", 0)
                scan.details = json.dumps(results)
                db.add(scan)
                db.commit()
    except Exception as e:
        print(f"Scan failed: {e}")
        with Session(engine) as db:
            scan = db.get(ScanResult, scan_id)
            if scan:
                scan.status = "failed"
                db.add(scan)
                db.commit()

class ScanRequest(SQLModel):
    url: str

@app.post("/scan", response_model=ScanResult)
def initiate_scan(request: ScanRequest, background_tasks: BackgroundTasks, session: Session = Depends(get_session)):
    # Basic validation
    if not request.url:
         raise HTTPException(status_code=400, detail="URL is required")

    scan = ScanResult(url=request.url, status="pending")
    session.add(scan)
    session.commit()
    session.refresh(scan)
    
    background_tasks.add_task(process_scan, scan.id, request.url)
    
    return scan

@app.get("/report/{report_id}", response_model=ScanResult)
def get_report(report_id: uuid.UUID, session: Session = Depends(get_session)):
    scan = session.get(ScanResult, report_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Report not found")
    return scan

@app.get("/")
def read_root():
    return {"message": "DNS Hygiene Portal API"}
