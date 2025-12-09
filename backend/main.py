from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from sqlmodel import Session, select, SQLModel
from contextlib import asynccontextmanager
import uuid
import json
import asyncio

from .database import create_db_and_tables, get_session, engine
from .models import ScanResult, Vulnerability
from .orchestrator import run_pipeline
from .verifier import verify_all_vulnerabilities
from .remediation import get_remediation_steps, get_grouped_remediation_steps, generate_executive_summary
from .subfinder_wrapper import validate_domain_name, get_securitytrails_status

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

async def process_scan_async(
    scan_id: uuid.UUID, 
    url: str, 
    include_subdomains: bool = False,
    use_securitytrails: bool = False
):
    """
    Async background task that runs the 3-stage pipeline
    """
    try:
        # Stage 1 & 2: Discovery + Fingerprinting
        with Session(engine) as db:
            scan = db.get(ScanResult, scan_id)
            if scan:
                scan.status = "discovery"
                stage_msg = "Stage 1: Discovering subdomains..."
                if use_securitytrails:
                    stage_msg += " (SecurityTrails enabled)"
                scan.stage = stage_msg
                db.add(scan)
                db.commit()
        
        pipeline_results = await run_pipeline(url, use_securitytrails=use_securitytrails)
        
        # Update with discovery results
        with Session(engine) as db:
            scan = db.get(ScanResult, scan_id)
            if scan:
                scan.status = "verification"
                scan.stage = "Stage 3: Verifying vulnerabilities..."
                scan.total_subdomains = pipeline_results.get("total_scanned", 0)
                
                # Store subdomain list if requested
                if include_subdomains and pipeline_results.get("subdomains_found"):
                    scan.subdomains_list = json.dumps(pipeline_results.get("subdomains_found", []))
                
                db.add(scan)
                db.commit()
        
        # Stage 3: Verification
        vulnerabilities = pipeline_results.get("vulnerabilities", [])
        verified_vulns = await verify_all_vulnerabilities(vulnerabilities)
        
        # Generate remediation for ALL vulnerabilities (verified, potential, and informational)
        remediation_data = []
        for vuln in verified_vulns:
            # Determine if this is informational
            is_informational = vuln.get("is_informational", False)
            
            if is_informational:
                # Get informational remediation
                from .remediation import get_informational_remediation_steps
                remediation = get_informational_remediation_steps(
                    provider=vuln.get("provider", "unknown"),
                    subdomain=vuln.get("subdomain", ""),
                    cname=vuln.get("cname", ""),
                    reason=vuln.get("verification_details", {}).get("reason", ""),
                    recommendation=vuln.get("verification_details", {}).get("recommendation", "")
                )
            else:
                remediation = get_remediation_steps(vuln)
            
            vuln["remediation"] = remediation
            remediation_data.append(vuln)
            
            # Store in Vulnerability table (including informational)
            with Session(engine) as db:
                vuln_record = Vulnerability(
                    scan_id=scan_id,
                    subdomain=vuln.get("subdomain", ""),
                    cname=vuln.get("cname"),
                    cname_target=vuln.get("cname"),  # Explicit CNAME target for 1-to-1 mapping
                    provider=vuln.get("provider"),
                    confidence=vuln.get("confidence", "low"),
                    claimable=vuln.get("claimable", False),
                    verified=vuln.get("verified", False),
                    is_informational=is_informational,
                    severity=remediation.get("severity", "MEDIUM"),
                    http_status=vuln.get("http_status"),
                    verification_details=json.dumps(vuln.get("verification_details", {})),
                    remediation_data=json.dumps(remediation)
                )
                db.add(vuln_record)
                db.commit()
        
        # Generate executive summary with grouped data
        summary = generate_executive_summary(verified_vulns)
        
        # Generate grouped remediation cards for frontend
        grouped_critical = []
        grouped_potential = []
        grouped_informational = []
        
        for group in summary.get("grouped_vulnerabilities", {}).get("critical_groups", []):
            grouped_remediation = get_grouped_remediation_steps(
                provider=group["provider"],
                subdomains=group["subdomains"],
                cname_examples=group["cname_examples"],
                claimable=True,
                is_informational=False
            )
            grouped_critical.append({
                "group_key": group["provider"],
                "vulnerabilities": group["subdomains"],
                "detailed_mappings": group.get("detailed_mappings", []),
                "remediation": grouped_remediation,
                "provider": group["provider"],
                "count": group["count"],
                "severity": "CRITICAL",
                "verified": True
            })
        
        for group in summary.get("grouped_vulnerabilities", {}).get("potential_groups", []):
            grouped_remediation = get_grouped_remediation_steps(
                provider=group["provider"],
                subdomains=group["subdomains"],
                cname_examples=group["cname_examples"],
                claimable=False,
                is_informational=False
            )
            grouped_potential.append({
                "group_key": group["provider"],
                "vulnerabilities": group["subdomains"],
                "detailed_mappings": group.get("detailed_mappings", []),
                "remediation": grouped_remediation,
                "provider": group["provider"],
                "count": group["count"],
                "severity": "MEDIUM",
                "verified": False
            })
        
        for group in summary.get("grouped_vulnerabilities", {}).get("informational_groups", []):
            grouped_remediation = get_grouped_remediation_steps(
                provider=group["provider"],
                subdomains=group["subdomains"],
                cname_examples=group["cname_examples"],
                claimable=False,
                is_informational=True
            )
            grouped_informational.append({
                "group_key": group["provider"],
                "vulnerabilities": group["subdomains"],
                "detailed_mappings": group.get("detailed_mappings", []),
                "remediation": grouped_remediation,
                "provider": group["provider"],
                "count": group["count"],
                "severity": "INFORMATIONAL",
                "is_informational": True
            })
        
        # Final update
        with Session(engine) as db:
            scan = db.get(ScanResult, scan_id)
            if scan:
                scan.status = "completed"
                scan.stage = "Completed"
                scan.risk_level = summary["risk_level"]
                scan.critical_count = summary["critical_issues"]
                scan.safe_count = pipeline_results.get("safe_count", 0)
                
                # Store complete results with grouped vulnerabilities
                full_results = {
                    "summary": summary,
                    "pipeline_results": pipeline_results,
                    "vulnerabilities": remediation_data,
                    "grouped_critical": grouped_critical,
                    "grouped_potential": grouped_potential,
                    "grouped_informational": grouped_informational
                }
                scan.details = json.dumps(full_results)
                
                db.add(scan)
                db.commit()
                
    except Exception as e:
        print(f"Scan failed: {e}")
        import traceback
        traceback.print_exc()
        with Session(engine) as db:
            scan = db.get(ScanResult, scan_id)
            if scan:
                scan.status = "failed"
                scan.stage = f"Failed: {str(e)}"
                db.add(scan)
                db.commit()

def process_scan(
    scan_id: uuid.UUID, 
    url: str, 
    include_subdomains: bool = False,
    use_securitytrails: bool = False
):
    """
    Wrapper to run async scan in background thread
    """
    asyncio.run(process_scan_async(scan_id, url, include_subdomains, use_securitytrails))

class ScanRequest(SQLModel):
    url: str
    include_subdomains: bool = False
    use_securitytrails: bool = False

@app.post("/api/scan", response_model=ScanResult)
def initiate_scan(request: ScanRequest, background_tasks: BackgroundTasks, session: Session = Depends(get_session)):
    """
    Initiates a new DNS hygiene scan
    """
    # Basic validation
    if not request.url:
         raise HTTPException(status_code=400, detail="URL is required")
    
    # Clean URL - remove protocol and path
    domain = request.url.replace("https://", "").replace("http://", "").split("/")[0]
    
    # Strip any port numbers
    if ':' in domain:
        domain = domain.split(':')[0]
    
    # Remove trailing dots
    domain = domain.rstrip('.')
    
    # Strict domain validation to prevent command injection
    if not validate_domain_name(domain):
        raise HTTPException(
            status_code=400,
            detail="Invalid domain format. Only alphanumeric characters, hyphens, and dots are allowed. Domain must follow RFC 1035 naming conventions."
        )

    scan = ScanResult(
        url=domain,
        status="pending",
        stage="Initializing scan...",
        include_subdomains=request.include_subdomains
    )
    session.add(scan)
    session.commit()
    session.refresh(scan)
    
    background_tasks.add_task(
        process_scan, 
        scan.id, 
        domain, 
        request.include_subdomains,
        request.use_securitytrails
    )
    
    return scan

@app.get("/api/scan/{scan_id}", response_model=ScanResult)
def get_scan_status(scan_id: uuid.UUID, session: Session = Depends(get_session)):
    """
    Get current scan status (for polling)
    """
    scan = session.get(ScanResult, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan

@app.get("/api/scan/{scan_id}/vulnerabilities")
def get_vulnerabilities(scan_id: uuid.UUID, session: Session = Depends(get_session)):
    """
    Get all vulnerabilities for a scan
    """
    scan = session.get(ScanResult, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    statement = select(Vulnerability).where(Vulnerability.scan_id == scan_id)
    vulnerabilities = session.exec(statement).all()
    
    return {
        "scan_id": scan_id,
        "vulnerabilities": vulnerabilities
    }

@app.get("/api/scans")
def list_scans(session: Session = Depends(get_session), limit: int = 100, offset: int = 0):
    """
    List all scan results, ordered by most recent first
    """
    from sqlmodel import func
    
    statement = select(ScanResult).order_by(ScanResult.created_at.desc()).offset(offset).limit(limit)
    scans = session.exec(statement).all()
    
    # Get total count
    count_statement = select(func.count(ScanResult.id))
    total_count = session.exec(count_statement).one()
    
    return {
        "scans": scans,
        "total": total_count,
        "limit": limit,
        "offset": offset
    }

# Legacy endpoint for backwards compatibility
@app.get("/report/{report_id}", response_model=ScanResult)
def get_report(report_id: uuid.UUID, session: Session = Depends(get_session)):
    """
    Legacy endpoint - redirects to new API
    """
    return get_scan_status(report_id, session)

@app.get("/api/config/securitytrails")
def get_securitytrails_config():
    """
    Get SecurityTrails API configuration status.
    Returns whether the API key is configured and available for use.
    """
    status = get_securitytrails_status()
    return {
        "securitytrails": status,
        "message": "SecurityTrails API is configured" if status["configured"] else "SecurityTrails API key not configured. Set SECURITYTRAILS_API_KEY environment variable."
    }

@app.get("/")
def read_root():
    status = get_securitytrails_status()
    return {
        "message": "DNS Hygiene Portal API - Subdomain Takeover Detection",
        "version": "2.0",
        "pipeline": "3-Stage (Discovery → Fingerprinting → Verification)",
        "features": {
            "securitytrails": status["configured"]
        }
    }
