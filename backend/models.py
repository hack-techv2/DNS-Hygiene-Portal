from typing import Optional
from sqlmodel import Field, SQLModel, Relationship
from datetime import datetime
import uuid

class ScanResult(SQLModel, table=True):
    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    url: str
    score: Optional[int] = None
    status: str = "pending"  # pending, discovery, fingerprinting, verification, completed, failed
    stage: Optional[str] = None  # Current pipeline stage
    created_at: datetime = Field(default_factory=datetime.utcnow)
    total_subdomains: int = 0
    critical_count: int = 0
    safe_count: int = 0
    details: Optional[str] = None  # JSON string of full scan results
    risk_level: Optional[str] = None  # SAFE, WARNING, CRITICAL
    include_subdomains: bool = False  # Whether to include full subdomain list
    subdomains_list: Optional[str] = None  # JSON array of discovered subdomains
    
class Vulnerability(SQLModel, table=True):
    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    scan_id: uuid.UUID = Field(foreign_key="scanresult.id")
    subdomain: str
    cname: Optional[str] = None
    cname_target: Optional[str] = None  # Explicit CNAME target for 1-to-1 mapping
    provider: Optional[str] = None
    confidence: str = "low"  # low, medium, high
    claimable: bool = False
    verified: bool = False
    is_informational: bool = False  # True if dangling but not exploitable
    severity: str = "MEDIUM"  # LOW, MEDIUM, CRITICAL, INFORMATIONAL
    http_status: Optional[int] = None
    verification_details: Optional[str] = None
    remediation_data: Optional[str] = None  # JSON string of remediation steps
    created_at: datetime = Field(default_factory=datetime.utcnow)
