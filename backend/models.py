from typing import Optional
from sqlmodel import Field, SQLModel
from datetime import datetime
import uuid

class ScanResult(SQLModel, table=True):
    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    url: str
    score: Optional[int] = None
    status: str = "pending" # pending, completed, failed
    created_at: datetime = Field(default_factory=datetime.utcnow)
    details: Optional[str] = None # JSON string of details
