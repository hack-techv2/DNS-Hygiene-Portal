from sqlmodel import SQLModel, create_engine, Session
import os
from pathlib import Path

# Use environment variable for database path (for Docker) or default to local
database_dir = os.getenv("DATABASE_DIR", ".")
database_path = Path(database_dir) / "database.db"

# Create directory if it doesn't exist
database_path.parent.mkdir(parents=True, exist_ok=True)

sqlite_url = f"sqlite:///{database_path}"

connect_args = {"check_same_thread": False}
engine = create_engine(sqlite_url, connect_args=connect_args)

def create_db_and_tables():
    SQLModel.metadata.create_all(engine)

def get_session():
    with Session(engine) as session:
        yield session
