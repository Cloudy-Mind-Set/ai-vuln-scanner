import os
from datetime import datetime
from pathlib import Path
from dotenv import load_dotenv
from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime, ForeignKey, JSON
from sqlalchemy.orm import declarative_base, sessionmaker, relationship

ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(dotenv_path=ENV_PATH, override=True)

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg2://scanner_user:scanner_password@localhost:5432/vuln_scanner",
)

engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id = Column(Integer, primary_key=True, index=True)
    target_path = Column(String, nullable=False)
    target_url = Column(String, nullable=True)
    status = Column(String, default="PENDING")  # PENDING, RUNNING, COMPLETED, FAILED
    created_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)

    findings = relationship("Finding", back_populates="scan_job", cascade="all, delete-orphan")

class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scan_jobs.id"), nullable=False)
    tool = Column(String, nullable=False)       # gitleaks, semgrep, trivy, checkov, zap
    severity = Column(String, nullable=False)   # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title = Column(String, nullable=False)
    file_path = Column(String, nullable=True)
    line_number = Column(Integer, nullable=True)
    description = Column(Text, nullable=True)
    fingerprint = Column(String, index=True)
    raw_data = Column(JSON, nullable=True)

    scan_job = relationship("ScanJob", back_populates="findings")
    patches = relationship("AiPatch", back_populates="finding", cascade="all, delete-orphan")

class AiPatch(Base):
    __tablename__ = "ai_patches"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False)
    is_false_positive = Column(String, default="false")
    risk_summary = Column(Text, nullable=True)
    fix_steps = Column(Text, nullable=True)
    patch_diff = Column(Text, nullable=False)
    redacted_snippet = Column(Text, nullable=True)
    status = Column(String, default="GENERATED")  # GENERATED, APPLIED, FAILED
    apply_output = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    applied_at = Column(DateTime, nullable=True)

    finding = relationship("Finding", back_populates="patches")

def init_db():
    Base.metadata.create_all(bind=engine)
