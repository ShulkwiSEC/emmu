import datetime
import os

from sqlalchemy import (JSON, Column, Float, ForeignKey, Integer, String, Text,
                        create_engine, text)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship, sessionmaker

Base = declarative_base()


class Target(Base):
    __tablename__ = "targets"

    id = Column(String(36), primary_key=True)
    domain = Column(String(255), nullable=False)
    target_type = Column(String(20), default="web") # 'web' or 'mobile'
    package_name = Column(String(255), nullable=True)
    status = Column(String(50), default="Idle")
    paused = Column(Integer, default=0)  # 0=Running, 1=Paused
    schedule = Column(String(100), nullable=True)
    last_scanned = Column(Float, default=0.0)
    added_at = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    # Progress & Tracking
    current_phase = Column(String(100), default="")
    current_step = Column(String(100), default="")
    scan_progress = Column(Integer, default=0)
    version = Column(Integer, default=1)

    # Complex fields stored as JSON for simplicity, or separate tables for relational benefit
    # Using JSON for audit-specific structured data that changed frequently
    v = Column(
        JSON,
        default=lambda: {
            "status": 1,
            "logs": 1,
            "findings": 1,
            "subdomains": 1,
            "endpoints": 1,
            "params": 1,
            "ips": 1,
            "api": 1,
            "cloud": 1,
            "ss": 1,
            "source_code": 1,
        },
    )

    phase_history = Column(JSON, default=list)
    intelligence = Column(
        JSON,
        default=lambda: {
            "parameters": {},
            "js_assets": {},
            "risk_score": 0.0,
            "confidence": 0.0,
        },
    )
    drift = Column(JSON, default=dict)
    completed_steps = Column(
        JSON, default=list
    )  # Persistent list of finished step names
    enabled_steps = Column(JSON, default=list)  # List of steps user wants to run
    skipped_steps = Column(JSON, default=list)  # Steps manually skipped while running

    # Raw logs
    logs = Column(Text, default="")

    # Relationships
    findings = relationship(
        "Finding", back_populates="target", cascade="all, delete-orphan"
    )
    subdomains = relationship(
        "Subdomain", back_populates="target", cascade="all, delete-orphan"
    )
    security_data = relationship(
        "SecurityData",
        back_populates="target",
        uselist=False,
        cascade="all, delete-orphan",
    )


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True)
    target_id = Column(String(36), ForeignKey("targets.id"))
    name = Column(String(255))
    severity = Column(String(50))
    description = Column(Text)
    evidence = Column(Text, nullable=True)
    timestamp = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    target = relationship("Target", back_populates="findings")


class Subdomain(Base):
    __tablename__ = "subdomains"

    id = Column(Integer, primary_key=True)
    target_id = Column(String(36), ForeignKey("targets.id"))
    domain = Column(String(255))
    source = Column(String(100), nullable=True)
    title = Column(String(500), nullable=True)
    is_live = Column(Integer, default=0) # 0=Off, 1=On
    is_lfi = Column(Integer, default=0) # 0=Not Vuln, 1=Vulnerable
    timestamp = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    target = relationship("Target", back_populates="subdomains")


class SecurityData(Base):
    """Stores lists of IPs, Parameters, Technologies, Cloud Resources, API Routes, Screenshots."""

    __tablename__ = "security_data"

    id = Column(Integer, primary_key=True)
    target_id = Column(String(36), ForeignKey("targets.id"), unique=True)

    ips = Column(JSON, default=list)
    endpoints = Column(JSON, default=list)
    parameters = Column(JSON, default=list)
    technologies = Column(JSON, default=list)
    cloud_resources = Column(JSON, default=list)
    api_routes = Column(JSON, default=dict)
    screenshots = Column(JSON, default=list)
    secrets = Column(JSON, default=list)
    assets = Column(JSON, default=[])
    ports = Column(JSON, default=list)
    js_findings = Column(JSON, default=list)
    hunter_logs = Column(JSON, default=list)
    shodan_intel = Column(JSON, default=list)
    mobile_findings = Column(JSON, default=dict) # { "category_id": [items...] }

    target = relationship("Target", back_populates="security_data")


class Mission(Base):
    __tablename__ = "missions"

    id = Column(String(36), primary_key=True)
    prompt = Column(Text, nullable=False)
    scheduled_at = Column(Float, nullable=False)
    interval_days = Column(Integer, default=0)  # DEPRECATED
    interval_seconds = Column(Integer, default=0)
    is_enabled = Column(Integer, default=1) # 0 = disabled, 1 = enabled
    last_run_at = Column(Float, nullable=True)
    status = Column(String(50), default="Pending")  # Pending, Running, Completed, Failed
    created_at = Column(Float, default=lambda: datetime.datetime.now().timestamp())
    result = Column(Text, nullable=True)


# Database Setup
DB_PATH = os.path.join(os.getcwd(), "data", "scans.db")
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

engine = create_engine(
    f"sqlite:///{DB_PATH}", connect_args={"check_same_thread": False}
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db():
    Base.metadata.create_all(bind=engine)
    # Enable WAL mode for high concurrency
    with engine.connect() as con:
        con.execute(text("PRAGMA journal_mode=WAL"))
        # Automatic column migration for existing DBs
        try:
            con.execute(
                text("ALTER TABLE targets ADD COLUMN completed_steps JSON DEFAULT '[]'")
            )
            con.commit()
        except Exception:
            pass
        try:
            con.execute(text("ALTER TABLE targets ADD COLUMN paused INTEGER DEFAULT 0"))
            con.commit()
        except Exception:
            pass
        try:
            con.execute(
                text("ALTER TABLE targets ADD COLUMN enabled_steps JSON DEFAULT '[]'")
            )
            con.commit()
        except Exception:
            pass
        try:
            con.execute(
                text("ALTER TABLE security_data ADD COLUMN endpoints JSON DEFAULT '[]'")
            )
            con.commit()
        except Exception:
            pass
        try:
            con.execute(
                text("ALTER TABLE security_data ADD COLUMN secrets JSON DEFAULT '[]'")
            )
            con.commit()
        except Exception:
            pass
        try:
            con.execute(
                text("ALTER TABLE security_data ADD COLUMN assets JSON DEFAULT '[]'")
            )
            con.commit()
            # Migrate old js_assets to assets if it existed
            try:
                con.execute(
                    text(
                        "UPDATE security_data SET assets = js_assets WHERE js_assets IS NOT NULL AND (assets IS NULL OR assets = '[]')"
                    )
                )
                con.commit()
            except Exception:
                pass
        except Exception:
            pass
        try:
            con.execute(
                text(
                    "ALTER TABLE security_data ADD COLUMN js_findings JSON DEFAULT '[]'"
                )
            )
            con.commit()
        except Exception:
            pass
        try:
            con.execute(text("ALTER TABLE targets ADD COLUMN target_type String(20) DEFAULT 'web'"))
            con.commit()
        except Exception:
            pass
        try:
            con.execute(text("ALTER TABLE targets ADD COLUMN package_name String(255)"))
            con.commit()
        except Exception:
            pass
        try:
            con.execute(text("ALTER TABLE security_data ADD COLUMN shodan_intel JSON DEFAULT '[]'"))
            con.commit()
        except Exception:
            pass
        try:
            con.execute(text("ALTER TABLE security_data ADD COLUMN mobile_findings JSON DEFAULT '{}'"))
            con.commit()
        except Exception:
            pass
        # Mission table migrations
        try:
            con.execute(text("ALTER TABLE missions ADD COLUMN interval_days INTEGER DEFAULT 0"))
            con.commit()
        except Exception:
            pass
        try:
            con.execute(text("ALTER TABLE missions ADD COLUMN last_run_at FLOAT"))
            con.commit()
        except Exception:
            pass
        try:
            con.execute(text("ALTER TABLE missions ADD COLUMN interval_seconds INTEGER DEFAULT 0"))
            con.commit()
        except Exception:
            pass
        try:
            con.execute(text("ALTER TABLE security_data ADD COLUMN api_routes JSON DEFAULT '{}'"))
            con.commit()
        except Exception:
            pass
        try:
            con.execute(text("ALTER TABLE security_data ADD COLUMN js_findings JSON DEFAULT '[]'"))
            con.commit()
        except Exception:
            pass
        try:
            con.execute(text("ALTER TABLE security_data ADD COLUMN hunter_logs JSON DEFAULT '[]'"))
            con.commit()
        except Exception:
            pass
        try:
            con.execute(text("ALTER TABLE targets ADD COLUMN skipped_steps JSON DEFAULT '[]'"))
            con.commit()
        except Exception:
            pass
        try:
            con.execute(text("ALTER TABLE missions ADD COLUMN is_enabled INTEGER DEFAULT 1"))
            con.commit()
        except Exception:
            pass
        # Subdomain table migrations
        try:
            con.execute(text("ALTER TABLE subdomains ADD COLUMN title TEXT"))
            con.commit()
        except Exception:
            pass
        try:
            con.execute(text("ALTER TABLE subdomains ADD COLUMN is_live INTEGER DEFAULT 0"))
            con.commit()
        except Exception:
            pass
        try:
            con.execute(text("ALTER TABLE subdomains ADD COLUMN is_lfi INTEGER DEFAULT 0"))
            con.commit()
        except Exception:
            pass
