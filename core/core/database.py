"""
database.py — fixes applied:
  1. SecurityData.assets: mutable default [] → lambda: [] (SQLAlchemy requires callables for mutable defaults)
  2. All other defaults already use lambda — confirmed consistent
"""

import datetime
import logging
import os

from sqlalchemy import (JSON, Column, Float, ForeignKey, Integer, String, Text,
                        create_engine, text)
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship, sessionmaker
from sqlalchemy.pool import NullPool

Base = declarative_base()
logger = logging.getLogger("emmu-db")


class Target(Base):
    __tablename__ = "targets"

    id             = Column(String(36), primary_key=True)
    domain         = Column(String(255), nullable=False)
    target_type    = Column(String(20), default="web")  # 'web' or 'mobile'
    package_name   = Column(String(255), nullable=True)
    status         = Column(String(50), default="Idle")
    paused         = Column(Integer, default=0)         # 0=Running, 1=Paused
    schedule       = Column(String(100), nullable=True)
    last_scanned   = Column(Float, default=0.0)
    added_at       = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    # Progress & Tracking
    current_phase  = Column(String(100), default="")
    current_step   = Column(String(100), default="")
    scan_progress  = Column(Integer, default=0)
    version        = Column(Integer, default=1)

    v = Column(
        JSON,
        default=lambda: {
            "status": 1, "logs": 1, "findings": 1, "subdomains": 1,
            "endpoints": 1, "params": 1, "ips": 1, "api": 1,
            "cloud": 1, "ss": 1, "source_code": 1,
        },
    )

    phase_history = Column(JSON, default=list)
    intelligence  = Column(
        JSON,
        default=lambda: {
            "parameters": {}, "js_assets": {},
            "risk_score": 0.0, "confidence": 0.0,
        },
    )
    drift          = Column(JSON, default=dict)
    completed_steps= Column(JSON, default=list)
    enabled_steps  = Column(JSON, default=list)
    skipped_steps  = Column(JSON, default=list)

    logs = Column(Text, default="")

    findings = relationship(
        "Finding", back_populates="target", cascade="all, delete-orphan"
    )
    subdomains = relationship(
        "Subdomain", back_populates="target", cascade="all, delete-orphan"
    )
    security_data = relationship(
        "SecurityData", back_populates="target",
        uselist=False, cascade="all, delete-orphan",
    )


class Finding(Base):
    __tablename__ = "findings"

    id          = Column(Integer, primary_key=True)
    target_id   = Column(String(36), ForeignKey("targets.id"))
    name        = Column(String(255))
    severity    = Column(String(50))
    description = Column(Text)
    evidence    = Column(Text, nullable=True)
    timestamp   = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    target = relationship("Target", back_populates="findings")


class Subdomain(Base):
    __tablename__ = "subdomains"

    id        = Column(Integer, primary_key=True)
    target_id = Column(String(36), ForeignKey("targets.id"))
    domain    = Column(String(255))
    source    = Column(String(100), nullable=True)
    title     = Column(String(500), nullable=True)
    is_live   = Column(Integer, default=0)  # 0=Off, 1=On
    is_lfi    = Column(Integer, default=0)  # 0=Safe, 1=Vulnerable
    timestamp = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    target = relationship("Target", back_populates="subdomains")


class SecurityData(Base):
    """Stores lists of IPs, Parameters, Technologies, Cloud Resources, API Routes, etc."""

    __tablename__ = "security_data"

    id             = Column(Integer, primary_key=True)
    target_id      = Column(String(36), ForeignKey("targets.id"), unique=True)

    ips            = Column(JSON, default=list)
    endpoints      = Column(JSON, default=list)
    parameters     = Column(JSON, default=list)
    technologies   = Column(JSON, default=list)
    cloud_resources= Column(JSON, default=list)
    api_routes     = Column(JSON, default=dict)
    screenshots    = Column(JSON, default=list)
    secrets        = Column(JSON, default=list)
    # FIX: was `default=[]` — mutable default causes all rows to share the same list object
    assets         = Column(JSON, default=list)
    ports          = Column(JSON, default=list)
    js_findings    = Column(JSON, default=list)
    hunter_logs    = Column(JSON, default=list)
    shodan_intel   = Column(JSON, default=list)
    mobile_findings= Column(JSON, default=dict)
    plugin_data    = Column(JSON, default=dict)

    target = relationship("Target", back_populates="security_data")


class Mission(Base):
    __tablename__ = "missions"

    id              = Column(String(36), primary_key=True)
    prompt          = Column(Text, nullable=False)
    scheduled_at    = Column(Float, nullable=False)
    interval_days   = Column(Integer, default=0)    # DEPRECATED
    interval_seconds= Column(Integer, default=0)
    is_enabled      = Column(Integer, default=1)    # 0=disabled, 1=enabled
    last_run_at     = Column(Float, nullable=True)
    status          = Column(String(50), default="Pending")
    created_at      = Column(Float, default=lambda: datetime.datetime.now().timestamp())
    result          = Column(Text, nullable=True)


class ChatMessage(Base):
    __tablename__ = "chat_messages"

    id        = Column(Integer, primary_key=True)
    role      = Column(String(20))  # 'user' or 'agent'
    text      = Column(Text)
    files     = Column(JSON, default=list)  # List of {name, path}
    timestamp = Column(Float, default=lambda: datetime.datetime.now().timestamp())


class CTFEvent(Base):
    __tablename__ = "ctf_events"

    id           = Column(String(36), primary_key=True)
    name         = Column(String(255), nullable=False)
    description  = Column(Text, nullable=True)
    platform     = Column(String(50), nullable=False) # 'ctfd', 'rctf', 'custom'
    api_endpoint = Column(String(500), nullable=False)
    api_token    = Column(String(500), nullable=True)
    flag_format  = Column(String(100), nullable=True) # e.g. "flag{...}"
    config       = Column(JSON, default=dict) # Custom API mapping
    enabled_agents = Column(JSON, default=list) # List of agent IDs allowed for this event
    status       = Column(String(50), default="Active")
    scheduled_at = Column(Float, nullable=True) # Future timestamp to launch
    created_at   = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    challenges = relationship("CTFChallenge", back_populates="event", cascade="all, delete-orphan")


class CTFChallenge(Base):
    __tablename__ = "ctf_challenges"

    id           = Column(String(36), primary_key=True)
    event_id     = Column(String(36), ForeignKey("ctf_events.id"))
    external_id  = Column(String(100)) # ID from the CTF platform
    name         = Column(String(255), nullable=False)
    category     = Column(String(100), nullable=True)
    description  = Column(Text, nullable=True)
    points       = Column(Integer, default=0)
    files        = Column(JSON, default=list) # List of {name, url, local_path}
    challenge_meta = Column(JSON, default=dict) # connection_info, hints, tags, solves, etc.
    
    status       = Column(String(50), default="Unsolved") # 'Unsolved', 'Solving', 'Solved', 'Failed'
    solver_logs  = Column(Text, default="")
    found_flag   = Column(String(255), nullable=True)
    
    last_attempt = Column(Float, nullable=True)
    created_at   = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    event = relationship("CTFEvent", back_populates="challenges")


class CTFPromptTemplate(Base):
    __tablename__ = "ctf_prompt_templates"

    id          = Column(Integer, primary_key=True)
    category    = Column(String(100), unique=True, nullable=False) # e.g. 'web', 'pwn', 'default'
    template    = Column(Text, nullable=False)
    description = Column(String(255), nullable=True)
    created_at  = Column(Float, default=lambda: datetime.datetime.now().timestamp())


# ── Database Setup ────────────────────────────────────────────────────────────
from core.core.config import Config

DB_PATH = Config.DB_PATH

# SQLAlchemy requires 4 slashes for absolute paths on Linux/WSL
# If DB_PATH starts with /, f"sqlite:///{DB_PATH}" becomes sqlite:////path
_db_uri = f"sqlite:///{DB_PATH}"

# SQLite in emmu is hit from many short-lived background threads and polling
# endpoints. NullPool avoids QueuePool exhaustion under bursty solver loads.
engine = create_engine(
    _db_uri,
    connect_args={"check_same_thread": False, "timeout": 60},
    poolclass=NullPool,
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def _is_windows_mount_db() -> bool:
    return DB_PATH.startswith("/mnt/")


def _cleanup_sqlite_sidecars():
    for suffix in ("-shm", "-wal"):
        sidecar = f"{DB_PATH}{suffix}"
        if not os.path.exists(sidecar):
            continue
        try:
            os.remove(sidecar)
            logger.warning(f"Removed stale SQLite sidecar: {sidecar}")
        except OSError as exc:
            logger.warning(f"Failed to remove SQLite sidecar {sidecar}: {exc}")


def _create_all_with_recovery():
    try:
        Base.metadata.create_all(bind=engine)
    except OperationalError as exc:
        if "disk I/O error" not in str(exc) or not _is_windows_mount_db():
            raise

        logger.warning(
            "SQLite disk I/O error during schema init on a /mnt/ path; "
            "cleaning sidecars and retrying with safer journal settings."
        )
        engine.dispose()
        _cleanup_sqlite_sidecars()
        Base.metadata.create_all(bind=engine)


def _configure_sqlite_pragmas(con):
    if _is_windows_mount_db():
        con.execute(text("PRAGMA journal_mode=DELETE"))
        con.execute(text("PRAGMA synchronous=FULL"))
        return

    try:
        con.execute(text("PRAGMA journal_mode=WAL"))
        con.execute(text("PRAGMA synchronous=NORMAL"))
    except Exception:
        con.execute(text("PRAGMA journal_mode=DELETE"))
        con.execute(text("PRAGMA synchronous=FULL"))


def _safe_alter(con, stmt: str):
    """Execute an ALTER TABLE statement, ignoring 'duplicate column' errors."""
    try:
        con.execute(text(stmt))
        con.commit()
    except Exception:
        pass


def init_db():
    _create_all_with_recovery()

    with engine.connect() as con:
        try:
            _configure_sqlite_pragmas(con)
        except Exception:
            pass

        # ── Target migrations ─────────────────────────────────────────────
        _safe_alter(con, "ALTER TABLE targets ADD COLUMN completed_steps JSON DEFAULT '[]'")
        _safe_alter(con, "ALTER TABLE targets ADD COLUMN paused INTEGER DEFAULT 0")
        _safe_alter(con, "ALTER TABLE targets ADD COLUMN enabled_steps JSON DEFAULT '[]'")
        _safe_alter(con, "ALTER TABLE targets ADD COLUMN skipped_steps JSON DEFAULT '[]'")
        _safe_alter(con, "ALTER TABLE targets ADD COLUMN target_type VARCHAR(20) DEFAULT 'web'")
        _safe_alter(con, "ALTER TABLE targets ADD COLUMN package_name VARCHAR(255)")

        # ── SecurityData migrations ───────────────────────────────────────
        _safe_alter(con, "ALTER TABLE security_data ADD COLUMN endpoints JSON DEFAULT '[]'")
        _safe_alter(con, "ALTER TABLE security_data ADD COLUMN secrets JSON DEFAULT '[]'")
        _safe_alter(con, "ALTER TABLE security_data ADD COLUMN assets JSON DEFAULT '[]'")
        _safe_alter(con, "ALTER TABLE security_data ADD COLUMN js_findings JSON DEFAULT '[]'")
        _safe_alter(con, "ALTER TABLE security_data ADD COLUMN api_routes JSON DEFAULT '{}'")
        _safe_alter(con, "ALTER TABLE security_data ADD COLUMN hunter_logs JSON DEFAULT '[]'")
        _safe_alter(con, "ALTER TABLE security_data ADD COLUMN shodan_intel JSON DEFAULT '[]'")
        _safe_alter(con, "ALTER TABLE security_data ADD COLUMN mobile_findings JSON DEFAULT '{}'")
        _safe_alter(con, "ALTER TABLE security_data ADD COLUMN ports JSON DEFAULT '[]'")
        _safe_alter(con, "ALTER TABLE security_data ADD COLUMN plugin_data JSON DEFAULT '{}'")

        # Migrate old js_assets column to assets if it existed
        try:
            con.execute(text(
                "UPDATE security_data SET assets = js_assets "
                "WHERE js_assets IS NOT NULL AND (assets IS NULL OR assets = '[]')"
            ))
            con.commit()
        except Exception:
            pass

        # ── Subdomain migrations ──────────────────────────────────────────
        _safe_alter(con, "ALTER TABLE subdomains ADD COLUMN title TEXT")
        _safe_alter(con, "ALTER TABLE subdomains ADD COLUMN is_live INTEGER DEFAULT 0")
        _safe_alter(con, "ALTER TABLE subdomains ADD COLUMN is_lfi INTEGER DEFAULT 0")

        # ── Mission migrations ────────────────────────────────────────────
        _safe_alter(con, "ALTER TABLE missions ADD COLUMN interval_days INTEGER DEFAULT 0")
        _safe_alter(con, "ALTER TABLE missions ADD COLUMN last_run_at FLOAT")
        _safe_alter(con, "ALTER TABLE missions ADD COLUMN interval_seconds INTEGER DEFAULT 0")
        _safe_alter(con, "ALTER TABLE missions ADD COLUMN is_enabled INTEGER DEFAULT 1")

        # ── CTF migrations ────────────────────────────────────────────────
        _safe_alter(con, "ALTER TABLE ctf_events ADD COLUMN scheduled_at FLOAT")
        _safe_alter(con, "ALTER TABLE ctf_events ADD COLUMN flag_format VARCHAR(100)")
        _safe_alter(con, "ALTER TABLE ctf_events ADD COLUMN config JSON DEFAULT '{}'")
        _safe_alter(con, "ALTER TABLE ctf_events ADD COLUMN enabled_agents JSON DEFAULT '[]'")
        _safe_alter(con, "ALTER TABLE ctf_events ADD COLUMN description TEXT")
        
        _safe_alter(con, "ALTER TABLE ctf_challenges ADD COLUMN external_id VARCHAR(100)")
        _safe_alter(con, "ALTER TABLE ctf_challenges ADD COLUMN category VARCHAR(100)")
        _safe_alter(con, "ALTER TABLE ctf_challenges ADD COLUMN description TEXT")
        _safe_alter(con, "ALTER TABLE ctf_challenges ADD COLUMN points INTEGER DEFAULT 0")
        _safe_alter(con, "ALTER TABLE ctf_challenges ADD COLUMN files JSON DEFAULT '[]'")
        _safe_alter(con, "ALTER TABLE ctf_challenges ADD COLUMN challenge_meta JSON DEFAULT '{}'")
        _safe_alter(con, "ALTER TABLE ctf_challenges ADD COLUMN status VARCHAR(50) DEFAULT 'Unsolved'")
        _safe_alter(con, "ALTER TABLE ctf_challenges ADD COLUMN solver_logs TEXT")
        _safe_alter(con, "ALTER TABLE ctf_challenges ADD COLUMN found_flag VARCHAR(255)")
        _safe_alter(con, "ALTER TABLE ctf_challenges ADD COLUMN last_attempt FLOAT")
