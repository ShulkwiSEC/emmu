"""
database.py — fixes applied:
  1. SecurityData.assets: mutable default [] → lambda: [] (SQLAlchemy requires callables for mutable defaults)
  2. All other defaults already use lambda — confirmed consistent
"""

import datetime
import logging
import os

from sqlalchemy import (JSON, Column, Float, ForeignKey, Integer, String, Text,
                        UniqueConstraint, create_engine, text)
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import declarative_base, relationship, sessionmaker
from sqlalchemy.pool import NullPool

Base = declarative_base()
logger = logging.getLogger("emmu-db")


class Target(Base):
    __tablename__ = "targets"

    id             = Column(String(36), primary_key=True)
    domain         = Column(String(255), nullable=False)
    source         = Column(String(100), default="other")
    program_name   = Column(String(255), nullable=True)
    program_handle = Column(String(255), nullable=True)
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
    config         = Column(JSON, default=dict)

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


class AnalysisCampaign(Base):
    __tablename__ = "analysis_campaigns"

    id = Column(String(36), primary_key=True)
    name = Column(String(255), nullable=False)
    status = Column(String(50), default="Idle")
    summary = Column(Text, default="")
    intake_mode = Column(String(50), default="mixed")
    current_phase = Column(String(100), default="")
    current_step = Column(String(100), default="")
    progress = Column(Integer, default=0)
    logs = Column(Text, default="")
    allowed_agent_ids = Column(JSON, default=list)
    config = Column(JSON, default=dict)
    v = Column(
        JSON,
        default=lambda: {
            "status": 1,
            "logs": 1,
            "artifacts": 1,
            "findings": 1,
            "messages": 1,
            "runtime": 1,
            "plugin_data": 1,
        },
    )
    created_at = Column(Float, default=lambda: datetime.datetime.now().timestamp())
    updated_at = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    artifacts = relationship(
        "AnalysisArtifact", back_populates="campaign", cascade="all, delete-orphan"
    )
    findings = relationship(
        "AnalysisFinding", back_populates="campaign", cascade="all, delete-orphan"
    )
    data = relationship(
        "AnalysisData",
        back_populates="campaign",
        uselist=False,
        cascade="all, delete-orphan",
    )
    messages = relationship(
        "AnalysisMessage", back_populates="campaign", cascade="all, delete-orphan"
    )
    memory_items = relationship(
        "AnalysisMemoryItem", back_populates="campaign", cascade="all, delete-orphan"
    )
    memory_edges = relationship(
        "AnalysisMemoryEdge", back_populates="campaign", cascade="all, delete-orphan"
    )
    memory_snapshots = relationship(
        "AnalysisMemorySnapshot", back_populates="campaign", cascade="all, delete-orphan"
    )
    agent_tasks = relationship(
        "AnalysisAgentTask", back_populates="campaign", cascade="all, delete-orphan"
    )


class AnalysisArtifact(Base):
    __tablename__ = "analysis_artifacts"

    id = Column(String(36), primary_key=True)
    campaign_id = Column(String(36), ForeignKey("analysis_campaigns.id"))
    artifact_kind = Column(String(50), default="file")
    source_type = Column(String(50), default="upload")
    source_ref = Column(String(1000), default="")
    local_path = Column(String(1000), default="")
    detected_type = Column(String(255), default="")
    entrypoint = Column(String(1000), default="")
    status = Column(String(50), default="Queued")
    artifact_meta = Column("metadata", JSON, default=dict)
    created_at = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    campaign = relationship("AnalysisCampaign", back_populates="artifacts")


class AnalysisFinding(Base):
    __tablename__ = "analysis_findings"

    id = Column(Integer, primary_key=True)
    campaign_id = Column(String(36), ForeignKey("analysis_campaigns.id"))
    artifact_id = Column(String(36), ForeignKey("analysis_artifacts.id"), nullable=True)
    status = Column(String(50), default="active")
    severity = Column(String(50), default="info")
    category = Column(String(100), default="")
    title = Column(String(255), default="")
    description = Column(Text, default="")
    evidence = Column(Text, default="")
    file_ref = Column(String(1000), default="")
    writeup = Column(Text, default="")
    affected_components = Column(Text, default="")
    poc = Column(Text, default="")
    impact = Column(Text, default="")
    recommendation = Column(Text, default="")
    exploit_status = Column(String(50), default="not_started")
    exploit_command = Column(Text, default="")
    exploit_path = Column(String(1000), default="")
    exploit_output = Column(Text, default="")
    exploit_output_path = Column(String(1000), default="")
    exploit_log = Column(Text, default="")
    finding_meta = Column("metadata", JSON, default=dict)
    created_at = Column(Float, default=lambda: datetime.datetime.now().timestamp())
    updated_at = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    campaign = relationship("AnalysisCampaign", back_populates="findings")


class AnalysisData(Base):
    __tablename__ = "analysis_data"

    id = Column(Integer, primary_key=True)
    campaign_id = Column(String(36), ForeignKey("analysis_campaigns.id"), unique=True)
    dependencies = Column(JSON, default=list)
    secrets = Column(JSON, default=list)
    services = Column(JSON, default=list)
    imports = Column(JSON, default=list)
    manifests = Column(JSON, default=list)
    runtime_events = Column(JSON, default=list)
    sbom = Column(JSON, default=list)
    plugin_data = Column(JSON, default=dict)

    campaign = relationship("AnalysisCampaign", back_populates="data")


class AnalysisMessage(Base):
    __tablename__ = "analysis_messages"

    id = Column(Integer, primary_key=True)
    campaign_id = Column(String(36), ForeignKey("analysis_campaigns.id"))
    role = Column(String(20))
    text = Column(Text)
    files = Column(JSON, default=list)
    timestamp = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    campaign = relationship("AnalysisCampaign", back_populates="messages")


class AnalysisMemoryItem(Base):
    __tablename__ = "analysis_memory_items"

    id = Column(Integer, primary_key=True)
    campaign_id = Column(String(36), ForeignKey("analysis_campaigns.id"))
    artifact_id = Column(String(36), ForeignKey("analysis_artifacts.id"), nullable=True)
    memory_type = Column(String(50), default="fact")
    scope = Column(String(50), default="campaign")
    title = Column(String(255), default="")
    content = Column(Text, default="")
    status = Column(String(50), default="active")
    importance = Column(Float, default=0.5)
    tags = Column(JSON, default=list)
    memory_meta = Column("metadata", JSON, default=dict)
    created_at = Column(Float, default=lambda: datetime.datetime.now().timestamp())
    updated_at = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    campaign = relationship("AnalysisCampaign", back_populates="memory_items")


class AnalysisMemoryEdge(Base):
    __tablename__ = "analysis_memory_edges"

    id = Column(Integer, primary_key=True)
    campaign_id = Column(String(36), ForeignKey("analysis_campaigns.id"))
    source_item_id = Column(Integer, ForeignKey("analysis_memory_items.id"))
    target_item_id = Column(Integer, ForeignKey("analysis_memory_items.id"))
    relation = Column(String(100), default="references")
    edge_meta = Column("metadata", JSON, default=dict)
    created_at = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    campaign = relationship("AnalysisCampaign", back_populates="memory_edges")


class AnalysisMemorySnapshot(Base):
    __tablename__ = "analysis_memory_snapshots"

    id = Column(Integer, primary_key=True)
    campaign_id = Column(String(36), ForeignKey("analysis_campaigns.id"))
    phase = Column(String(100), default="")
    summary = Column(Text, default="")
    snapshot_meta = Column("metadata", JSON, default=dict)
    created_at = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    campaign = relationship("AnalysisCampaign", back_populates="memory_snapshots")


class AnalysisAgentTask(Base):
    __tablename__ = "analysis_agent_tasks"
    __table_args__ = (UniqueConstraint("campaign_id", "task_key", name="uq_analysis_agent_task_campaign_key"),)

    id = Column(Integer, primary_key=True)
    campaign_id = Column(String(36), ForeignKey("analysis_campaigns.id"))
    task_key = Column(String(64), nullable=False)
    parent_task_id = Column(String(64), nullable=True)
    artifact_id = Column(String(36), ForeignKey("analysis_artifacts.id"), nullable=True)
    task_type = Column(String(50), default="workflow")
    title = Column(String(255), default="")
    status = Column(String(50), default="pending")
    owner = Column(String(100), default="system")
    priority = Column(Integer, default=50)
    details = Column(Text, default="")
    task_meta = Column("metadata", JSON, default=dict)
    created_at = Column(Float, default=lambda: datetime.datetime.now().timestamp())
    updated_at = Column(Float, default=lambda: datetime.datetime.now().timestamp())

    campaign = relationship("AnalysisCampaign", back_populates="agent_tasks")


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


def _migrate_analysis_agent_tasks_table(con):
    """Ensure analysis_agent_tasks.id is an INTEGER PRIMARY KEY.

    If the existing table schema does not define `id` as an INTEGER PRIMARY KEY
    (which prevents SQLite from autogenerating rowids), recreate the table with
    the correct schema and copy existing rows. This is done safely inside a
    try/except so it won't break init on unexpected schemas.
    """
    try:
        row = con.execute(text("SELECT sql FROM sqlite_master WHERE type='table' AND name='analysis_agent_tasks'")).fetchone()
        if not row or not row[0]:
            return
        sql = str(row[0] or "").lower()
        # If table already declares id as INTEGER PRIMARY KEY, nothing to do
        if "id integer primary key" in sql:
            return

        # Create a new table with correct PK and copy data across. Use
        # forgiving column names to match existing columns where possible.
        con.execute(text(
            """
            CREATE TABLE IF NOT EXISTS analysis_agent_tasks_new (
                id INTEGER PRIMARY KEY,
                campaign_id VARCHAR(36),
                task_key VARCHAR(64) DEFAULT '',
                parent_task_id VARCHAR(64),
                artifact_id VARCHAR(36),
                task_type VARCHAR(50) DEFAULT 'workflow',
                title VARCHAR(255) DEFAULT '',
                status VARCHAR(50) DEFAULT 'pending',
                owner VARCHAR(100) DEFAULT 'system',
                priority INTEGER DEFAULT 50,
                details TEXT DEFAULT '',
                metadata JSON DEFAULT '{}',
                created_at FLOAT,
                updated_at FLOAT
            )
            """
        ))

        # Attempt to copy existing data. If some columns are missing this may
        # still succeed for the subset available.
        con.execute(text(
            """
            INSERT INTO analysis_agent_tasks_new (campaign_id, task_key, parent_task_id, artifact_id, task_type, title, status, owner, priority, details, metadata, created_at, updated_at)
            SELECT campaign_id, task_key, parent_task_id, artifact_id, task_type, title, status, owner, priority, details, metadata, created_at, updated_at
            FROM analysis_agent_tasks
            """
        ))

        con.execute(text("DROP TABLE IF EXISTS analysis_agent_tasks"))
        con.execute(text("ALTER TABLE analysis_agent_tasks_new RENAME TO analysis_agent_tasks"))

        # Recreate the unique index used by the model
        con.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_analysis_agent_task_campaign_key ON analysis_agent_tasks (campaign_id, task_key)"))
        con.commit()
    except Exception:
        # If migration fails, don't block init — leave as-is and let the
        # application surface errors at runtime so the operator can inspect.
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
        _safe_alter(con, "ALTER TABLE targets ADD COLUMN source VARCHAR(100) DEFAULT 'other'")
        _safe_alter(con, "ALTER TABLE targets ADD COLUMN program_name VARCHAR(255)")
        _safe_alter(con, "ALTER TABLE targets ADD COLUMN program_handle VARCHAR(255)")
        _safe_alter(con, "ALTER TABLE targets ADD COLUMN config JSON DEFAULT '{}'")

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
        _safe_alter(con, "ALTER TABLE analysis_agent_tasks ADD COLUMN task_key VARCHAR(64) DEFAULT ''")
        _safe_alter(con, "ALTER TABLE analysis_findings ADD COLUMN status VARCHAR(50) DEFAULT 'active'")
        _safe_alter(con, "ALTER TABLE analysis_findings ADD COLUMN writeup TEXT DEFAULT ''")
        _safe_alter(con, "ALTER TABLE analysis_findings ADD COLUMN affected_components TEXT DEFAULT ''")
        _safe_alter(con, "ALTER TABLE analysis_findings ADD COLUMN poc TEXT DEFAULT ''")
        _safe_alter(con, "ALTER TABLE analysis_findings ADD COLUMN impact TEXT DEFAULT ''")
        _safe_alter(con, "ALTER TABLE analysis_findings ADD COLUMN recommendation TEXT DEFAULT ''")
        _safe_alter(con, "ALTER TABLE analysis_findings ADD COLUMN exploit_status VARCHAR(50) DEFAULT 'not_started'")
        _safe_alter(con, "ALTER TABLE analysis_findings ADD COLUMN exploit_command TEXT DEFAULT ''")
        _safe_alter(con, "ALTER TABLE analysis_findings ADD COLUMN exploit_path VARCHAR(1000) DEFAULT ''")
        _safe_alter(con, "ALTER TABLE analysis_findings ADD COLUMN exploit_output TEXT DEFAULT ''")
        _safe_alter(con, "ALTER TABLE analysis_findings ADD COLUMN exploit_output_path VARCHAR(1000) DEFAULT ''")
        _safe_alter(con, "ALTER TABLE analysis_findings ADD COLUMN exploit_log TEXT DEFAULT ''")
        _safe_alter(con, "ALTER TABLE analysis_findings ADD COLUMN metadata JSON DEFAULT '{}'")
        _safe_alter(con, "ALTER TABLE analysis_findings ADD COLUMN updated_at FLOAT")

        # Migrate old js_assets column to assets if it existed
        try:
            con.execute(text(
                "UPDATE security_data SET assets = js_assets "
                "WHERE js_assets IS NOT NULL AND (assets IS NULL OR assets = '[]')"
            ))
            con.commit()
        except Exception:
            pass

        try:
            con.execute(text("UPDATE analysis_findings SET updated_at = created_at WHERE updated_at IS NULL"))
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
        # Ensure analysis_agent_tasks has an INTEGER PRIMARY KEY `id` so
        # SQLite will autogenerate rowids. If the existing table schema does
        # not declare `id INTEGER PRIMARY KEY`, migrate it now.
        try:
            _migrate_analysis_agent_tasks_table(con)
        except Exception:
            pass
