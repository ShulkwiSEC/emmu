import argparse
import logging
import os
import sys
import threading

import uvicorn

# ---------------------------------------
# Ensure project paths are in sys.path
# ---------------------------------------
base_dir = os.path.dirname(os.path.abspath(__file__))
cai_src = os.path.join(base_dir, "cai", "src")

if os.path.exists(cai_src):
    sys.path.insert(0, cai_src)

if base_dir not in sys.path:
    sys.path.insert(0, base_dir)

# ---------------------------------------
# Import config first and ensure dirs
# ---------------------------------------
from core.core.config import Config

# Ensure directories (logs, workspace, etc.) exist BEFORE any manager imports
Config.ensure_dirs()

LOGS_DIR = Config.LOGS_DIR

# ---------------------------------------
# Now safe to import rest of project
# ---------------------------------------
from core.app import app

# ---------------------------------------
# Setup Logging
# ---------------------------------------
# Global app logger
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(os.path.join(LOGS_DIR, "emmu.log")),
    ],
)

# Dedicated logger for CAI SDK internals
cai_logger = logging.getLogger("cai")
cai_handler = logging.FileHandler(os.path.join(LOGS_DIR, "cai.log"))
cai_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
cai_logger.addHandler(cai_handler)
cai_logger.setLevel(logging.DEBUG)

# Dedicated logger for Agent Thought Chains
thoughts_logger = logging.getLogger("emmu.thoughts")
thoughts_handler = logging.FileHandler(os.path.join(LOGS_DIR, "thoughts.log"))
thoughts_handler.setFormatter(logging.Formatter("%(asctime)s: %(message)s"))
thoughts_logger.addHandler(thoughts_handler)
thoughts_logger.setLevel(logging.INFO)

logger = logging.getLogger("emmu.run")


# ---------------------------------------
# Web UI starter
# ---------------------------------------
def start_web_ui():
    try:
        from core.ui import run_ui

        logger.info("🌐 Starting Web Management UI on port 5000...")
        run_ui(port=5000)
    except Exception as e:
        logger.error(f"❌ Web UI failed to start: {e}")


# ---------------------------------------
# Main entry point
# ---------------------------------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="emmu - Cyber AI Bridge")
    parser.add_argument(
        "--web", action="store_true", help="Launch the Web Management UI"
    )
    args = parser.parse_args()

    # Start UI in background thread if requested
    if args.web:
        ui_thread = threading.Thread(target=start_web_ui, daemon=True)
        ui_thread.start()

    logger.info("🚀 Starting emmu Bridge Server...")

    # Start FastAPI app using uvicorn
    uvicorn.run(app, host="0.0.0.0", port=Config.LISTEN_PORT)