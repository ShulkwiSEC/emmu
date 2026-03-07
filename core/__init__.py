import os
import sys

# Ensure local CAI source is in path
cai_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "cai", "src"))
if os.path.exists(cai_path) and cai_path not in sys.path:
    sys.path.insert(0, cai_path)
