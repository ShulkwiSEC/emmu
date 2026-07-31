import os
import sys
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

try:
    from core.emmuOEC.manager import ANALYSIS_MANAGER
    from core.emmuOEC.pipeline import ANALYSIS_PIPELINE
except Exception as exc:
    print('Failed to import emmu modules:', exc)
    traceback.print_exc()
    sys.exit(1)

if len(sys.argv) < 2:
    print('Usage: python scripts/relaunch_campaign.py <campaign_id>')
    sys.exit(2)

cid = sys.argv[1]
try:
    print('Relaunching campaign', cid)
    ok = ANALYSIS_MANAGER.relaunch_campaign(cid, full_relaunch=False)
    print('relaunch_campaign returned', ok)
    ANALYSIS_PIPELINE.start_campaign(cid)
    print('Requested start for campaign', cid)
except Exception as exc:
    print('Error during relaunch/start:', exc)
    traceback.print_exc()
    sys.exit(3)
