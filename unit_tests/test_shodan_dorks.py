"""
Standalone Shodan Dorks Pipeline Tester
Run from the project root: python test_shodan_dorks.py <domain>
E.g.:  python test_shodan_dorks.py google.com

This bypasses the full scan pipeline and directly tests the shodan_dorks_intelligence_batched
function so you can confirm: API key works, YAML loads, queries run, matches are attributed.
"""

import sys, os
import asyncio
import logging

# Force UTF-8 output — prevents UnicodeEncodeError on Windows (cp1252 console)
if sys.stdout.encoding.lower() != "utf-8":
    sys.stdout = open(sys.stdout.fileno(), mode="w", encoding="utf-8", buffering=1)
    sys.stderr = open(sys.stderr.fileno(), mode="w", encoding="utf-8", buffering=1)

# Set up basic logging so all log_all() calls are visible
logging.basicConfig(level=logging.DEBUG, format="%(message)s")

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)


async def main():
    domain = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    print(f"\n{'='*60}")
    print(f"  SHODAN DORKS TEST — Target: {domain}")
    print(f"{'='*60}\n")

    # ── 1. Check API key ───────────────────────────────────────────────────────
    from core.core.config import Config
    key = (Config.SHODAN_API_KEY or "").strip()
    if not key:
        print("[FAIL] SHODAN_API_KEY is not set in config. Aborting.")
        return
    print(f"[OK] API Key found: {key[:8]}...{key[-4:]}")

    # ── 2. Check YAML path resolution ─────────────────────────────────────────
    _HERE = os.path.dirname(os.path.abspath(
        os.path.join(PROJECT_ROOT, "core", "bugbounty", "web", "scanner", "steps", "active.py")
    ))
    db_path = os.path.normpath(os.path.join(_HERE, "..", "..", "utils", "dataset", "shodan_dorks_database.yaml"))
    db_path_legacy = os.path.join(PROJECT_ROOT, "core", "bugbounty", "utils", "dataset", "shodan_dorks_database.yaml")

    if os.path.exists(db_path):
        print(f"[OK] YAML found at (relative): {db_path}")
    elif os.path.exists(db_path_legacy):
        print(f"[OK] YAML found at (legacy): {db_path_legacy}")
        db_path = db_path_legacy
    else:
        print(f"[FAIL] YAML not found at either path:\n  {db_path}\n  {db_path_legacy}")
        return

    # ── 3. Check API connectivity with /shodan/host/count (no credits) ────────
    import aiohttp
    TIMEOUT = aiohttp.ClientTimeout(total=15)
    print(f"\n[*] Testing API connectivity (count, no credits consumed)...")
    try:
        test_query = f'hostname:"{domain}"'
        async with aiohttp.ClientSession() as s:
            async with s.get("https://api.shodan.io/shodan/host/count",
                             params={"key": key, "query": test_query},
                             timeout=TIMEOUT) as resp:
                body = await resp.text()
                print(f"    Status: {resp.status}")
                print(f"    Body:   {body[:300]}")
                if resp.status == 200:
                    import json
                    data = json.loads(body)
                    if "error" in data:
                        print(f"[WARN] API returned error: {data['error']} — Check your plan/credits")
                    else:
                        print(f"[OK] count query returned total={data.get('total', 'N/A')}")
                elif resp.status == 401:
                    print("[FAIL] 401 Unauthorized — API key is invalid")
                    return
                else:
                    print(f"[WARN] Unexpected status {resp.status}")
    except Exception as e:
        print(f"[FAIL] Connection error: {e}")
        return

    # ── 4. Run the actual dorks function ──────────────────────────────────────
    print(f"\n[*] Running shodan_dorks_intelligence_batched for {domain}...")
    print("    (root pass: ssl.cert.subject.cn filter)")

    # Patch TARGET_MANAGER to just print logs instead of writing to DB
    import types
    import core.bugbounty.targets as targets_mod
    
    class FakeTM:
        def append_log(self, tid, msg): print(f"    LOG: {msg}")
        def add_shodan_intel(self, tid, item): print(f"    [INTEL] {item.get('category')}: {item.get('ip')}:{item.get('port')} — {item.get('description')}")
        def add_finding(self, tid, sev, name, desc): print(f"    [FINDING] [{sev.upper()}] {name}")

    _orig_tm = targets_mod.TARGET_MANAGER
    targets_mod.TARGET_MANAGER = FakeTM()

    domain_map = {domain: "TEST_TARGET_ID"}
    from core.bugbounty.web.scanner.steps.active import shodan_dorks_intelligence_batched
    
    try:
        await shodan_dorks_intelligence_batched([domain], domain_map, is_root_only=True)
        print("\n[*] Subdomain pass (hostname: filter)...")
        await shodan_dorks_intelligence_batched([domain], domain_map, is_root_only=False)
    finally:
        targets_mod.TARGET_MANAGER = _orig_tm

    print(f"\n{'='*60}")
    print("  TEST COMPLETE")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    asyncio.run(main())
