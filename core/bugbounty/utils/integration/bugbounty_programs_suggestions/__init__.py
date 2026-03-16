from .hackerone import HackerOne
from .intigriti import Intigriti

def fetch_bugbounty_suggestions(config, program_type="web", only_private=False,
                                 max_reports=500, only_new=False, limit=30, platform="all"):
    results = []
    filters = dict(program_type=program_type, only_private=only_private,
                   max_reports=max_reports, only_new=only_new, limit=limit)

    if platform in ("all", "hackerone"):
        if getattr(config, "HACKERONE_API_KEY", None) and getattr(config, "HACKERONE_USERNAME", None):
            try:
                h1 = HackerOne(config.HACKERONE_API_KEY, config.HACKERONE_USERNAME)
                
                # Debug: check candidates step
                programs = h1.fetch_programs(**filters)
                results += programs
            except Exception as e:
                import traceback
                print(f"[bugbounty] HackerOne failed: {type(e).__name__}: {e}")
                traceback.print_exc()  # ← full stack trace

    if platform in ("all", "intigriti"):
        if getattr(config, "INTIGRITI_API_TOKEN", None):
            try:
                ig = Intigriti(config.INTIGRITI_API_TOKEN)
                programs = ig.fetch_programs(**filters)
                results += programs
            except Exception as e:
                import traceback
                print(f"[bugbounty] Intigriti failed: {type(e).__name__}: {e}")
                traceback.print_exc()  # ← full stack trace

    return results