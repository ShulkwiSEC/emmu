"""
core/scanner — Simplified Bug Bounty recon pipeline.

Replaces the monolithic scanner.py with focused, modular steps.
"""

from core.bugbounty.web.scanner.pipeline import ReconPipeline

# Global singleton — replaced with lazy getter to avoid early instantiation errors
_PIPELINE = None

def __getattr__(name):
    global _PIPELINE
    if name == "PIPELINE":
        if _PIPELINE is None:
            _PIPELINE = ReconPipeline()
        return _PIPELINE
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

__all__ = ["PIPELINE", "ReconPipeline"]
