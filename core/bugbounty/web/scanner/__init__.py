"""
core/scanner — Simplified Bug Bounty recon pipeline.

Replaces the monolithic scanner.py with focused, modular steps.
"""

from core.bugbounty.web.scanner.pipeline import ReconPipeline

# Global singleton — replaces old SCANNER
PIPELINE = ReconPipeline()

__all__ = ["PIPELINE", "ReconPipeline"]
