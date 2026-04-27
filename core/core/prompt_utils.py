import re

# Keep constants (no longer used, but preserved for compatibility)
MAX_PROMPT_CHARS = 2000
HISTORY_ENTRY_LIMIT = 10
LONG_MSG_TRUNC = 300


def _truncate_middle(s: str, keep_head: int = 200, keep_tail: int = 200) -> str:
    # No compression anymore → return as-is
    return s


def compress_history(history_str: str, max_entries: int = HISTORY_ENTRY_LIMIT, per_msg_limit: int = LONG_MSG_TRUNC) -> str:
    """No-op: returns history unchanged for full fidelity."""
    return history_str or ""


def compress_task_prompt(prompt: str, max_chars: int = MAX_PROMPT_CHARS) -> str:
    """No-op: returns prompt unchanged (compression disabled)."""
    return prompt or ""