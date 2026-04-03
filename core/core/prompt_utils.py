import re

# Conservative defaults
MAX_PROMPT_CHARS = 2000
HISTORY_ENTRY_LIMIT = 10
LONG_MSG_TRUNC = 300


def _truncate_middle(s: str, keep_head: int = 200, keep_tail: int = 200) -> str:
    if len(s) <= keep_head + keep_tail:
        return s
    return s[:keep_head] + "\n... [middle omitted] ...\n" + s[-keep_tail:]


def compress_history(history_str: str, max_entries: int = HISTORY_ENTRY_LIMIT, per_msg_limit: int = LONG_MSG_TRUNC) -> str:
    """Compress a conversation history string, preserving recent entries and truncating long messages.

    Expects history_str to be a block like:\n\nCONVERSATION HISTORY:\nUser: ...\nAssistant: ...\n
    Returns a compressed string suitable for reinsertion into prompts.
    """
    if not history_str:
        return ""

    # Keep the header if present
    header_match = re.match(r"(.*CONVERSATION HISTORY:\s*)", history_str, flags=re.IGNORECASE | re.DOTALL)
    header = ""
    body = history_str
    if header_match:
        header = header_match.group(1)
        body = history_str[len(header):]

    # Split by lines and group into message pairs
    lines = [l for l in body.splitlines() if l.strip()]
    # Reconstruct messages by lines starting with 'User:' or 'Assistant:'
    messages = []
    cur = []
    for line in lines:
        if re.match(r"^(User|Assistant)\s*:", line):
            if cur:
                messages.append("\n".join(cur).strip())
            cur = [line]
        else:
            cur.append(line)
    if cur:
        messages.append("\n".join(cur).strip())

    if len(messages) <= max_entries:
        # Still truncate overly long individual messages
        compressed = []
        for msg in messages:
            if len(msg) > per_msg_limit:
                compressed.append(msg[:per_msg_limit] + f"\n...[truncated, {len(msg)} chars]...")
            else:
                compressed.append(msg)
        return (header or "") + "\n" + "\n".join(compressed)

    # Keep the most recent entries
    kept = messages[-max_entries:]
    compressed = []
    for msg in kept:
        if len(msg) > per_msg_limit:
            compressed.append(msg[:per_msg_limit] + f"\n...[truncated, {len(msg)} chars]...")
        else:
            compressed.append(msg)

    notice = f"\n...[history truncated, kept {max_entries} recent messages of {len(messages)} total]...\n"
    return (header or "") + notice + "\n" + "\n".join(compressed)


def compress_task_prompt(prompt: str, max_chars: int = MAX_PROMPT_CHARS) -> str:
    """Compress a task prompt while preserving structure.

    Strategies employed:
    - If within size, return as-is.
    - Preserve header sections (lines up to first blank line), keep the last section (tail), and compress any long code blocks.
    - Replace very long inline text blocks with truncation markers including lengths.
    - Use conservative middle truncation with notice if still over limit.
    """
    if not prompt:
        return prompt
    if len(prompt) <= max_chars:
        return prompt

    parts = re.split(r"\n\n+", prompt)
    important_markers = (
        "CHALLENGE BRIEF",
        "WORKSPACE SNAPSHOT",
        "EMMU MCP TOOLS",
        "EXECUTION RULES",
        "MANDATORY RESPONSE CONTRACT",
        "[FILES]",
        "[FINDINGS]",
        "[NEXT]",
    )
    if len(parts) <= 3:
        return _truncate_middle(prompt, keep_head=1000, keep_tail=max_chars - 1200)

    preserved = []
    compressed_other = []
    for index, part in enumerate(parts):
        upper = part.upper()
        if index == 0 or any(marker in upper for marker in important_markers):
            preserved.append(part)
            continue
        if len(part) > 500:
            compressed_other.append(part[:350] + f"\n...[section truncated, {len(part)} chars]...")
        else:
            compressed_other.append(part)

    candidate_parts = preserved + compressed_other
    candidate = "\n\n".join(candidate_parts)
    if len(candidate) <= max_chars:
        return candidate

    head_keep = 1200
    tail_keep = max_chars - head_keep - 200
    return _truncate_middle(prompt, keep_head=head_keep, keep_tail=tail_keep)
