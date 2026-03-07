import logging
from typing import List, Optional

from core.emmu.agents.factory import AgentFactory

from cai.sdk.agents import Agent

logger = logging.getLogger("emmu-router")


class SpecialistRouter:
    # Keyword mapping for fast routing
    KEYWORD_MAP = {
        "sqli": "sqli",
        "sql injection": "sqli",
        "rce": "rce",
        "remote code execution": "rce",
        "shell": "rce",
        "proto": "proto_pollution",
        "pollution": "proto_pollution",
        "ssrf": "ssrf",
        "request forgery": "ssrf",
        "xss": "xss",
        "cross-site scripting": "xss",
        "csrf": "csrf",
        "cross-site request": "csrf",
        "idor": "idor",
        "privilege escalation": "idor",
        "lfi": "lfi_rfi",
        "rfi": "lfi_rfi",
        "traversal": "lfi_rfi",
        "jwt": "jwt_expert",
        "cors": "cors_misconfig",
        "graphql": "graphql_expert",
        "nosql": "nosql_injection",
        "xxe": "xxe",
        "deserialization": "deserialization",
        "pickle": "deserialization",
        "recon": "subdomain_king",
        "enumeration": "subdomain_king",
        "enum": "subdomain_king",
        "osint": "osint_pro",
        "port": "port_scanner",
        "nmap": "port_scanner",
        "fuzz": "fuzzing_engine",
        "ffuf": "fuzzing_engine",
        "bof": "bof_expert",
        "buffer overflow": "bof_expert",
        "rop": "rop_master",
        "binary": "re_binary",
        "reverse": "re_binary",
        "ghidra": "re_binary",
        "crypto": "ctf_crypto",
        "rsa": "ctf_crypto",
        "aes": "ctf_crypto",
        "stego": "ctf_stego",
        "forensics": "ctf_forensics",
        "pcap": "ctf_forensics",
        "ctf": "ctf_strategy",
        "mission": "mission_coordinator",
        "program": "mission_coordinator",
        "workspace": "mission_coordinator",
        "target": "mission_coordinator",
    }

    @classmethod
    def find_best_specialist_key(cls, text: str) -> Optional[str]:
        """Tries to find a specialist key using keywords first"""
        text_lower = text.lower()
        for keyword, key in cls.KEYWORD_MAP.items():
            if keyword in text_lower:
                return key
        return None

    @classmethod
    async def route_query(cls, text: str, mcp_servers: List = None) -> Optional[Agent]:
        """
        Routes the query to the best specialist.
        1. Fast Keyword Match
        2. (Future) Semantic Match
        3. Fallback to None (which uses the standard fallback agents)
        """
        key = cls.find_best_specialist_key(text)
        if key:
            logger.info(f"🎯 Router matched keyword to specialist: {key}")
            return AgentFactory.create_specialist(key, mcp_servers)

        # Optional: Add a lightweight LLM router here if needed for high precision
        # Given the 50+ agents, a simple classification prompt could work.

        return None
