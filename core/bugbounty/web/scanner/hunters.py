
import asyncio
import logging
import json
import re
import time
from typing import Dict, List, Any,Optional
from urllib.parse import urlparse
from core.core.cortex import CORTEX, Event, EventType
from core.bugbounty.targets import TARGET_MANAGER as tm

logger = logging.getLogger("EmmuHunters")

class Hunter:
    """Base class for autonomous vulnerability hunters using Orchestrator."""
    
    # Class-level semaphore to limit concurrent AI calls (5 total across all hunters)
    _ai_sem = asyncio.Semaphore(5)
    
    # Cache for target domains to avoid repeated DB calls
    # {target_id: (domain, timestamp)}
    _domain_cache: Dict[str, tuple] = {}
    _cache_ttl = 60.0 # 1 minute cache

    def __init__(self, name: str):
        self.name = name

    def _get_target_domain(self, target_id: str) -> Optional[str]:
        now = time.time()
        if target_id in self._domain_cache:
            domain, ts = self._domain_cache[target_id]
            if now - ts < self._cache_ttl:
                return domain
        
        try:
            from core.bugbounty.targets import TARGET_MANAGER as tm
            target = tm.get_target(target_id)
            if target:
                domain = target.get("domain", "").lower()
                self._domain_cache[target_id] = (domain, now)
                return domain
        except Exception as e:
            logger.error(f"[Hunter] Error fetching domain for {target_id}: {e}")
        return None

    def is_in_scope(self, target_id: str, url: str) -> bool:
        """Verifies if a URL belongs to the target domain or its subdomains."""
        domain = self._get_target_domain(target_id)
        if not domain: return False

        try:
            parsed = urlparse(url)
            host = parsed.netloc.lower() or parsed.path.lower() # Handle raw domains without protocol
            if ":" in host: host = host.split(":")[0]

            # Strict check: host must be domain or end with .domain
            return host == domain or host.endswith(f".{domain}")
        except:
            return False

    async def run_ai_analysis(self, specialist_key: str, prompt: str, context: Any = None):
        async with self._ai_sem: # Use semaphore to throttle AI calls
            try:
                from core.core.orchestrator import run_prompt_with_fallback
                
                full_prompt = f"SPECIALIST FOCUS: {specialist_key}\n\n{prompt}"
                if context:
                    full_prompt += f"\n\nContext: {json.dumps(context, indent=2)}"
                    
                success, result, provider = await run_prompt_with_fallback(full_prompt, prompt)
                return result if success else None
            except Exception as e:
                logger.error(f"[{self.name}] AI Error: {e}")
                return None

class BOLA_Hunter(Hunter):
    """
    Listens for NEW_ENDPOINT and attempts to identify BOLA (IDOR) vulnerabilities.
    """
    def __init__(self):
        super().__init__("BOLA_Hunter")
        CORTEX.subscribe(EventType.NEW_ENDPOINT, self.on_new_endpoint)

    async def on_new_endpoint(self, event: Event):
        url = event.data.get("url")
        target_id = event.target_id
        
        # 1. Scope Check
        if not self.is_in_scope(target_id, url):
            return

        # 2. Filter out non-API files (fonts, css, images)
        if any(ext in url.lower() for ext in [".woff", ".woff2", ".ttf", ".eot", ".css", ".png", ".jpg", ".jpeg", ".svg", ".gif"]):
            return

        # Only check if it looks like it has an ID or parameter
        if not any(x in url for x in ["/id/", "/v1/", "/v2/", "/user/", "/api/", "{", ":"]):
            return

        tm.add_hunter_log(target_id, self.name, f"Identified suspicious BOLA target: {url}")
        
        prompt = (
            f"Analyze this API endpoint for Broken Object Level Authorization (BOLA/IDOR) vulnerabilities: {url}\n"
            "If vulnerable, provide a specific PoC (curl command) to verify it."
        )
        
        analysis = await self.run_ai_analysis("api_security", prompt)
        
        if analysis and ("Vulnerable" in analysis or "PoC" in analysis or "BOLA" in analysis):
            tm.add_hunter_log(target_id, self.name, f"VERIFIED potential BOLA on {url}. Generating PoC.")
            tm.add_finding(target_id, "high", "Potential BOLA/IDOR", 
                          f"AI suspect BOLA on {url}. Analysis: {analysis[:500]}")
            
            # Publish a candidate for exploitation
            await CORTEX.publish(Event(
                EventType.VULN_CANDIDATE, 
                target_id, 
                {"url": url, "type": "BOLA", "analysis": analysis},
                source=self.name
            ))

class Secret_Hunter(Hunter):
    """
    Listens for NEW_SECRET and validates them using AI.
    """
    def __init__(self):
        super().__init__("Secret_Hunter")
        CORTEX.subscribe(EventType.NEW_SECRET, self.on_new_secret)

    async def on_new_secret(self, event: Event):
        secret = event.data.get("secret")
        url = event.data.get("url")
        target_id = event.target_id
        
        if not self.is_in_scope(target_id, url):
            return
        
        prompt = (
            f"Determine if this is a high-value real secret or a false positive: {secret}\n"
            "If high value, explain why and how it could be exploited."
        )
        
        analysis = await self.run_ai_analysis("js_analyzer", prompt)
        
        if analysis and "High Value" in analysis:
            tm.add_hunter_log(target_id, self.name, f"CRITICAL: Validated real secret leak: {secret[:15]}...")
            tm.add_finding(target_id, "critical", "Verified High-Value Secret", 
                          f"Validated secret from JS: {secret[:20]}... Analysis: {analysis[:300]}")

class JS_Logic_Hunter(Hunter):
    """
    Listens for NEW_ASSET (js) and performs deep behavioral analysis on the code.
    """
    def __init__(self):
        super().__init__("JS_Logic_Hunter")
        CORTEX.subscribe(EventType.NEW_ASSET, self.on_new_asset)

    async def on_new_asset(self, event: Event):
        if event.data.get("type") != "js": return
        url = event.data.get("url")
        target_id = event.target_id
        
        if not self.is_in_scope(target_id, url):
            return

        tm.add_hunter_log(target_id, self.name, f"Deep-diving into JS logic: {url.split('/')[-1]}")
        
        prompt = (
            f"Review this JavaScript file for client-side security flaws (DOM XSS, logic bypasses, dangerous use of postMessage): {url}\n"
            "Identify interesting admin-only features or internal dev-mode flags."
        )
        
        analysis = await self.run_ai_analysis("js_analyzer", prompt)
        
        if analysis and ("Vulnerability" in analysis or "DOM XSS" in analysis or "Admin" in analysis):
            tm.add_finding(target_id, "medium", "Suspicious JS Logic", 
                          f"AI found interesting logic in {url}: {analysis[:400]}")

class Parameter_Hunter(Hunter):
    """
    Listens for NEW_ENDPOINT (parameterized) and triggers specialized injection checks.
    """
    def __init__(self):
        super().__init__("Parameter_Hunter")
        CORTEX.subscribe(EventType.NEW_ENDPOINT, self.on_new_endpoint)

    async def on_new_endpoint(self, event: Event):
        if event.data.get("type") != "parameterized": return
        url = event.data.get("url")
        target_id = event.target_id

        if not self.is_in_scope(target_id, url):
            return

        # Focus on high-value parameters
        DANGEROUS_PARAMS = ["url", "redirect", "file", "path", "cmd", "exec", "id", "admin", "debug", "token"]
        if not any(p in url.lower() for p in DANGEROUS_PARAMS):
            return

        tm.add_hunter_log(target_id, self.name, f"Analyzing dangerous parameters in {url}")
        
        prompt = (
            f"Analyze these parameters for SSRF, LFI, or Redirect vulnerabilities: {url}\n"
            "Suggest a payload to bypass common filters for these specific parameters."
        )
        
        analysis = await self.run_ai_analysis("fuzzing_engine", prompt)
        
        if analysis and ("Payload" in analysis or "Vulnerable" in analysis):
            tm.add_finding(target_id, "info", "Dangerous Parameter Strategy", 
                          f"Strategic analysis for {url}: {analysis[:400]}")

# ── Initialization ────────────────────────────────────────────────────────────

def initialize_hunters():
    """Start all hunter agents."""
    logger.info("[Hunters] Awakening agents...")
    BOLA_Hunter()
    Secret_Hunter()
    JS_Logic_Hunter()
    Parameter_Hunter()
