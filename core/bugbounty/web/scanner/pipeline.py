"""
ReconPipeline — staged, concurrent Bug Bounty recon engine.

Phase 1 (Passive)  — all 8 passive sources run concurrently.
Phase 2 (Active)   — consumes subdomain batches of BATCH_SIZE from Phase 1.
Phase 3 (Deep)     — consumes endpoint batches of BATCH_SIZE from Phases 1+2.

All three phases run via asyncio.gather — no phase blocks another.
Progress (0-100%) is updated after each step completes.
"""

from __future__ import annotations

import asyncio
import logging
import os
import threading
from typing import Dict, List, Set

from core.bugbounty.web.scanner.context import PipelineItem, ScanContext
from core.bugbounty.web.scanner.steps import active as active_steps
from core.bugbounty.web.scanner.steps import deep as deep_steps
from core.bugbounty.web.scanner.steps import passive as passive_steps

logger = logging.getLogger(__name__)

BATCH_SIZE = 25
STEP_TIMEOUT = 300
_WORKSPACE_BASE = os.path.join(os.getcwd(), "workspace", "targets")


# ── Per-scan state ────────────────────────────────────────────────────────────


class _ScanState:
    def __init__(self):
        self.sub_queue: asyncio.Queue = asyncio.Queue()
        self.ep_queue: asyncio.Queue = asyncio.Queue()
        self._seen: Set[str] = set()
        self._lock = asyncio.Lock()

    async def add(self, item: PipelineItem) -> bool:
        key = f"{item.data_type}:{item.value.lower()}"
        async with self._lock:
            if key in self._seen:
                return False
            self._seen.add(key)
        return True


# ── Shodan Batcher ────────────────────────────────────────────────────────────

class ShodanGlobalBatcher:
    """Aggregates domains from all active scans to run Shodan dorks efficiently."""
    def __init__(self, pipeline: ReconPipeline):
        self.pipeline = pipeline
        self.pending_roots: Dict[str, str] = {}      # domain -> target_id
        self.pending_subdomains: Dict[str, str] = {} # domain -> target_id
        self._lock: asyncio.Lock | None = None
        self._running_task: asyncio.Task | None = None

    async def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def add_root(self, domain: str, target_id: str):
        """Register a root domain for broad cert-based intelligence."""
        lock = await self._get_lock()
        async with lock:
            self.pending_roots[domain] = target_id
            self._ensure_loop()

    async def add_subdomain(self, domain: str, target_id: str):
        """Register subdomains for specific host-based intelligence."""
        lock = await self._get_lock()
        async with lock:
            self.pending_subdomains[domain] = target_id
            self._ensure_loop()

    def _ensure_loop(self):
        if self._running_task is None or self._running_task.done():
            self._running_task = asyncio.create_task(self._process_loop())

    async def _process_loop(self):
        """Wait for more targets, then fire large batch queries."""
        await asyncio.sleep(15.0) # Collection window
        
        lock = await self._get_lock()
        async with lock:
            roots = dict(self.pending_roots)
            subs = dict(self.pending_subdomains)
            self.pending_roots = {}
            self.pending_subdomains = {}

        if not roots and not subs: return
        
        from core.bugbounty.targets import TARGET_MANAGER as tm
        from core.bugbounty.web.scanner.steps import active as active_steps
        
        all_tids = set(list(roots.values()) + list(subs.values()))
        for tid in all_tids:
            tm.append_log(tid, f"📡 Shodan Batcher: Cycle started. Processing {len(roots)} roots and {len(subs)} subdomains...")

        # 1. Process Roots (Single domain queries for ssl: filter)
        for root_domain, tid in roots.items():
            self.pipeline._track_task(tid, "shodan_dorks", 
                active_steps.shodan_dorks_intelligence_batched([root_domain], {root_domain: tid}, is_root_only=True))

        # 2. Process Subdomains (Batched 50 domains for hostname: filter)
        sub_list = list(subs.keys())
        for i in range(0, len(sub_list), 50):
            sub_batch = sub_list[i:i+50]
            batch_map = {d: subs[d] for d in sub_batch}
            
            # Since this batch affects multiple targets, track it for ALL of them
            coro = active_steps.shodan_dorks_intelligence_batched(sub_batch, batch_map, is_root_only=False)
            task = self.pipeline._loop.create_task(coro)
            
            affected_tids = set(batch_map.values())
            with self.pipeline._lock:
                for tid in affected_tids:
                    if tid not in self.pipeline._background_tasks: self.pipeline._background_tasks[tid] = {}
                    if "shodan_dorks" not in self.pipeline._background_tasks[tid]: self.pipeline._background_tasks[tid]["shodan_dorks"] = set()
                    self.pipeline._background_tasks[tid]["shodan_dorks"].add(task)
            
            def _cleanup(t, tids=affected_tids):
                with self.pipeline._lock:
                    for tid in tids:
                        if tid in self.pipeline._background_tasks and "shodan_dorks" in self.pipeline._background_tasks[tid]:
                            self.pipeline._background_tasks[tid]["shodan_dorks"].discard(t)
            task.add_done_callback(_cleanup)
        
        for tid in all_tids:
            tm.append_log(tid, "📡 Shodan Batcher: Cycle tasks dispatched.")

# ── Pipeline ──────────────────────────────────────────────────────────────────


class ReconPipeline:
    _instance: ReconPipeline | None = None

    PHASES = [
        ("Passive Recon", passive_steps.ALL_STEPS),
        ("Active Discovery", [s for s in active_steps.ALL_STEPS if s != "shodan_dorks"]),
        ("Endpoint Recon & Analysis", [s for s in deep_steps.ALL_STEPS if s not in ["ai_vulnerability_probe", "smart_fuzz"]] + ["lfi_probe"]),
        ("AI & Autonomous Agents", ["cortex_hunting", "ai_vulnerability_probe", "smart_fuzz", "shodan_dorks"]),
    ]

    def __init__(self):
        ReconPipeline._instance = self
        os.makedirs(_WORKSPACE_BASE, exist_ok=True)
        self._loop = asyncio.new_event_loop()
        self._active: Dict[str, asyncio.Future] = {}
        self._background_tasks: Dict[str, Dict[str, Set[asyncio.Task]]] = {} # target_id -> {step_name -> tasks}
        self._lock = threading.Lock()
        
        self._enrich_sem: asyncio.Semaphore | None = None
        self._process_sem: asyncio.Semaphore | None = None
        
        self._shodan_batcher = ShodanGlobalBatcher(self)
        
        # Start Pipeline loop with improved safety
        def _run_loop():
            asyncio.set_event_loop(self._loop)
            try:
                # Pre-init primitives in the loop thread
                self._ensure_primitives()
                self._loop.run_forever()
            except Exception as e:
                logger.critical(f"🔥 PIPELINE LOOP FATAL ERROR: {e}")
            finally:
                self._loop.close()

        t = threading.Thread(
            target=_run_loop, daemon=True, name="pipeline-loop"
        )
        t.start()

        # Start CORTEX event loop in the same event loop
        from core.core.cortex import CORTEX
        from core.bugbounty.web.scanner.hunters import initialize_hunters
        initialize_hunters()
        asyncio.run_coroutine_threadsafe(CORTEX.start(), self._loop)

    # ── Internal ──────────────────────────────────────────────────────────────

    def _ensure_primitives(self):
        """Ensures semaphores are created in the loop thread."""
        if self._enrich_sem is None:
            self._enrich_sem = asyncio.Semaphore(15)
        if self._process_sem is None:
            self._process_sem = asyncio.Semaphore(20)

    def _track_task(self, target_id: str, step_name: str, coro):
        """Creates and tracks a background task for a specific target/step. Loop-safe."""
        task = self._loop.create_task(coro)
        
        with self._lock:
            if target_id not in self._background_tasks:
                self._background_tasks[target_id] = {}
            
            if step_name not in self._background_tasks[target_id]:
                self._background_tasks[target_id][step_name] = set()
                
            self._background_tasks[target_id][step_name].add(task)
        
        def cleanup(t):
            with self._lock:
                if target_id in self._background_tasks and step_name in self._background_tasks[target_id]:
                    self._background_tasks[target_id][step_name].discard(t)
        
        task.add_done_callback(cleanup)
        return task

    def _cancel_target_tasks(self, target_id: str):
        """Cancels ALL background tasks for a target. Thread-safe."""
        with self._lock:
            target_dict = self._background_tasks.pop(target_id, {})
        
        count = 0
        for step_name, tasks in target_dict.items():
            for task in tasks:
                if not task.done():
                    task.cancel()
                    count += 1
        logger.info(f"🛑 Pipeline: Cancelled {count} background tasks for target {target_id}")

    def _cancel_step_tasks(self, target_id: str, step_name: str):
        """Cancels background tasks for a specific step on a target. Thread-safe."""
        with self._lock:
            if target_id in self._background_tasks:
                tasks = self._background_tasks[target_id].pop(step_name, set())
            else:
                tasks = set()
        
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            logger.info(f"⏭ Pipeline: Cancelled {len(tasks)} tasks for step '{step_name}' on target {target_id}")

    # ── Public API ────────────────────────────────────────────────────────────

    def start_scan(self, target_id: str, domain: str) -> None:
        with self._lock:
            # Check if actually active and not just idle in dict
            if target_id in self._active:
                fut = self._active[target_id]
                if not fut.done():
                    logger.warning(f"⚠️ Pipeline: Scan for {domain} ({target_id}) is already active. Ignoring.")
                    return
                else:
                    self._active.pop(target_id)

            logger.info(f"🚀 Pipeline: Initializing scan for {domain} ({target_id})")
            
            # FORCE IMMEDIATE UI UPDATE TO PREVENT 'IDLE' HANG
            try:
                from core.bugbounty.targets import TARGET_MANAGER as tm
                tm.update_target_status(target_id, "Scanning")
                tm.update_target_phase(target_id, "Starting", "Initializing…", progress=0)
                tm.append_log(target_id, f"🎯 Scan started for {domain}")
            except: pass

            future = asyncio.run_coroutine_threadsafe(
                self._run(target_id, domain), self._loop
            )
            self._active[target_id] = future
            logger.info(f"✅ Pipeline: Scan thread-safe dispatch successful for {domain}")

    def stop_scan(self, target_id: str) -> None:
        with self._lock:
            future = self._active.pop(target_id, None)
        
        if future:
            future.cancel()
        
        # Explicitly kill ALL background tasks
        asyncio.run_coroutine_threadsafe(asyncio.sleep(0), self._loop).add_done_callback(
            lambda _: self._cancel_target_tasks(target_id)
        )

        try:
            from core.bugbounty.targets import TARGET_MANAGER
            TARGET_MANAGER.update_target_status(target_id, "Stopped")
        except Exception:
            pass

    def pause_scan(self, target_id: str) -> None:
        """Kills background tasks immediately to freeze the scan state."""
        # Purge all active subprocess tasks for this target
        asyncio.run_coroutine_threadsafe(asyncio.sleep(0), self._loop).add_done_callback(
            lambda _: self._cancel_target_tasks(target_id)
        )
        logger.info(f"⏸ Pipeline: Target {target_id} tasks purged for PAUSE.")

    def run_step(self, target_id: str, step_name: str) -> None:
        asyncio.run_coroutine_threadsafe(
            self._manual_step(target_id, step_name), self._loop
        )

    # ── Helpers ───────────────────────────────────────────────────────────────

    async def _check_paused(self, target_id: str) -> None:
        """Helper to block execution if the target is paused."""
        from core.bugbounty.targets import TARGET_MANAGER as tm
        while tm.is_paused(target_id):
            await asyncio.sleep(2.0)

    async def _instant_enrich(self, ctx: ScanContext, subdomain: str, tm) -> None:
        self._ensure_primitives()
        async with self._enrich_sem:
            try:
                # 1. Scrape Title & Live Status
                async def _noop_ep(u, s): pass
                
                await active_steps.batch_httpx_probe(
                    ctx, 
                    [subdomain], 
                    _noop_ep, 
                    lambda t: tm.add_technology(ctx.target_id, t), 
                    tm
                )
    
                # 2. Instant LFI Probe
                await deep_steps.step_lfi_probe(ctx, [f"http://{subdomain}"], tm)
            except Exception as e:
                logger.error(f"Error in instant enrichment for {subdomain}: {e}")

    # ── Core runner ───────────────────────────────────────────────────────────

    async def _run(self, target_id: str, domain: str) -> None:
        try:
            self._ensure_primitives()
            from core.bugbounty.targets import TARGET_MANAGER as tm

            target = tm.get_target(target_id)
            if not target:
                logger.error(f"Pipeline: Target {target_id} not found in DB.")
                return

            ws = os.path.join(_WORKSPACE_BASE, target_id)
            os.makedirs(ws, exist_ok=True)
            enabled = target.get("enabled_steps", [])

            ctx = ScanContext(
                target_id=target_id, domain=domain, workspace=ws, enabled_steps=enabled
            )
            state = _ScanState()

            # ── Count total enabled steps for progress calculation ────────────────
            # We exclude cortex_hunting from the count because it's a persistent listener, not a completion step
            total_steps = sum(
                1 for _, steps in self.PHASES for s in steps 
                if ctx.is_enabled(s) and s != "cortex_hunting"
            )
            done_steps: list = [0]  # mutable container

            def on_step_done(step_name: str, phase_name: str) -> None:
                done_steps[0] += 1
                pct = int(done_steps[0] / total_steps * 100) if total_steps else 0
                try:
                    tm.mark_step_complete(target_id, step_name)
                    tm.update_target_phase(target_id, phase_name, step_name, progress=pct)
                except Exception as db_e:
                    logger.error(f"DB Error in on_step_done: {db_e}")

            # Status and basic phase are set by `start_scan` to maintain UI responsiveness
            # Here we just log the thread taking over successfully.
            try:
                tm.append_log(target_id, f"🚀 Pipeline thread started for {domain}")
                if enabled:
                    tm.append_log(target_id, f"⚙️  Custom steps: {', '.join(enabled)}")
                tm.append_log(target_id, f"   Total enabled steps: {total_steps}")
            except Exception as e:
                logger.error(f"DB Error appending initial logs: {e}")

            try:
                await asyncio.gather(
                    self._phase1_passive(ctx, state, tm, on_step_done),
                    self._phase2_active(ctx, state, tm, on_step_done),
                    self._phase3_deep(ctx, state, tm, on_step_done),
                    return_exceptions=True,
                )
            except asyncio.CancelledError:
                tm.append_log(target_id, "⛔ Scan cancelled.")
                raise
            except Exception as e:
                import traceback
                tm.append_log(target_id, f"❌ Pipeline error: {e}\n{traceback.format_exc()}")
                tm.update_target_status(target_id, "Error")
                return
        except Exception as e:
            import traceback
            err_msg = traceback.format_exc()
            logger.critical(f"FATAL Pipeline Initialization Error: {err_msg}")
            try:
                from core.bugbounty.targets import TARGET_MANAGER as tm
                tm.update_target_status(target_id, "Error")
                tm.append_log(target_id, f"❌ FATAL Pipeline Initialization Error:\n{err_msg}")
            except:
                pass
            return

        tm.update_target_phase(target_id, "Completed", "Done", progress=100)
        tm.update_target_status(target_id, "Completed")
        tm.append_log(target_id, f"✅ Scan complete for {domain}")

        with self._lock:
            self._active.pop(target_id, None)

    # ── Phase 1: Passive ──────────────────────────────────────────────────────

    async def _phase1_passive(self, ctx, state, tm, on_step_done) -> None:
        tm.append_log(
            ctx.target_id, "\n═══ PHASE 1 — Passive Recon (all sources parallel) ═══"
        )
        tm.update_target_phase(ctx.target_id, "Passive Recon", "starting")

        from core.core.cortex import CORTEX, Event, EventType
        from urllib.parse import urlparse

        def is_in_scope(val: str) -> bool:
            """Check if a subdomain or URL belongs to the target domain."""
            try:
                # Handle raw domains or URLs
                host = val.lower().strip()
                if "://" in host:
                    host = urlparse(host).netloc
                if ":" in host: host = host.split(":")[0]
                
                return host == ctx.domain.lower() or host.endswith(f".{ctx.domain.lower()}")
            except:
                return False

        async def add_sub(value: str, source: str):
            if not is_in_scope(value):
                return # Silently drop out-of-scope discoveries

            item = PipelineItem("subdomain", value.lower().strip(), source)
            if await state.add(item):
                tm.add_subdomain(ctx.target_id, value)
                # Instant background enrichment (TRACKED)
                self._track_task(ctx.target_id, "instant_enrich", self._instant_enrich(ctx, value, tm))
                # Notify Cortex if enabled
                if ctx.is_enabled("cortex_hunting"):
                    await CORTEX.publish(Event(EventType.NEW_ASSET, ctx.target_id, {"url": value, "type": "subdomain"}, source=source))
                await state.sub_queue.put(item)
                with open(ctx.path("subdomains_all.txt"), "a") as f:
                    f.write(value.lower() + "\n")

        async def add_ep(value: str, source: str):
            if not is_in_scope(value):
                return # Silently drop out-of-scope discoveries

            item = PipelineItem("endpoint", value, source)
            if await state.add(item):
                tm.add_endpoint(ctx.target_id, value)
                # Notify Cortex based on asset type if enabled
                if ctx.is_enabled("cortex_hunting"):
                    if ".js" in value.lower():
                        await CORTEX.publish(Event(EventType.NEW_ASSET, ctx.target_id, {"url": value, "type": "js"}, source=source))
                    elif "?" in value or "=" in value:
                        await CORTEX.publish(Event(EventType.NEW_ENDPOINT, ctx.target_id, {"url": value, "type": "parameterized"}, source=source))
                    else:
                        await CORTEX.publish(Event(EventType.NEW_ENDPOINT, ctx.target_id, {"url": value, "type": "path"}, source=source))
                
                await state.ep_queue.put(item)
                with open(ctx.path("endpoints_all.txt"), "a") as f:
                    f.write(value + "\n")

        tasks = []
        for name in passive_steps.ALL_STEPS:
            if not ctx.is_enabled(name):
                tm.append_log(ctx.target_id, f"  [ ] {name} — skipped")
                continue
            fn = passive_steps.STEP_FN[name]
            tm.append_log(ctx.target_id, f"  [+] {name}")

            async def _run_step(n=name, f=fn):
                await self._check_paused(ctx.target_id)
                if tm.is_step_skipped(ctx.target_id, n):
                    tm.append_log(ctx.target_id, f"  [⏩] {n} skipped by user request")
                    on_step_done(n, "Passive Recon")
                    return
                try:
                    await asyncio.wait_for(
                        f(ctx, add_sub, add_ep, tm), timeout=STEP_TIMEOUT
                    )
                    on_step_done(n, "Passive Recon")
                    tm.append_log(ctx.target_id, f"  [✓] {n}")
                except asyncio.TimeoutError:
                    tm.append_log(ctx.target_id, f"  [⏰] {n} timed out")
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    tm.append_log(ctx.target_id, f"  [✗] {n} error: {e}")

            # TRACK EVERY PASSIVE STEP
            tasks.append(self._track_task(ctx.target_id, name, _run_step()))

        await asyncio.gather(*tasks, return_exceptions=True)

        await state.sub_queue.put(None)  # signals Phase 2 to finish
        await state.ep_queue.put(None)  # first sentinel for Phase 3
        tm.append_log(ctx.target_id, "[✓] Passive recon complete.")

    # ── Phase 2: Active ───────────────────────────────────────────────────────

    async def _phase2_active(self, ctx, state, tm, on_step_done) -> None:
        tm.append_log(
            ctx.target_id, "\n═══ PHASE 2 — Active Discovery (streaming batches) ═══"
        )
        tm.update_target_phase(
            ctx.target_id, "Active Discovery", "waiting for subdomains"
        )

        sentinel_seen = False
        batch: List[str] = []
        batches_processed = 0

        async def add_ep(value: str, source: str):
            item = PipelineItem("endpoint", value, source)
            if await state.add(item):
                tm.add_endpoint(ctx.target_id, value)
                await state.ep_queue.put(item)
                with open(ctx.path("endpoints_all.txt"), "a") as f:
                    f.write(value + "\n")

        async def flush(b: List[str]):
            if not b: return
            tm.update_target_phase(ctx.target_id, "Active Discovery", f"batch #{batches_processed+1}")
            
            this_batch_endpoints: List[str] = []
            ep_lock = asyncio.Lock()
            
            async def add_ep_batch(value: str, source: str):
                async with ep_lock:
                    this_batch_endpoints.append(value)
                await add_ep(value, source)

            # ── TIER 1: Fast Track (High Speed, High Value) ──────────────────
            fast_tasks = []
            if ctx.is_enabled("httpx_probe"):
                fast_tasks.append(active_steps.batch_httpx_probe(ctx, b, add_ep_batch, lambda t: tm.add_technology(ctx.target_id, t), tm))
            if ctx.is_enabled("naabu_ports"):
                fast_tasks.append(active_steps.batch_naabu_ports(ctx, b, lambda p: tm.add_port(ctx.target_id, p), tm))
            
            if fast_tasks:
                await asyncio.gather(*fast_tasks)

            # ── TIER 2: Deep Discovery (Slow Tools) ──────────────────────────
            async def _run_heavy_tools(batch_endpoints):
                try:
                    heavy_tasks = []
                    # Katana
                    if ctx.is_enabled("katana_spider") and not tm.is_step_skipped(ctx.target_id, "katana_spider"):
                        heavy_tasks.append(active_steps.batch_katana_spider(ctx, b, add_ep_batch, tm))
                    
                    
                    # Gospider
                    await self._check_paused(ctx.target_id)
                    if ctx.is_enabled("gospider") and not tm.is_step_skipped(ctx.target_id, "gospider"):
                        heavy_tasks.append(active_steps.batch_gospider(ctx, b, add_ep_batch, tm))
                    
                    if heavy_tasks:
                        await asyncio.gather(*heavy_tasks)
                    
                    # Recon
                    recon_tasks = []
                    if batch_endpoints:
                        await self._check_paused(ctx.target_id)
                        if ctx.is_enabled("js_discovery") and not tm.is_step_skipped(ctx.target_id, "js_discovery"):
                            recon_tasks.append(active_steps.batch_js_discovery(ctx, batch_endpoints, tm))
                        if ctx.is_enabled("param_extract") and not tm.is_step_skipped(ctx.target_id, "param_extract"):
                            recon_tasks.append(active_steps.batch_param_extract(ctx, batch_endpoints, tm))
                        # ── Surgical fuzz (path discovery)
                        if ctx.is_enabled("surgical_fuzz") and not tm.is_step_skipped(ctx.target_id, "surgical_fuzz"):
                            recon_tasks.append(active_steps.step_surgical_fuzz(ctx, batch_endpoints, add_ep_batch, tm))

                        if recon_tasks:
                            await asyncio.gather(*recon_tasks)
                except asyncio.CancelledError:
                    pass # Clean exit on cancel

            # Track and run slow tools
            # Bug 2 Fix: _track_task requires 3 args (target_id, step_name, coro).
            # Previously called with only 2, silently crashing the entire heavy tool chain.
            self._track_task(ctx.target_id, "heavy_tools", _run_heavy_tools(list(this_batch_endpoints)))

            if not this_batch_endpoints:
                tm.append_log(ctx.target_id, f"    [!] Batch #{batches_processed+1} found 0 live endpoints yet.")

        # Global steps (once)
        if ctx.is_enabled("shodan"):
            tm.update_target_phase(ctx.target_id, "Active Discovery", "shodan")
            await active_steps.batch_shodan(ctx, [], lambda ip: tm.add_ip(ctx.target_id, ip), tm)
            on_step_done("shodan", "Active Discovery")
            
        if ctx.is_enabled("cloud_enum"):
            tm.update_target_phase(ctx.target_id, "Active Discovery", "cloud_enum")
            await active_steps.batch_cloud_enum(ctx, [], tm)
            on_step_done("cloud_enum", "Active Discovery")

        while not sentinel_seen:
            try:
                item = await asyncio.wait_for(state.sub_queue.get(), timeout=5.0)
            except asyncio.TimeoutError:
                if batch:
                    await flush(batch)
                    batch = []
                    batches_processed += 1
                continue

            if item is None: sentinel_seen = True
            else: batch.append(item.value)

            if len(batch) >= BATCH_SIZE or (sentinel_seen and batch):
                await flush(batch)
                batch = []
                batches_processed += 1

        # ── Shodan Dorks (Run after full subdomain discovery) ──────────────
        if ctx.is_enabled("shodan_dorks"):
            tm.update_target_phase(ctx.target_id, "Active Discovery", "shodan_dorks")
            tm.append_log(ctx.target_id, "[*] Active Discovery: Queuing domains for Intelligent Shodan Dorking...")
            await active_steps.shodan_dorks_intelligence(ctx, tm)
            on_step_done("shodan_dorks", "Active Discovery")

        # Mark streaming steps done
        for s in ["httpx_probe", "naabu_ports", "katana_spider", "gospider", "js_discovery", "param_extract", "surgical_fuzz"]:
            if ctx.is_enabled(s): on_step_done(s, "Active Discovery")

        await state.ep_queue.put(None)
        tm.append_log(ctx.target_id, f"[✓] Active discovery complete. ({batches_processed} batches)")

    # ── Phase 3: Endpoint Recon & Analysis ────────────────────────────────────

    async def _phase3_deep(self, ctx, state, tm, on_step_done) -> None:
        tm.append_log(
            ctx.target_id, "\n═══ PHASE 3 — Endpoint Recon & Analysis (streaming) ═══"
        )
        tm.update_target_phase(ctx.target_id, "Endpoint Recon & Analysis", "initializing")
        
        sentinel_count = 0
        batch: List[str] = []
        batches_processed = 0

        async def flush(b: List[str]):
            if not b: return
            tm.update_target_phase(ctx.target_id, "Endpoint Recon & Analysis", f"batch #{batches_processed+1}")

            # Dynamically execute all registered steps in Phase 3 in parallel
            for name, func in deep_steps.STEP_REGISTRY.items():
                async def _run_deep(n=name, f=func):
                    await self._check_paused(ctx.target_id)
                    if ctx.is_enabled(n):
                        if tm.is_step_skipped(ctx.target_id, n):
                            tm.append_log(ctx.target_id, f"    [⏩] {n} skipped by user")
                            return
                        try:
                            await f(ctx, b, tm)
                        except asyncio.CancelledError:
                            raise
                        except Exception as e:
                            tm.append_log(ctx.target_id, f"[!] Deep step '{n}' failed: {e}")
                
                # TRACK EACH DEEP STEP
                self._track_task(ctx.target_id, name, _run_deep())

        while sentinel_count < 2:
            try:
                item = await asyncio.wait_for(state.ep_queue.get(), timeout=5.0)
            except asyncio.TimeoutError:
                if batch:
                    await flush(batch)
                    batch = []
                    batches_processed += 1
                continue

            if item is None: sentinel_count += 1
            else: batch.append(item.value)

            if len(batch) >= BATCH_SIZE or (sentinel_count >= 2 and batch):
                await flush(batch)
                batch = []
                batches_processed += 1

        for s in deep_steps.ALL_STEPS:
            if ctx.is_enabled(s): on_step_done(s, "Endpoint Recon & Analysis")

        tm.append_log(ctx.target_id, "[✓] Analysis complete.")

    # ── Manual step ──────────────────────────────────────────────────────────

    async def _manual_step(self, target_id: str, step_name: str) -> None:
        from core.bugbounty.targets import TARGET_MANAGER as tm

        target = tm.get_target(target_id)
        if not target:
            return

        ws = os.path.join(_WORKSPACE_BASE, target_id)
        os.makedirs(ws, exist_ok=True)
        ctx = ScanContext(target_id=target_id, domain=target["domain"], workspace=ws)

        async def _noop(*a, **kw):
            pass

        tm.append_log(target_id, f"[manual] Running step: {step_name}")

        try:
            if step_name in passive_steps.STEP_FN:
                state = _ScanState()

                async def add_sub(v, s):
                    await state.sub_queue.put(PipelineItem("subdomain", v, s))

                async def add_ep(v, s):
                    await state.ep_queue.put(PipelineItem("endpoint", v, s))

                await passive_steps.STEP_FN[step_name](ctx, add_sub, add_ep, tm)

            elif step_name in active_steps.ALL_STEPS:
                subdomains = tm.get_subdomains(target_id)
                if step_name == "httpx_probe":
                    await active_steps.batch_httpx_probe(
                        ctx, subdomains, _noop, _noop, tm
                    )
                elif step_name == "naabu_ports":
                    await active_steps.batch_naabu_ports(ctx, subdomains, _noop, tm)
                elif step_name == "shodan":
                    await active_steps.batch_shodan(ctx, subdomains, _noop, tm)
                elif step_name == "cloud_enum":
                    await active_steps.batch_cloud_enum(ctx, subdomains, tm)
                elif step_name == "katana_spider":
                    await active_steps.batch_katana_spider(ctx, subdomains, _noop, tm)
                elif step_name == "gospider":
                    await active_steps.batch_gospider(ctx, subdomains, _noop, tm)
                elif step_name == "js_discovery":
                    await active_steps.batch_js_discovery(ctx, subdomains, tm)
                elif step_name == "param_extract":
                    await active_steps.batch_param_extract(ctx, subdomains, tm)
                elif step_name == "shodan_dorks":
                    await active_steps.shodan_dorks_intelligence(ctx, tm)
                elif step_name == "cortex_hunting":
                    tm.append_log(target_id, "[!] Cortex Hunting is a persistent listener and cannot be run as a standalone one-time step.")
                    return
                elif step_name == "lfi_probe":
                    await deep_steps.step_lfi_probe(ctx, subdomains, tm)

            elif step_name in deep_steps.ALL_STEPS:
                endpoints = tm.get_endpoints(target_id)
                if step_name == "exposure_audit":
                    await deep_steps.step_exposure_audit(ctx, endpoints, tm)
                elif step_name == "surgical_fuzz":
                    await deep_steps.step_surgical_fuzz(ctx, endpoints, tm)
                elif step_name == "injection_probe":
                    await deep_steps.step_injection_probe(ctx, endpoints, tm)
                elif step_name == "js_analysis":
                    await deep_steps.step_js_analysis(ctx, endpoints, tm)
                elif step_name == "surgical_fuzz":
                    endpoints = tm.get_endpoints(target_id)
                    await active_steps.step_surgical_fuzz(ctx, endpoints, _noop, tm)

            tm.mark_step_complete(target_id, step_name)
            tm.append_log(target_id, f"[✓] Manual step '{step_name}' complete.")
        except Exception as e:
            tm.append_log(target_id, f"[✗] Manual step '{step_name}' error: {e}")
