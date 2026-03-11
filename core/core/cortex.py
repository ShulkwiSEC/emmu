
import asyncio
import logging
from typing import Callable, Dict, List, Any
from dataclasses import dataclass
from enum import Enum

logger = logging.getLogger("EmmuCortex")

class EventType(Enum):
    NEW_ASSET = "NEW_ASSET"
    NEW_ENDPOINT = "NEW_ENDPOINT"
    NEW_SECRET = "NEW_SECRET"
    VULN_CANDIDATE = "VULN_CANDIDATE"
    SCAN_COMPLETE = "SCAN_COMPLETE"
    ERROR = "ERROR"

@dataclass
class Event:
    type: EventType
    target_id: str
    data: Any
    source: str = "system"

class EmmuCortex:
    """
    The Central Event Bus for the Emmu Hunter Architecture.
    Decouples discovery from analysis using a pub/sub model.
    """
    def __init__(self):
        self._subscribers: Dict[EventType, List[Callable]] = {
            t: [] for t in EventType
        }
        self._queue: asyncio.Queue | None = None
        self._running = False
        self._loop: asyncio.AbstractEventLoop | None = None

    def subscribe(self, event_type: EventType, callback: Callable):
        """Register a hunter/agent to listen for specific events."""
        self._subscribers[event_type].append(callback)
        logger.info(f"[Cortex] Subscriber added for {event_type.name}")

    async def publish(self, event: Event):
        """Push an event to the bus. Async version for same-loop calls."""
        if self._queue is None:
            self._queue = asyncio.Queue()
        await self._queue.put(event)
        logger.debug(f"[Cortex] Event queued: {event.type.name} from {event.source}")

    def publish_threadsafe(self, event: Event):
        """Push an event to the bus from a different thread."""
        if self._loop and self._queue:
            self._loop.call_soon_threadsafe(self._queue.put_nowait, event)

    async def start(self):
        """Start the event processing loop."""
        self._loop = asyncio.get_running_loop()
        if self._queue is None:
            self._queue = asyncio.Queue()
            
        self._running = True
        logger.info("[Cortex] Cortex is ACTIVE. Hunting started.")
        while self._running:
            event = await self._queue.get()
            try:
                await self._process_event(event)
            except Exception as e:
                logger.error(f"[Cortex] Processing error: {e}")
            finally:
                self._queue.task_done()

    async def _process_event(self, event: Event):
        """Dispatch event to all subscribers."""
        callbacks = self._subscribers.get(event.type, [])
        if not callbacks:
            return

        # Run all subscribers concurrently
        tasks = []
        for cb in callbacks:
            # Check if callback is async
            if asyncio.iscoroutinefunction(cb):
                tasks.append(asyncio.create_task(cb(event)))
            else:
                # Run sync callbacks in thread
                tasks.append(asyncio.to_thread(cb, event))
        
        if tasks:
            await asyncio.gather(*tasks)

    def stop(self):
        self._running = False

# Global Singleton
CORTEX = EmmuCortex()
