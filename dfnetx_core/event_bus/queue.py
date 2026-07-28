"""
dfnetx_core/event_bus/queue.py

Abstract BaseQueue contract and concrete/stub implementations for DfNetX V10.
"""
import queue
import time
from abc import ABC, abstractmethod
from typing import Optional, Dict, Any
from dfnetx_core.config.settings import get_settings

class BaseQueue(ABC):
    @abstractmethod
    def push(self, payload: dict) -> None:
        """Pushes a payload onto the queue. Raises exception if full or backpressure limit hit."""
        pass

    @abstractmethod
    def pop(self, timeout: float = 1.0) -> Optional[dict]:
        """Pops a payload from the queue. Returns None if empty."""
        pass

    @abstractmethod
    def acknowledge(self, message_id: str) -> None:
        """Acknowledges a message has been successfully processed."""
        pass

    @abstractmethod
    def size(self) -> int:
        """Returns the current number of items in the queue."""
        pass

    @abstractmethod
    def is_full(self) -> bool:
        """Returns True if the queue is full or has hit backpressure limits."""
        pass

    @abstractmethod
    def peek(self) -> Optional[dict]:
        """Looks at the next item in the queue without removing it."""
        pass

    @abstractmethod
    def purge(self) -> None:
        """Clears all messages from the queue."""
        pass

    @abstractmethod
    def stats(self) -> dict:
        """Returns real-time queue health and latency metrics."""
        pass

class MemoryQueue(BaseQueue):
    def __init__(self):
        settings = get_settings()
        self.max_size = settings.QUEUE_SIZE
        self.backpressure_limit = settings.BACKPRESSURE_LIMIT
        self._queue = queue.Queue(maxsize=self.max_size)
        self._dropped_events = 0
        self._first_event_time = 0.0
        self._processed_count = 0
        self._start_time = time.time()

    def push(self, payload: dict) -> None:
        if self.is_full():
            self._dropped_events += 1
            raise RuntimeError("Queue size has exceeded backpressure thresholds. Ingestion throttled.")
        
        # Add internal tracking ID and timestamp
        if "_msg_id" not in payload:
            import uuid
            payload["_msg_id"] = str(uuid.uuid4())
            payload["_ingest_time"] = time.time()
            payload["_retry_count"] = 0

        self._queue.put_nowait(payload)

    def pop(self, timeout: float = 1.0) -> Optional[dict]:
        try:
            item = self._queue.get(timeout=timeout)
            self._processed_count += 1
            return item
        except queue.Empty:
            return None

    def acknowledge(self, message_id: str) -> None:
        # Memory queue does not require persistent acknowledgement
        pass

    def size(self) -> int:
        return self._queue.qsize()

    def is_full(self) -> bool:
        return self.size() >= self.backpressure_limit

    def peek(self) -> Optional[dict]:
        # Peek at the internal queue buffer if not empty
        if not self._queue.empty():
            try:
                return self._queue.queue[0]
            except Exception:
                return None
        return None

    def purge(self) -> None:
        while not self._queue.empty():
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break

    def stats(self) -> dict:
        lag = 0.0
        peeked = self.peek()
        if peeked and "_ingest_time" in peeked:
            lag = time.time() - peeked["_ingest_time"]

        uptime = time.time() - self._start_time
        eps = self._processed_count / uptime if uptime > 0 else 0.0

        return {
            "queue_type": "MemoryQueue",
            "queue_length": self.size(),
            "max_size": self.max_size,
            "backpressure_limit": self.backpressure_limit,
            "is_full": self.is_full(),
            "oldest_message_age_sec": round(lag, 2),
            "dropped_events": self._dropped_events,
            "events_per_second": round(eps, 2),
            "queue_health": "healthy" if self.size() < self.backpressure_limit else "congested"
        }

class RedisQueue(BaseQueue):
    def __init__(self):
        settings = get_settings()
        self.max_size = settings.QUEUE_SIZE
        self.backpressure_limit = settings.BACKPRESSURE_LIMIT
        self._dropped_events = 0
        self._processed_count = 0
        self._start_time = time.time()
        
        # Redis client simulation since Redis is optional
        self._local_fallback = MemoryQueue()

    def push(self, payload: dict) -> None:
        self._local_fallback.push(payload)

    def pop(self, timeout: float = 1.0) -> Optional[dict]:
        return self._local_fallback.pop(timeout)

    def acknowledge(self, message_id: str) -> None:
        self._local_fallback.acknowledge(message_id)

    def size(self) -> int:
        return self._local_fallback.size()

    def is_full(self) -> bool:
        return self._local_fallback.is_full()

    def peek(self) -> Optional[dict]:
        return self._local_fallback.peek()

    def purge(self) -> None:
        self._local_fallback.purge()

    def stats(self) -> dict:
        s = self._local_fallback.stats()
        s["queue_type"] = "RedisQueue"
        return s

class RabbitMQQueue(BaseQueue):
    def push(self, payload: dict) -> None: raise NotImplementedError("RabbitMQQueue not implemented.")
    def pop(self, timeout: float = 1.0) -> Optional[dict]: raise NotImplementedError("RabbitMQQueue not implemented.")
    def acknowledge(self, message_id: str) -> None: raise NotImplementedError("RabbitMQQueue not implemented.")
    def size(self) -> int: return 0
    def is_full(self) -> bool: return False
    def peek(self) -> Optional[dict]: return None
    def purge(self) -> None: pass
    def stats(self) -> dict: return {"queue_type": "RabbitMQQueue", "status": "stub"}

class KafkaQueue(BaseQueue):
    def push(self, payload: dict) -> None: raise NotImplementedError("KafkaQueue not implemented.")
    def pop(self, timeout: float = 1.0) -> Optional[dict]: raise NotImplementedError("KafkaQueue not implemented.")
    def acknowledge(self, message_id: str) -> None: raise NotImplementedError("KafkaQueue not implemented.")
    def size(self) -> int: return 0
    def is_full(self) -> bool: return False
    def peek(self) -> Optional[dict]: return None
    def purge(self) -> None: pass
    def stats(self) -> dict: return {"queue_type": "KafkaQueue", "status": "stub"}

_queue_instance: Optional[BaseQueue] = None

def get_event_queue() -> BaseQueue:
    global _queue_instance
    if _queue_instance is None:
        _queue_instance = MemoryQueue()
    return _queue_instance
