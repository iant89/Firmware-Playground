"""In-process pub/sub for WebSocket fan-out. Publish and subscribe run on the event loop."""

import asyncio
from collections import defaultdict
from typing import Any

QUEUE_LIMIT = 256


class Hub:
    def __init__(self) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[dict[str, Any]]]] = defaultdict(set)

    def subscribe(self, topic: str) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=QUEUE_LIMIT)
        self._subscribers[topic].add(queue)
        return queue

    def unsubscribe(self, topic: str, queue: asyncio.Queue[dict[str, Any]]) -> None:
        subscribers = self._subscribers.get(topic)
        if subscribers is not None:
            subscribers.discard(queue)
            if not subscribers:
                del self._subscribers[topic]

    def publish(self, topics: list[str], message: dict[str, Any]) -> None:
        for topic in topics:
            for queue in list(self._subscribers.get(topic, ())):
                try:
                    queue.put_nowait(message)
                except asyncio.QueueFull:
                    # A client that cannot keep up misses updates; it can refetch over REST.
                    pass
