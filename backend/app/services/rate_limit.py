import os
import time
from typing import Optional
import redis


class RateLimiter:
    """Sliding-bucket API rate limiter backed by Redis when REDIS_URL is set, with in-memory fallback."""

    def __init__(self, redis_url: str = "", limit_per_minute: int = 120) -> None:
        self.limit = limit_per_minute
        self._client: Optional[redis.Redis] = None
        self._buckets: dict[str, tuple[int, int]] = {}
        if redis_url:
            try:
                client = redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=1.0)
                client.ping()
                self._client = client
            except Exception:
                self._client = None

    @property
    def backend_name(self) -> str:
        return "redis" if self._client is not None else "in_memory"

    def allow(self, client_key: str) -> tuple[bool, int]:
        window = int(time.time() // 60)
        redis_key = f"hitl:rl:{client_key}:{window}"
        if self._client is not None:
            try:
                count = self._client.incr(redis_key)
                if count == 1:
                    self._client.expire(redis_key, 65)
                return count <= self.limit, max(0, self.limit - int(count))
            except Exception:
                pass

        prev_win, count = self._buckets.get(client_key, (window, 0))
        if prev_win != window:
            count = 0
        count += 1
        self._buckets[client_key] = (window, count)
        return count <= self.limit, max(0, self.limit - count)


rate_limiter = RateLimiter(os.getenv("REDIS_URL", ""), limit_per_minute=240)
