import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import Depends, HTTPException, status

from app.core.security import get_current_user
from app.models.user import User, UserRole


class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int, window_seconds: int):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits[key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please wait before trying again.",
                )
            q.append(now)


ingest_limiter = SlidingWindowRateLimiter(max_requests=60, window_seconds=60)
simulator_admin_limiter = SlidingWindowRateLimiter(max_requests=30, window_seconds=60)
simulator_viewer_limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60)


def rate_limit_ingest(current_user: User = Depends(get_current_user)) -> User:
    ingest_limiter.check(f"ingest:{current_user.id}")
    return current_user


def rate_limit_simulator(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role == UserRole.VIEWER:
        simulator_viewer_limiter.check(f"sim:{current_user.id}")
    else:
        simulator_admin_limiter.check(f"sim:{current_user.id}")
    return current_user
