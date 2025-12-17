# src/cti_mcp_server/tools/cache.py
from __future__ import annotations
import time
import asyncio
from functools import wraps
from typing import Any, Callable, Hashable, Optional


class _TTLStore:
    def __init__(self, ttl: int, maxsize: int):
        self.ttl = ttl
        self.maxsize = maxsize
        self._data: dict[Hashable, tuple[float, Any]] = {}
        self._lock = asyncio.Lock()

    def _now(self) -> float:
        return time.time()

    def _expired(self, exp: float) -> bool:
        return exp < self._now()

    async def get(self, key: Hashable) -> Optional[Any]:
        async with self._lock:
            item = self._data.get(key)
            if not item:
                return None
            exp, val = item
            if self._expired(exp):
                self._data.pop(key, None)
                return None
            return val

    async def set(self, key: Hashable, val: Any) -> None:
        async with self._lock:
            # 清理过期
            for k, (exp, _) in list(self._data.items()):
                if self._expired(exp):
                    self._data.pop(k, None)

            # 简单淘汰
            if len(self._data) >= self.maxsize:
                self._data.pop(next(iter(self._data)))

            self._data[key] = (self._now() + self.ttl, val)


def cached(
    *,
    ttl: int = 300,
    maxsize: int = 512,
    key_fn: Optional[Callable[..., Hashable]] = None,
):
    """
    Async TTL cache decorator.

    Args:
      ttl: cache time-to-live in seconds
      maxsize: max number of cached entries
      key_fn: function to build cache key from function args
              default: (func_name, args, frozenset(kwargs))
    """
    store = _TTLStore(ttl=ttl, maxsize=maxsize)

    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            if key_fn:
                key = key_fn(*args, **kwargs)
            else:
                key = (func.__qualname__, args, frozenset(kwargs.items()))

            cached_val = await store.get(key)
            if cached_val is not None:
                return cached_val

            val = await func(*args, **kwargs)
            await store.set(key, val)
            return val

        return wrapper

    return decorator
