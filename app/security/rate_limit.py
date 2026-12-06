"""Limiteur à fenêtre glissante. Redis en production, mémoire en développement."""

import secrets
import time
from collections import deque
from dataclasses import dataclass

from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.config import Settings
from app.errors import AppError
from app.logging_config import get_logger

logger = get_logger("ratelimit")

_SCRIPT = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)
if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local retry = 1
  if oldest[2] ~= nil then
    retry = math.ceil((tonumber(oldest[2]) + window - now) / 1000)
  end
  if retry < 1 then
    retry = 1
  end
  return {0, count, retry}
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window)
return {1, limit - (count + 1), 0}
"""


@dataclass(frozen=True)
class RateDecision:
    allowed: bool
    limit: int
    remaining: int
    retry_after: int


class MemoryRateLimiter:
    """Fenêtre glissante par processus. Réservée au développement et aux tests."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}

    async def hit(self, key: str, limit: int, window_seconds: int) -> RateDecision:
        now = time.monotonic()
        bucket = self._hits.setdefault(key, deque())
        cutoff = now - window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            retry = int(bucket[0] + window_seconds - now) + 1
            return RateDecision(False, limit, 0, max(retry, 1))
        bucket.append(now)
        return RateDecision(True, limit, limit - len(bucket), 0)

    async def health(self) -> str:
        return "memory"

    async def aclose(self) -> None:
        self._hits.clear()


class UnavailableRateLimiter:
    """Échec fermé : pas de Redis en production, donc pas de trafic illimité."""

    async def hit(self, key: str, limit: int, window_seconds: int) -> RateDecision:
        raise AppError(
            "rate_limit_unavailable",
            "Limiteur indisponible : REDIS_URL est requis en production.",
            503,
        )

    async def health(self) -> str:
        return "unavailable"

    async def aclose(self) -> None:
        return None


class RedisRateLimiter:
    def __init__(self, client: Redis, prefix: str = "vl:rl") -> None:
        self._redis = client
        self._prefix = prefix

    async def hit(self, key: str, limit: int, window_seconds: int) -> RateDecision:
        now_ms = int(time.time() * 1000)
        window_ms = window_seconds * 1000
        member = f"{now_ms}:{secrets.token_hex(8)}"
        redis_key = f"{self._prefix}:{key}"
        try:
            result = await self._redis.eval(
                _SCRIPT,
                1,
                redis_key,
                str(now_ms),
                str(window_ms),
                str(limit),
                member,
            )
        except RedisError as exc:
            logger.warning("redis indisponible", extra={"error_type": type(exc).__name__})
            raise AppError("rate_limit_unavailable", "Limiteur indisponible.", 503) from exc
        if not isinstance(result, (list, tuple)) or len(result) < 3:
            raise AppError("rate_limit_unavailable", "Limiteur indisponible.", 503)
        allowed = int(result[0]) == 1
        remaining = max(int(result[1]), 0)
        retry = max(int(result[2]), 0)
        if not allowed:
            return RateDecision(False, limit, 0, max(retry, 1))
        return RateDecision(True, limit, remaining, 0)

    async def health(self) -> str:
        try:
            pong = await self._redis.ping()
        except RedisError:
            return "error"
        return "ok" if pong else "error"

    async def aclose(self) -> None:
        await self._redis.aclose()


def build_rate_limiter(
    settings: Settings,
) -> MemoryRateLimiter | RedisRateLimiter | UnavailableRateLimiter:
    if settings.redis_url:
        kwargs: dict[str, object] = {
            "socket_timeout": 1.0,
            "socket_connect_timeout": 1.0,
            "health_check_interval": 30,
            "max_connections": 10,
            "decode_responses": True,
        }
        if settings.redis_url.startswith("rediss://") and settings.redis_ssl_cert_reqs == "none":
            # Heroku Key-Value Mini présente un certificat auto-signé. Le chiffrement
            # reste actif ; seule l'authentification du certificat est relâchée,
            # et seulement si l'opérateur le demande explicitement.
            kwargs["ssl_cert_reqs"] = "none"
            kwargs["ssl_check_hostname"] = False
        if settings.environment == "production" and settings.redis_url.startswith("redis://"):
            logger.warning("REDIS_URL n'utilise pas TLS")
        client = Redis.from_url(settings.redis_url, **kwargs)
        return RedisRateLimiter(client)
    if settings.environment == "production":
        logger.error("REDIS_URL absent en production : le limiteur refuse le trafic")
        return UnavailableRateLimiter()
    logger.info("limiteur en mémoire (développement)")
    return MemoryRateLimiter()
