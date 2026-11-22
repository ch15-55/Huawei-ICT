"""Dual-backend Redis store: Huawei Cloud DCS Redis + deterministic InMemoryRedis."""

from __future__ import annotations

import json
import threading
import time
from typing import Any

from app.models import PolicyConfig


class BaseRedisStore:
    backend_name: str = "memory"

    def record_refund(self, customer_id: str, run_id: str, amount: float, now: float | None = None) -> None:
        raise NotImplementedError

    def get_window_refund_total(self, customer_id: str, window_seconds: int = 600, now: float | None = None) -> float:
        raise NotImplementedError

    def record_egress(self, customer_id: str, run_id: str, now: float | None = None) -> None:
        raise NotImplementedError

    def get_window_egress_count(self, customer_id: str, window_seconds: int = 600, now: float | None = None) -> int:
        raise NotImplementedError

    def add_strike(self, customer_id: str, reason: str, now: float | None = None) -> int:
        raise NotImplementedError

    def get_strike_count(self, customer_id: str, window_seconds: int = 1800, now: float | None = None) -> int:
        raise NotImplementedError

    def ban_honeytoken(self, customer_id: str, ttl_seconds: int = 86400) -> None:
        raise NotImplementedError

    def is_honeytoken_banned(self, customer_id: str) -> bool:
        raise NotImplementedError

    def acquire_draft_lock(self, draft_id: str, ttl_seconds: int = 10) -> bool:
        raise NotImplementedError

    def release_draft_lock(self, draft_id: str) -> None:
        raise NotImplementedError

    def set_active_policy(self, policy: PolicyConfig) -> None:
        raise NotImplementedError

    def get_active_policy(self) -> PolicyConfig | None:
        raise NotImplementedError

    def put_hot_snapshot(self, run_id: str, snapshot_json: str) -> None:
        raise NotImplementedError

    def get_all_hot_snapshots(self) -> dict[str, str]:
        raise NotImplementedError

    def reset_customer_state(self, customer_id: str) -> None:
        raise NotImplementedError

    def get_customer_state(self, customer_id: str, policy: PolicyConfig) -> dict[str, Any]:
        refund_total = self.get_window_refund_total(customer_id)
        egress_count = self.get_window_egress_count(customer_id)
        strikes = self.get_strike_count(customer_id)
        banned = self.is_honeytoken_banned(customer_id)
        if banned:
            risk_status = "HONEYTOKEN_BANNED"
        elif strikes >= policy.quarantine_strike_limit:
            risk_status = "HIGH_RISK_QUARANTINE"
        else:
            risk_status = "NORMAL"
        return {
            "customer_id": customer_id,
            "backend": self.backend_name,
            "window_refund_total": round(refund_total, 2),
            "window_refund_limit": policy.window_refund_limit,
            "window_egress_count": egress_count,
            "window_egress_limit": policy.window_egress_limit,
            "strike_count": strikes,
            "quarantine_strike_limit": policy.quarantine_strike_limit,
            "honeytoken_banned": banned,
            "risk_status": risk_status,
        }


class InMemoryRedisStore(BaseRedisStore):
    """Thread-safe in-memory Redis implementation mirroring all 7 DCS Redis key patterns."""

    backend_name = "memory"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._zsets: dict[str, list[tuple[float, str]]] = {}
        self._strings: dict[str, tuple[str, float | None]] = {}
        self._hashes: dict[str, dict[str, str]] = {}

    def _prune_zset(self, key: str, window_seconds: int, now: float) -> list[tuple[float, str]]:
        cutoff = now - window_seconds
        entries = [(ts, m) for ts, m in self._zsets.get(key, []) if ts >= cutoff]
        self._zsets[key] = entries
        return entries

    def record_refund(self, customer_id: str, run_id: str, amount: float, now: float | None = None) -> None:
        ts = now if now is not None else time.time()
        key = f"sw:win:refund:{customer_id}"
        with self._lock:
            self._zsets.setdefault(key, []).append((ts, f"{run_id}:{amount}"))
            self._prune_zset(key, 600, ts)

    def get_window_refund_total(self, customer_id: str, window_seconds: int = 600, now: float | None = None) -> float:
        ts = now if now is not None else time.time()
        key = f"sw:win:refund:{customer_id}"
        with self._lock:
            entries = self._prune_zset(key, window_seconds, ts)
            total = 0.0
            for _, member in entries:
                _, raw_amt = member.rsplit(":", 1)
                total += float(raw_amt)
            return round(total, 2)

    def record_egress(self, customer_id: str, run_id: str, now: float | None = None) -> None:
        ts = now if now is not None else time.time()
        key = f"sw:win:egress:{customer_id}"
        with self._lock:
            self._zsets.setdefault(key, []).append((ts, run_id))
            self._prune_zset(key, 600, ts)

    def get_window_egress_count(self, customer_id: str, window_seconds: int = 600, now: float | None = None) -> int:
        ts = now if now is not None else time.time()
        key = f"sw:win:egress:{customer_id}"
        with self._lock:
            return len(self._prune_zset(key, window_seconds, ts))

    def add_strike(self, customer_id: str, reason: str, now: float | None = None) -> int:
        ts = now if now is not None else time.time()
        key = f"sw:strikes:{customer_id}"
        with self._lock:
            self._zsets.setdefault(key, []).append((ts, f"{ts}:{reason}"))
            return len(self._prune_zset(key, 1800, ts))

    def get_strike_count(self, customer_id: str, window_seconds: int = 1800, now: float | None = None) -> int:
        ts = now if now is not None else time.time()
        key = f"sw:strikes:{customer_id}"
        with self._lock:
            return len(self._prune_zset(key, window_seconds, ts))

    def ban_honeytoken(self, customer_id: str, ttl_seconds: int = 86400) -> None:
        key = f"sw:banned:{customer_id}"
        with self._lock:
            self._strings[key] = ("HONEYTOKEN_BANNED", time.time() + ttl_seconds)

    def is_honeytoken_banned(self, customer_id: str) -> bool:
        key = f"sw:banned:{customer_id}"
        with self._lock:
            entry = self._strings.get(key)
            if not entry:
                return False
            val, exp = entry
            if exp is not None and time.time() > exp:
                del self._strings[key]
                return False
            return val == "HONEYTOKEN_BANNED"

    def acquire_draft_lock(self, draft_id: str, ttl_seconds: int = 10) -> bool:
        key = f"sw:lock:draft:{draft_id}"
        now = time.time()
        with self._lock:
            entry = self._strings.get(key)
            if entry is not None:
                _, exp = entry
                if exp is None or now <= exp:
                    return False
            self._strings[key] = ("1", now + ttl_seconds)
            return True

    def release_draft_lock(self, draft_id: str) -> None:
        key = f"sw:lock:draft:{draft_id}"
        with self._lock:
            self._strings.pop(key, None)

    def set_active_policy(self, policy: PolicyConfig) -> None:
        with self._lock:
            self._strings["sw:policy:active"] = (policy.model_dump_json(), None)

    def get_active_policy(self) -> PolicyConfig | None:
        with self._lock:
            entry = self._strings.get("sw:policy:active")
            if not entry:
                return None
            return PolicyConfig.model_validate_json(entry[0])

    def put_hot_snapshot(self, run_id: str, snapshot_json: str) -> None:
        with self._lock:
            self._hashes.setdefault("sw:replay:hot_snapshots", {})[run_id] = snapshot_json

    def get_all_hot_snapshots(self) -> dict[str, str]:
        with self._lock:
            return dict(self._hashes.get("sw:replay:hot_snapshots", {}))

    def reset_customer_state(self, customer_id: str) -> None:
        with self._lock:
            self._zsets.pop(f"sw:win:refund:{customer_id}", None)
            self._zsets.pop(f"sw:win:egress:{customer_id}", None)
            self._zsets.pop(f"sw:strikes:{customer_id}", None)
            self._strings.pop(f"sw:banned:{customer_id}", None)


class HuaweiDCSRedisStore(BaseRedisStore):
    """Production Huawei Cloud DCS Redis store implementing all 7 key patterns."""

    backend_name = "dcs_redis"

    def __init__(self, redis_url: str) -> None:
        import redis  # type: ignore

        self._client = redis.Redis.from_url(redis_url, decode_responses=True, socket_timeout=5)
        self._client.ping()

    def record_refund(self, customer_id: str, run_id: str, amount: float, now: float | None = None) -> None:
        ts = now if now is not None else time.time()
        key = f"sw:win:refund:{customer_id}"
        pipe = self._client.pipeline()
        pipe.zadd(key, {f"{run_id}:{amount}": ts})
        pipe.zremrangebyscore(key, 0, ts - 600)
        pipe.expire(key, 600)
        pipe.execute()

    def get_window_refund_total(self, customer_id: str, window_seconds: int = 600, now: float | None = None) -> float:
        ts = now if now is not None else time.time()
        key = f"sw:win:refund:{customer_id}"
        self._client.zremrangebyscore(key, 0, ts - window_seconds)
        members = self._client.zrangebyscore(key, ts - window_seconds, "+inf")
        total = sum(float(m.rsplit(":", 1)[1]) for m in members)
        return round(total, 2)

    def record_egress(self, customer_id: str, run_id: str, now: float | None = None) -> None:
        ts = now if now is not None else time.time()
        key = f"sw:win:egress:{customer_id}"
        pipe = self._client.pipeline()
        pipe.zadd(key, {run_id: ts})
        pipe.zremrangebyscore(key, 0, ts - 600)
        pipe.expire(key, 600)
        pipe.execute()

    def get_window_egress_count(self, customer_id: str, window_seconds: int = 600, now: float | None = None) -> int:
        ts = now if now is not None else time.time()
        key = f"sw:win:egress:{customer_id}"
        self._client.zremrangebyscore(key, 0, ts - window_seconds)
        return int(self._client.zcount(key, ts - window_seconds, "+inf"))

    def add_strike(self, customer_id: str, reason: str, now: float | None = None) -> int:
        ts = now if now is not None else time.time()
        key = f"sw:strikes:{customer_id}"
        pipe = self._client.pipeline()
        pipe.zadd(key, {f"{ts}:{reason}": ts})
        pipe.zremrangebyscore(key, 0, ts - 1800)
        pipe.expire(key, 1800)
        pipe.zcard(key)
        res = pipe.execute()
        return int(res[-1])

    def get_strike_count(self, customer_id: str, window_seconds: int = 1800, now: float | None = None) -> int:
        ts = now if now is not None else time.time()
        key = f"sw:strikes:{customer_id}"
        self._client.zremrangebyscore(key, 0, ts - window_seconds)
        return int(self._client.zcount(key, ts - window_seconds, "+inf"))

    def ban_honeytoken(self, customer_id: str, ttl_seconds: int = 86400) -> None:
        self._client.set(f"sw:banned:{customer_id}", "HONEYTOKEN_BANNED", ex=ttl_seconds)

    def is_honeytoken_banned(self, customer_id: str) -> bool:
        return self._client.get(f"sw:banned:{customer_id}") == "HONEYTOKEN_BANNED"

    def acquire_draft_lock(self, draft_id: str, ttl_seconds: int = 10) -> bool:
        return bool(self._client.set(f"sw:lock:draft:{draft_id}", "1", nx=True, ex=ttl_seconds))

    def release_draft_lock(self, draft_id: str) -> None:
        self._client.delete(f"sw:lock:draft:{draft_id}")

    def set_active_policy(self, policy: PolicyConfig) -> None:
        self._client.set("sw:policy:active", policy.model_dump_json())

    def get_active_policy(self) -> PolicyConfig | None:
        raw = self._client.get("sw:policy:active")
        return PolicyConfig.model_validate_json(raw) if raw else None

    def put_hot_snapshot(self, run_id: str, snapshot_json: str) -> None:
        self._client.hset("sw:replay:hot_snapshots", run_id, snapshot_json)
        self._client.expire("sw:replay:hot_snapshots", 3600)

    def get_all_hot_snapshots(self) -> dict[str, str]:
        return dict(self._client.hgetall("sw:replay:hot_snapshots"))

    def reset_customer_state(self, customer_id: str) -> None:
        self._client.delete(
            f"sw:win:refund:{customer_id}",
            f"sw:win:egress:{customer_id}",
            f"sw:strikes:{customer_id}",
            f"sw:banned:{customer_id}",
        )


def create_redis_store(redis_url: str) -> BaseRedisStore:
    if redis_url:
        return HuaweiDCSRedisStore(redis_url)
    return InMemoryRedisStore()
