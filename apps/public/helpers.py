"""Shared constants, payload cache, pagination and time helpers for public modules."""

import math
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from flask import Response, abort, current_app, request

from apps.models import FetchRun, Snapshot

DNSSEC_ALG_NAMES: dict[int, str] = {
    5: "RSASHA1",
    7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256",
    10: "RSASHA512",
    13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384",
    15: "ED25519",
    16: "ED448",
}

FEED_LABELS: dict[str, str] = {
    "sign-ins": "Sign-Ins (OIDC)",
    "certificates": "Certificates / WebPKI",
    "secure-connections": "Secure Connections",
    "dnssec": "Sovereign & Root DNSSEC",
}


MAX_PAGE = 10_000


IMMUTABLE_CACHE = "public, max-age=31536000, immutable"


_CACHE_MAX_ENTRIES = 512
# Re-entrant: a cached builder may itself read a cached count.
_cache_lock = threading.RLock()


def cached_payload(name: str, params: tuple, build: Callable[[], Any]) -> Any:
    """Per-process TTL cache for computed public payloads (strings, dicts and counts).

    ``params`` must hold validated values only, so stray query strings cannot add keys.
    Builds run under one lock, which also stops a stampede when an entry expires.
    """
    ttl = float(current_app.config.get("PAYLOAD_CACHE_SECONDS") or 0)
    if ttl <= 0:
        return build()
    store = current_app.extensions.setdefault("payload_cache", {})
    key = (name, params)
    with _cache_lock:
        hit = store.get(key)
        if hit is not None and hit[0] > time.monotonic():
            return hit[1]
        value = build()
        if len(store) >= _CACHE_MAX_ENTRIES:
            store.clear()
        store[key] = (time.monotonic() + ttl, value)
    return value


def archive_totals() -> dict[str, int]:
    return cached_payload(
        "totals",
        (),
        lambda: {"checks": FetchRun.query.count(), "snapshots": Snapshot.query.count()},
    )


@dataclass
class _Page:
    """The slice of a listing shown on one page, with a cached total."""

    items: list
    page: int
    per_page: int
    total: int

    @property
    def pages(self) -> int:
        return max(1, math.ceil(self.total / self.per_page))

    @property
    def has_prev(self) -> bool:
        return self.page > 1

    @property
    def has_next(self) -> bool:
        return self.page < self.pages

    @property
    def prev_num(self) -> int:
        return self.page - 1

    @property
    def next_num(self) -> int:
        return self.page + 1


def requested_page() -> int:
    raw = request.args.get("page", "1").strip()
    if not raw.isdigit() or not 1 <= int(raw) <= MAX_PAGE:
        abort(404)
    return int(raw)


def paginate(query, per_page: int, count_key: tuple) -> _Page:
    """Page ``query``; 404 past the last page. ``count_key`` must hold validated values."""
    page = requested_page()
    total = cached_payload("count", count_key, lambda: query.order_by(None).count())
    result = _Page([], page, per_page, total)
    if page > result.pages:
        abort(404)
    result.items = query.limit(per_page).offset((page - 1) * per_page).all()
    return result


def _not_modified(etag: str, cache_control: str) -> Response | None:
    if etag not in request.if_none_match:
        return None
    response = Response(status=304)
    response.set_etag(etag)
    response.headers["Cache-Control"] = cache_control
    return response


_EPOCH = datetime(1970, 1, 1)


def _dt_to_iso(dt: datetime | None) -> str | None:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt is not None else None


def _dt_to_ms(dt: datetime) -> int:
    return int(round((dt - _EPOCH).total_seconds() * 1000))


def _format_duration_compact(delta: timedelta) -> str:
    """Format a timedelta concisely like '142d', '5h', or '18m'."""
    total_seconds = max(0, int(delta.total_seconds()))
    days = total_seconds // 86400
    if days >= 1:
        return f"{days}d"
    hours = total_seconds // 3600
    if hours >= 1:
        return f"{hours}h"
    return f"{total_seconds // 60}m" if total_seconds >= 60 else "under 1m"
