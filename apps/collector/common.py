"""Shared collector plumbing: scheduling, error backoff, deadlines, redirects, raw evidence."""

from __future__ import annotations

import hashlib
import socket
import time
import zlib
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any

import httpx
from flask import current_app, has_app_context

from apps import db
from apps.models import EvidenceBlob, EvidenceItem, FetchRun, Source

ERROR_BACKOFF_BASE_SECONDS = 300
ERROR_BACKOFF_MAX_SECONDS = 6 * 3600
MAX_REDIRECTS = 5
_RESOLVER_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="resolve")


class DeadlineExceeded(TimeoutError):
    """The whole check ran past its wall-clock budget."""


class Deadline:
    """Wall-clock budget for one check, independent of per-operation socket timeouts."""

    def __init__(self, seconds: float):
        self._expires = time.monotonic() + seconds

    def remaining(self) -> float:
        return self._expires - time.monotonic()

    def check(self) -> None:
        if self.remaining() <= 0:
            raise DeadlineExceeded("Check exceeded its wall-clock deadline")

    def timeout(self, cap: float) -> float:
        """Per-operation timeout bounded by what is left of the budget."""
        self.check()
        return max(0.05, min(cap, self.remaining()))


def check_deadline(default_seconds: float = 45.0) -> Deadline:
    seconds = default_seconds
    if has_app_context():
        seconds = float(current_app.config.get("COLLECT_DEADLINE_SECONDS", default_seconds))
    return Deadline(seconds)


def vantage_label() -> str:
    """Name of this collector's vantage point, recorded on every check."""
    if has_app_context():
        return str(current_app.config.get("COLLECT_VANTAGE") or "primary")[:64]
    return "primary"


def resolve_host(host: str, port: int, deadline: Deadline) -> list[tuple[Any, ...]]:
    """Resolve a host within the check deadline (``getaddrinfo`` has no timeout of its own)."""
    future = _RESOLVER_POOL.submit(socket.getaddrinfo, host, port, type=socket.SOCK_STREAM)
    try:
        return future.result(timeout=deadline.timeout(10.0))
    except FutureTimeout as exc:
        raise DeadlineExceeded(f"Name resolution for {host} timed out") from exc


def latest_run(source: Source) -> FetchRun | None:
    return (
        FetchRun.query.filter(FetchRun.source_id == source.id)
        .order_by(FetchRun.checked_at.desc(), FetchRun.id.desc())
        .first()
    )


def latest_successful_run(source: Source) -> FetchRun | None:
    return (
        FetchRun.query.filter(FetchRun.source_id == source.id, FetchRun.outcome != "error")
        .order_by(FetchRun.checked_at.desc(), FetchRun.id.desc())
        .first()
    )


def is_due(source: Source, now: datetime, *, force: bool = False) -> bool:
    """A source is due when its most recent check of any outcome says so.

    Reading ``next_due_at`` from the latest run, including error runs, is what makes
    the error backoff take effect.
    """
    if force:
        return True
    last = latest_run(source)
    return not (last and last.next_due_at and last.next_due_at > now)


def consecutive_errors(source: Source) -> int:
    recent = (
        FetchRun.query.with_entities(FetchRun.outcome)
        .filter(FetchRun.source_id == source.id)
        .order_by(FetchRun.checked_at.desc(), FetchRun.id.desc())
        .limit(12)
        .all()
    )
    count = 0
    for (outcome,) in recent:
        if outcome != "error":
            break
        count += 1
    return count


def parse_retry_after(value: str | None, now: datetime) -> int | None:
    """Seconds requested by a ``Retry-After`` header (delta-seconds or HTTP-date)."""
    if not value:
        return None
    text = value.strip()
    if text.isdigit():
        return int(text)
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is not None:
        when = when.astimezone(timezone.utc).replace(tzinfo=None)
    return max(0, int((when - now).total_seconds()))


def error_backoff_seconds(prior_errors: int, retry_after: int | None = None) -> int:
    """Exponential backoff: 5 min, 10 min, 20 min ... capped at 6 h; never below Retry-After."""
    wait = min(ERROR_BACKOFF_MAX_SECONDS, ERROR_BACKOFF_BASE_SECONDS * (2 ** min(prior_errors, 8)))
    if retry_after is not None:
        wait = max(wait, min(retry_after, ERROR_BACKOFF_MAX_SECONDS))
    return wait


def retry_after_from_exception(exc: BaseException, now: datetime) -> int | None:
    response = getattr(exc, "response", None)
    if response is None:
        return None
    return parse_retry_after(response.headers.get("Retry-After"), now)


def record_error_run(
    source: Source,
    now: datetime,
    target_url: str,
    exc: BaseException,
    *,
    latency_ms: int | None = None,
    http_status: int | None = None,
) -> FetchRun:
    """Roll back the failed check and log it as a public error run with backoff applied."""
    db.session.rollback()
    if http_status is None:
        response = getattr(exc, "response", None)
        http_status = getattr(response, "status_code", None)
    wait = error_backoff_seconds(
        consecutive_errors(source), retry_after_from_exception(exc, now)
    )
    run = FetchRun(
        source_id=source.id,
        checked_at=now,
        target_url=target_url,
        http_status=http_status,
        latency_ms=latency_ms,
        outcome="error",
        next_due_at=now + timedelta(seconds=wait),
        error_message=f"{type(exc).__name__}: {exc}"[:2000],
        vantage=vantage_label(),
    )
    db.session.add(run)
    db.session.commit()
    return run


def store_evidence(
    run: FetchRun,
    label: str,
    data: bytes,
    *,
    content_type: str = "application/octet-stream",
    meta: dict[str, Any] | None = None,
    captured_at: datetime | None = None,
) -> EvidenceItem:
    """Attach the bytes exactly as received to a flushed check, deduplicated by SHA-256."""
    if run.id is None:
        db.session.flush()
    digest = hashlib.sha256(data).hexdigest()
    blob = EvidenceBlob.query.filter_by(sha256=digest).first()
    if blob is None:
        blob = EvidenceBlob(
            sha256=digest,
            size_bytes=len(data),
            data_zlib=zlib.compress(data, 6),
            created_at=captured_at or run.checked_at,
        )
        db.session.add(blob)
        db.session.flush()
    item = EvidenceItem(
        fetch_run_id=run.id,
        source_id=run.source_id,
        blob_id=blob.id,
        label=label[:64],
        content_type=content_type[:96],
        captured_at=captured_at or run.checked_at,
        meta=meta,
    )
    db.session.add(item)
    return item


def approved_url(
    value: str | httpx.URL,
    approved_hosts: Iterable[str],
    *,
    what: str = "Collector URL",
) -> httpx.URL:
    """Accept only HTTPS on port 443 to a host the source registry approved."""
    url = httpx.URL(value)
    if (
        url.scheme != "https"
        or url.host not in set(approved_hosts)
        or url.userinfo
        or url.port not in (None, 443)
        or url.fragment
        or len(str(url)) > 2048
    ):
        raise ValueError(f"{what} is outside the source's approved HTTPS endpoints")
    return url


def read_body(response: httpx.Response, max_bytes: int, deadline: Deadline | None = None) -> bytes:
    """Read a streamed response body, enforcing a size cap and the check deadline."""
    body = bytearray()
    # No chunk_size: yield per network read so a slow drip meets the deadline promptly.
    for chunk in response.iter_bytes():
        if len(body) + len(chunk) > max_bytes:
            raise ValueError("Response exceeds the document size limit")
        body.extend(chunk)
        if deadline is not None:
            deadline.check()
    return bytes(body)


def fetch_bytes(
    client: httpx.Client,
    url: str | httpx.URL,
    approved_hosts: Iterable[str],
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    content: bytes | None = None,
    max_bytes: int = 4 * 1024 * 1024,
    deadline: Deadline | None = None,
) -> tuple[httpx.Response, bytes]:
    """Fetch a document, following redirects only to approved HTTPS hosts.

    Returns the final response (possibly 304, with an empty body) and the body bytes
    exactly as decoded from the wire. Raises ``httpx.HTTPStatusError`` on 4xx/5xx.
    """
    hosts = set(approved_hosts)
    current = approved_url(url, hosts)
    for _ in range(MAX_REDIRECTS + 1):
        if deadline is not None:
            deadline.check()
        with client.stream(
            method, current, headers=headers, content=content, follow_redirects=False
        ) as response:
            if response.has_redirect_location:
                current = approved_url(current.join(response.headers["Location"]), hosts)
                continue
            if response.status_code == 304:
                return response, b""
            response.raise_for_status()
            return response, read_body(response, max_bytes, deadline)
    raise ValueError("Response exceeded the redirect limit")


def url_host(url: str) -> str:
    return httpx.URL(url).host
