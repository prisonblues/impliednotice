"""Change timeline: confirmed change checks, published events and blind spots per source.

Rows are grouped by independent operator cluster so that the same kind of change at
unrelated operators, close together in time, is visible as such.
"""

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, extract, func, or_

from apps import db
from apps.models import Event, FetchRun, Source
from apps.public.signals import SIGNIFICANCE_TO_LEVEL, get_source_dependency_tags

WINDOW_DAYS = 90
CORROBORATION_HOURS = 72
DEFAULT_RANGE = "14d"
RANGES = (
    {"key": "72h", "label": "72h", "hours": 72},
    {"key": "14d", "label": "14d", "hours": 14 * 24},
    {"key": "90d", "label": "90d", "hours": WINDOW_DAYS * 24},
)
MAX_CHANGE_MARKS = 5000
# A gap is a wait between successful checks longer than this many scheduled intervals.
GAP_FACTOR = 2
# Successful checks this far before the window show whether it opens inside a gap.
GAP_LOOKBACK = timedelta(days=2)
_EPOCH = datetime(1970, 1, 1)
_SIGNAL_TAGS = [tag for tag, code in SIGNIFICANCE_TO_LEVEL.items() if code != "0"]


def _ms(at: datetime) -> int:
    return int((at - _EPOCH).total_seconds() * 1000)


def _cluster_sources(sources: list[Source]) -> dict[int, int]:
    """Map each source id to its cluster: sources sharing operator_org or infra_cluster."""
    parent = {source.id: source.id for source in sources}

    def find(node: int) -> int:
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    owners: dict[tuple[str, str], int] = {}
    for source in sources:
        for tag in get_source_dependency_tags(source.slug).items():
            parent[find(source.id)] = find(owners.setdefault(tag, source.id))
    return {source.id: find(source.id) for source in sources}


def _change_marks(source_ids: list[int], start: datetime, now: datetime) -> dict[int, list]:
    rows = (
        db.session.query(FetchRun.id, FetchRun.source_id, FetchRun.checked_at)
        .filter(
            FetchRun.source_id.in_(source_ids),
            FetchRun.outcome == "ok_changed",
            FetchRun.checked_at.between(start, now),
        )
        .order_by(FetchRun.checked_at.desc(), FetchRun.id.desc())
        .limit(MAX_CHANGE_MARKS)
    )
    marks = defaultdict(list)
    for check_id, source_id, checked_at in rows:
        marks[source_id].append({"check_id": check_id, "time_ms": _ms(checked_at)})
    for items in marks.values():
        items.reverse()
    return marks


def _published_events(source_ids: list[int], start: datetime, now: datetime) -> list:
    """Published level 1 and 2 events only. Drafts never reach this payload."""
    return (
        db.session.query(
            Event.slug,
            Event.source_id,
            Event.feed,
            Event.significance,
            Event.title,
            Event.observed_at,
            Event.fetch_run_id,
            Event.diff_data,
        )
        .filter(
            Event.status == "published",
            Event.source_id.in_(source_ids),
            Event.significance.in_(_SIGNAL_TAGS),
            Event.observed_at.between(start, now),
        )
        .order_by(Event.observed_at, Event.id)
        .all()
    )


def _event_mark(event) -> dict[str, Any]:
    diff = event.diff_data if isinstance(event.diff_data, dict) else {}
    return {
        "slug": event.slug,
        "title": event.title,
        "level": int(SIGNIFICANCE_TO_LEVEL[event.significance]),
        "announced": diff.get("announced") is True,
        "time_ms": _ms(event.observed_at),
        "check_id": event.fetch_run_id,
    }


def _corroboration_windows(events: list, cluster_of: dict[int, int]) -> list[dict[str, Any]]:
    """72-hour windows holding unannounced published events of one feed from 2+ clusters."""
    span = timedelta(hours=CORROBORATION_HOURS)
    by_feed = defaultdict(list)
    for event in events:
        # Announced migrations are expected, so they cannot corroborate each other.
        if (event.diff_data or {}).get("announced") is not True:
            by_feed[event.feed].append(event)
    windows = []
    for feed, items in sorted(by_feed.items()):
        index = 0
        while index < len(items):
            opened = items[index].observed_at
            members = [event for event in items[index:] if event.observed_at <= opened + span]
            clusters = {cluster_of[event.source_id] for event in members}
            if len(clusters) < 2:
                index += 1
                continue
            windows.append(
                {
                    "feed": feed,
                    "start_ms": _ms(opened),
                    "end_ms": _ms(opened + span),
                    "cluster_count": len(clusters),
                    "event_slugs": [event.slug for event in members],
                }
            )
            index += len(members)
    return windows


def _late_checks(source_ids: list[int], start: datetime, now: datetime):
    """Successful checks that ended a gap, or that are the first one in the lookback."""
    order = {
        "partition_by": FetchRun.source_id,
        "order_by": (FetchRun.checked_at, FetchRun.id),
    }
    ok = (
        db.session.query(
            FetchRun.id.label("id"),
            FetchRun.source_id.label("source_id"),
            FetchRun.checked_at.label("checked_at"),
            func.lag(FetchRun.checked_at, type_=db.DateTime).over(**order).label("prev_at"),
            func.lag(FetchRun.next_due_at, type_=db.DateTime).over(**order).label("prev_due"),
        )
        .filter(
            FetchRun.source_id.in_(source_ids),
            FetchRun.outcome != "error",
            FetchRun.checked_at.between(start - GAP_LOOKBACK, now),
        )
        .subquery()
    )
    waited = extract("epoch", ok.c.checked_at) - extract("epoch", ok.c.prev_at)
    scheduled = extract("epoch", ok.c.prev_due) - extract("epoch", ok.c.prev_at)
    late = and_(
        waited > GAP_FACTOR * Source.min_interval_seconds,
        or_(ok.c.prev_due.is_(None), waited > GAP_FACTOR * scheduled),
    )
    return (
        db.session.query(ok.c.id, ok.c.source_id, ok.c.checked_at, ok.c.prev_at)
        .join(Source, Source.id == ok.c.source_id)
        .filter(or_(ok.c.prev_at.is_(None), late))
        .order_by(ok.c.source_id, ok.c.checked_at, ok.c.id)
    )


def _open_gap(summary: dict, now: datetime) -> datetime | None:
    """Start of a gap still running now, judged against the last successful check."""
    latest = summary["latest_ok"]
    if latest is None:
        return None
    interval = timedelta(seconds=summary["source"].min_interval_seconds)
    if latest.next_due_at:
        interval = max(interval, latest.next_due_at - latest.checked_at)
    return latest.checked_at if now - latest.checked_at > GAP_FACTOR * interval else None


def _gap_bands(summaries: list[dict], start: datetime, now: datetime) -> dict[int, list]:
    by_id = {summary["source"].id: summary for summary in summaries}
    spans = defaultdict(list)
    lookback = start - GAP_LOOKBACK
    for check_id, source_id, checked_at, prev_at in _late_checks(list(by_id), start, now):
        summary = by_id[source_id]
        if prev_at is None:
            minimum = timedelta(seconds=GAP_FACTOR * summary["source"].min_interval_seconds)
            if summary["first_ok"].id == check_id or checked_at - lookback <= minimum:
                continue
            prev_at = lookback
        spans[source_id].append((prev_at, checked_at))
    for source_id, summary in by_id.items():
        opened = _open_gap(summary, now)
        if opened is not None:
            spans[source_id].append((opened, now))
    return {
        source_id: [
            {"start_ms": _ms(max(begin, start)), "end_ms": _ms(end)}
            for begin, end in items
            if end > start
        ]
        for source_id, items in spans.items()
    }


def _timeline_clusters(
    summaries: list[dict], cluster_of: dict[int, int], marks: dict[str, dict], feeds: list[str]
) -> list[dict[str, Any]]:
    grouped = defaultdict(list)
    for summary in summaries:
        grouped[cluster_of[summary["source"].id]].append(summary)
    clusters = []
    for members in grouped.values():
        members.sort(
            key=lambda item: (feeds.index(item["source"].feed), item["source"].name.lower())
        )
        operators = sorted({item["source"].operator for item in members}, key=str.lower)
        rows = []
        for item in members:
            source, first_ok = item["source"], item["first_ok"]
            rows.append(
                {
                    "slug": source.slug,
                    "name": source.name,
                    "feed": source.feed,
                    "tracking_since_ms": _ms(first_ok.checked_at) if first_ok else None,
                    "changes": marks["changes"].get(source.id, []),
                    "events": marks["events"].get(source.id, []),
                    "gaps": marks["gaps"].get(source.id, []),
                }
            )
        clusters.append({"operator": " / ".join(operators), "rows": rows})
    clusters.sort(key=lambda cluster: cluster["operator"].lower())
    return clusters


def build_change_timeline(
    summaries: list[dict], now: datetime, feed_labels: dict[str, str]
) -> dict[str, Any]:
    """Explicit allow-list payload from a fixed number of queries for any number of sources."""
    start = now - timedelta(days=WINDOW_DAYS)
    sources = [summary["source"] for summary in summaries]
    source_ids = [source.id for source in sources]
    cluster_of = _cluster_sources(sources)
    events = _published_events(source_ids, start, now) if source_ids else []
    event_marks = defaultdict(list)
    for event in events:
        event_marks[event.source_id].append(_event_mark(event))
    marks = {
        "changes": _change_marks(source_ids, start, now) if source_ids else {},
        "events": event_marks,
        "gaps": _gap_bands(summaries, start, now) if source_ids else {},
    }
    feeds = list(feed_labels) + sorted({source.feed for source in sources} - set(feed_labels))
    tracked = [item["first_ok"].checked_at for item in summaries if item["first_ok"]]
    return {
        "window_days": WINDOW_DAYS,
        "start_ms": _ms(start),
        "end_ms": _ms(now),
        "ranges": list(RANGES),
        "default_range": DEFAULT_RANGE,
        "corroboration_hours": CORROBORATION_HOURS,
        "gap_factor": GAP_FACTOR,
        "history_days": (now - min(tracked)).days if tracked else None,
        "feeds": [{"key": key, "label": feed_labels.get(key, key)} for key in feeds],
        "clusters": _timeline_clusters(summaries, cluster_of, marks, feeds),
        "corroboration_windows": _corroboration_windows(events, cluster_of),
        "totals": {
            "sources": len(sources),
            "clusters": len(set(cluster_of.values())),
            "changes": sum(len(items) for items in marks["changes"].values()),
            "events": len(events),
        },
    }
