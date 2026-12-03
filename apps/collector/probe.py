"""Protocol-neutral probe -> diff -> confirm -> record flow shared by TLS and SSH."""

from __future__ import annotations

import hashlib
import json
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from flask import current_app

from apps import db
from apps.collector.common import (
    Deadline,
    latest_successful_run,
    resolve_host,
    store_evidence,
    vantage_label,
)
from apps.models import Event, FetchRun, Snapshot, Source

REVERSAL_WINDOW_CHECKS = 2

# (label, bytes exactly as captured, content type, capture context)
Artefact = tuple[str, bytes, str, dict[str, Any]]


@dataclass
class Observation:
    """One probe: the canonical document that gets diffed plus the raw bytes behind it."""

    doc: dict[str, Any]
    evidence: list[Artefact] = field(default_factory=list)
    unmeasured: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ProbeBudget:
    """Per-operation socket timeout inside one wall-clock deadline for the whole check."""

    op_timeout: float
    deadline: Deadline

    def timeout(self) -> float:
        return self.deadline.timeout(self.op_timeout)


@dataclass(frozen=True)
class ChangePolicy:
    """Collector-specific pieces of the shared probe -> diff -> confirm -> record flow."""

    kind: str
    carry_forward: Callable[[Snapshot, dict[str, Any]], None]
    diff: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]]
    signature: Callable[[dict[str, Any]], dict[str, Any]]
    baseline: Callable[[dict[str, Any]], dict[str, Any]]
    snapshot: Callable[[Source, dict[str, Any], datetime], Snapshot]
    draft_event: Callable[..., Event]
    is_reverse: Callable[[dict[str, Any], dict[str, Any]], bool]


@dataclass
class Verdict:
    """What one check concluded. ``doc`` is None when the baseline snapshot stands."""

    outcome: str
    doc: dict[str, Any] | None
    summary: dict[str, Any] | None
    diff: dict[str, Any]
    observations: list[tuple[str, Observation]]
    divergent: bool = False


def connect_resolved(addr: tuple[str, int], budget: ProbeBudget) -> socket.socket:
    """TCP connect with name resolution and every attempt inside the check deadline."""
    host, port = addr
    last_error: OSError | None = None
    for *_, sockaddr in resolve_host(host, port, budget.deadline):
        try:
            return socket.create_connection(sockaddr[:2], timeout=budget.timeout())
        except OSError as exc:
            last_error = exc
    raise last_error or OSError(f"No addresses resolved for {host}")


def peer_address(sock: Any) -> str | None:
    try:
        return str(sock.getpeername()[0])
    except (AttributeError, OSError, TypeError, IndexError):
        return None


def canonical_json(doc: dict[str, Any]) -> str:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"))


def _partial_flags(observation: Observation) -> dict[str, Any]:
    if not observation.unmeasured:
        return {}
    return {"partial": True, "unmeasured": list(observation.unmeasured)}


def _flap_verdict(attempts: list[tuple[str, Observation, dict[str, Any]]]) -> Verdict:
    """Two probes disagreed: the baseline stands, and both observations stay on record."""
    summary = {
        "has_changes": False,
        "flap_suppressed": True,
        "observations": [
            {
                "probe": name,
                "document_sha256": hashlib.sha256(
                    canonical_json(observation.doc).encode("utf-8")
                ).hexdigest(),
                "diff": diff,
            }
            for name, observation, diff in attempts
        ],
    }
    observations = [(name, observation) for name, observation, _ in attempts]
    return Verdict("ok_unchanged", None, summary, summary, observations, divergent=True)


def _judge(
    prev_snap: Snapshot | None,
    first: Observation,
    probe: Callable[[], Observation],
    policy: ChangePolicy,
) -> Verdict:
    """Diff a probe against the baseline and confirm any change with a second probe.

    A change is confirmed only when the re-probe shows the same fields changed to the
    same values. Disagreeing probes are a suppressed flap; a re-probe that fails or
    cannot measure a changed field leaves the change explicitly unconfirmed.
    """
    if prev_snap is None:
        summary = {**policy.baseline(first.doc), **_partial_flags(first)}
        return Verdict("ok_baseline", first.doc, summary, summary, [("first", first)])

    prev_doc = prev_snap.parsed_json or {}
    policy.carry_forward(prev_snap, first.doc)
    diff = {**policy.diff(prev_doc, first.doc), **_partial_flags(first)}
    observations = [("first", first)]
    if diff["has_changes"] and current_app.config.get("COLLECT_CONFIRM_CHANGES", False):
        try:
            second = probe()
        except Exception as exc:  # noqa: BLE001 — a failed re-probe confirms nothing
            diff.update(unconfirmed=True, reprobe_error=f"{type(exc).__name__}: {exc}"[:500])
        else:
            policy.carry_forward(prev_snap, second.doc)
            second_diff = policy.diff(prev_doc, second.doc)
            observations.append(("reprobe", second))
            expected = policy.signature(diff)
            blind = sorted(set(expected) & set(second.unmeasured))
            if blind:
                diff.update(
                    unconfirmed=True,
                    reprobe_error=f"Re-probe could not measure {', '.join(blind)}",
                )
            elif policy.signature(second_diff) == expected:
                diff["confirmed_by_reprobe"] = True
            else:
                return _flap_verdict([("first", first, diff), ("reprobe", second, second_diff)])

    if diff["has_changes"]:
        return Verdict("ok_changed", first.doc, diff, diff, observations)
    return Verdict("ok_unchanged", first.doc, _partial_flags(first) or None, diff, observations)


def _store_observation(run: FetchRun, name: str, observation: Observation) -> None:
    for label, data, content_type, meta in observation.evidence:
        store_evidence(run, label, data, content_type=content_type, meta={**meta, "probe": name})


def link_reversal(
    source: Source,
    event: Event,
    run: FetchRun,
    is_reverse: Callable[[dict[str, Any], dict[str, Any]], bool],
) -> None:
    """Tie a change to the recent draft it exactly undoes.

    A rollback that flips back within two checks is typical of a mixed-edge rollout,
    so the pair is annotated rather than left as two independent shifts.
    """
    earlier = (
        Event.query.filter(
            Event.source_id == source.id,
            Event.status == "draft",
            Event.id != event.id,
            Event.fetch_run_id.isnot(None),
        )
        .order_by(Event.id.desc())
        .first()
    )
    if earlier is None or not is_reverse(earlier.diff_data or {}, event.diff_data or {}):
        return
    checks_since = FetchRun.query.filter(
        FetchRun.source_id == source.id,
        FetchRun.outcome != "error",
        FetchRun.id > earlier.fetch_run_id,
        FetchRun.id <= run.id,
    ).count()
    if checks_since > REVERSAL_WINDOW_CHECKS:
        return
    earlier.diff_data = {
        **(earlier.diff_data or {}),
        "reverted": True,
        "reverted_by_event_id": event.id,
    }
    event.diff_data = {**(event.diff_data or {}), "reverts_event_id": earlier.id}


def record_check(
    source: Source,
    now: datetime,
    probe: Callable[[], Observation],
    policy: ChangePolicy,
) -> FetchRun:
    """Shared probe -> diff -> confirm -> persist flow for the TLS and SSH collectors."""
    start = time.monotonic()
    first = probe()
    latency_ms = int((time.monotonic() - start) * 1000)

    prev_run = latest_successful_run(source)
    prev_snap = (
        db.session.get(Snapshot, prev_run.snapshot_id)
        if (prev_run and prev_run.snapshot_id)
        else None
    )
    verdict = _judge(prev_snap, first, probe, policy)
    snapshot = prev_snap if verdict.doc is None else policy.snapshot(source, verdict.doc, now)

    run = FetchRun(
        source_id=source.id,
        checked_at=now,
        target_url=source.discovery_url or "",
        http_status=None,
        latency_ms=latency_ms,
        outcome=verdict.outcome,
        next_due_at=now + timedelta(seconds=source.min_interval_seconds),
        snapshot_id=snapshot.id,
        diff_summary=verdict.summary,
        vantage=vantage_label(),
    )
    db.session.add(run)
    db.session.flush()

    for name, observation in verdict.observations:
        _store_observation(run, name, observation)
        if verdict.divergent:
            store_evidence(
                run,
                f"{policy.kind}.observation.json",
                canonical_json(observation.doc).encode("utf-8"),
                content_type="application/json",
                meta={"probe": name, "derived": True},
            )

    if verdict.outcome == "ok_changed":
        event = policy.draft_event(source, run, prev_snap, snapshot, verdict.diff, now)
        db.session.flush()
        link_reversal(source, event, run, policy.is_reverse)
    return run
