"""Collector orchestration, Gatus dead-man's-switch heartbeat, and Flask CLI."""

import time
from datetime import datetime
from pathlib import Path
from typing import Any

import click
import httpx
from flask import current_app

from apps import db
from apps.collector.anchors import (
    create_daily_anchor,
    ensure_daily_anchor,
    retry_pending_witnesses,
)
from apps.collector.detectors import detect_cross_operator_corroboration
from apps.collector.dnssec import collect_dnssec_source
from apps.collector.oidc import collect_oidc_source
from apps.collector.ssh_kex import collect_ssh_kex_source
from apps.collector.tls_probe import collect_tls_probe_source
from apps.collector.webpki import collect_webpki_source
from apps.models import CollectorRequest, FetchRun, Source, utcnow
from apps.storage_stats import storage_stats, summary_line

MAX_CONSECUTIVE_LOOP_FAILURES = 5


def send_gatus_heartbeat(success: bool, error: str = "") -> None:
    url = current_app.config.get("GATUS_HEARTBEAT_URL", "")
    token = current_app.config.get("GATUS_HEARTBEAT_TOKEN", "")
    if not url:
        return
    params = {"success": "true" if success else "false"}
    if error:
        params["error"] = error[:200]
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        httpx.post(url, params=params, headers=headers, timeout=10.0)
    except Exception as exc:  # noqa: BLE001
        current_app.logger.warning("Gatus heartbeat failed: %s", exc)


def _collect_one(source: Source, force: bool, now: datetime | None, transports: dict[str, Any]):
    client = transports.get("client")
    if source.kind == "oidc_jwks":
        return collect_oidc_source(source, client=client, force=force, now=now)
    if source.kind == "ssh_kex":
        return collect_ssh_kex_source(
            source, force=force, now=now, connect_fn=transports.get("connect_fn")
        )
    if source.kind == "tls_probe":
        return collect_tls_probe_source(
            source,
            force=force,
            now=now,
            connect_fn=transports.get("tls_connect_fn"),
            openssl_fn=transports.get("openssl_fn"),
        )
    if source.kind == "dnssec_doh":
        return collect_dnssec_source(source, client=client, force=force, now=now)
    if source.kind in ("webpki_json", "webpki_csv"):
        return collect_webpki_source(source, client=client, force=force, now=now)
    return None


def collect_sources(
    *,
    source_slug: str | None = None,
    force: bool = False,
    now: datetime | None = None,
    **transports: Any,
) -> list[FetchRun]:
    """Run one pass. ``transports`` carries injected test doubles (client, connect_fn, ...)."""
    query = Source.query.filter_by(enabled=True)
    if source_slug:
        query = query.filter_by(slug=source_slug)
    source_ids = [row.id for row in query.order_by(Source.id.asc()).all()]

    runs: list[FetchRun] = []
    errors: list[str] = []

    for source_id in source_ids:
        source = db.session.get(Source, source_id)
        try:
            run = _collect_one(source, force, now, transports)
        except Exception as exc:  # noqa: BLE001 — one source must never stop the pass
            db.session.rollback()
            current_app.logger.exception("Collector crashed outside its own handler")
            errors.append(f"source #{source_id}: {type(exc).__name__}")
            continue
        if run is not None:
            runs.append(run)
            if run.outcome == "error":
                errors.append(f"{source.slug}: {run.error_message}")

    if runs:
        detect_cross_operator_corroboration(now=now)
    try:
        anchored = ensure_daily_anchor(now=now, client=transports.get("client"))
        if anchored is not None:
            # One line a day is enough to see evidence storage growing.
            current_app.logger.info(summary_line(storage_stats()))
        if current_app.config.get("AUTO_ANCHOR", True):
            retry_pending_witnesses(now=now, client=transports.get("client"))
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        current_app.logger.warning("Daily PIT anchor skipped: %s", exc)
    if runs:
        send_gatus_heartbeat(success=not errors, error="; ".join(errors))
    return runs


def serve_collector_requests() -> int:
    """Run the forced passes reviewers asked for from the editorial console."""
    pending = (
        CollectorRequest.query.filter(CollectorRequest.handled_at.is_(None))
        .order_by(CollectorRequest.id.asc())
        .limit(5)
        .all()
    )
    for request_id in [req.id for req in pending]:
        req = db.session.get(CollectorRequest, request_id)
        runs = collect_sources(source_slug=req.source_slug, force=True)
        failed = sum(1 for run in runs if run.outcome == "error")
        req = db.session.get(CollectorRequest, request_id)
        req.handled_at = utcnow()
        req.result = f"{len(runs)} check(s), {failed} error(s)"
        db.session.commit()
    return len(pending)


def touch_heartbeat() -> None:
    """Record loop liveness for the container healthcheck."""
    path = current_app.config.get("COLLECTOR_HEARTBEAT_FILE", "/tmp/collector-heartbeat")
    try:
        Path(path).touch()
    except OSError as exc:
        current_app.logger.warning("Could not write collector heartbeat: %s", exc)


def run_loop_pass(app) -> None:
    """One wake of the collector loop on a clean database session."""
    try:
        serve_collector_requests()
        runs = collect_sources(force=False)
        for run in runs:
            app.logger.info(
                "Collected %s: outcome=%s status=%s latency=%sms snapshot=%s",
                run.source.slug,
                run.outcome,
                run.http_status,
                run.latency_ms,
                run.snapshot_id,
            )
    finally:
        # A failed statement leaves the scoped session unusable until it is rolled
        # back; discarding it every pass also returns the connection to the pool.
        db.session.rollback()
        db.session.remove()


def register_cli(app):
    @app.cli.command("collect")
    @click.option("--source", "source_slug", default=None, help="Collect only one source slug.")
    @click.option("--force", is_flag=True, help="Ignore Cache-Control / next_due_at.")
    def collect_command(source_slug: str | None, force: bool):
        """Run a single collection pass across due sources."""
        runs = collect_sources(source_slug=source_slug, force=force)
        if not runs:
            click.echo("No sources due (use --force to check immediately).")
            return
        for run in runs:
            click.echo(
                f"[{run.outcome}] {run.source.slug} HTTP {run.http_status or '-'} "
                f"({run.latency_ms}ms) -> snapshot={run.snapshot_id}"
            )

    @app.cli.command("anchor")
    def anchor_command():
        """Create or display today's point-in-time evidence anchor."""
        anchor = create_daily_anchor()
        if anchor is None:
            click.echo("No snapshots available to anchor yet.")
            return
        click.echo(
            f"Anchored {anchor.anchor_date}: snapshots={anchor.snapshot_count} "
            f"merkle={anchor.merkle_root[:16]}... commitment={anchor.commitment_sha256[:16]}... "
            f"drand={anchor.drand_round or 'none'} tsa={anchor.tsa_status} ots={anchor.ots_status}"
        )

    @app.cli.command("collector-loop")
    def collector_loop_command():
        """Run the scheduled collector loop continuously (for the collector container)."""
        sleep_s = max(15, int(app.config.get("COLLECT_LOOP_SLEEP_SECONDS", 60)))
        app.logger.info("Collector loop starting (poll wake interval=%ss)", sleep_s)
        failures = 0
        while True:
            try:
                run_loop_pass(app)
                failures = 0
                touch_heartbeat()
            except Exception as exc:  # noqa: BLE001
                failures += 1
                app.logger.exception("Collector loop error (%d in a row): %s", failures, exc)
                if failures >= MAX_CONSECUTIVE_LOOP_FAILURES:
                    # Exit so the container restart policy gives us a fresh process.
                    raise SystemExit(1) from exc
            time.sleep(sleep_s)
