"""Flask application factory for the public observatory and editorial console."""

import logging
import os
import re
from datetime import datetime
from importlib import import_module
from urllib.parse import urlsplit

from flask import Flask, current_app, has_request_context, jsonify, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import inspect, text
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.wrappers import Response

from apps.config import Config

db = SQLAlchemy()
csrf = CSRFProtect()
migrate = Migrate()
# Default limits and storage come from RATELIMIT_DEFAULT / RATELIMIT_STORAGE_URI.
# A shared store that goes away must not take the site down: each worker counts in
# memory until the store answers again, and any other limiter error is logged, not raised.
limiter = Limiter(
    key_func=get_remote_address,
    in_memory_fallback_enabled=True,
    swallow_errors=True,
)


def expensive_limit(view):
    """Tighter per-route limit for endpoints that compute or render heavily."""
    return limiter.limit(lambda: current_app.config["RATELIMIT_EXPENSIVE"])(view)


def download_limit(view):
    """Per-route limit for evidence and snapshot downloads."""
    return limiter.limit(lambda: current_app.config["RATELIMIT_DOWNLOADS"])(view)


BLUEPRINT_MODULES = ("public", "review")
ECHARTS_CDN_ORIGIN = "https://cdn.jsdelivr.net"
PERMISSIONS_POLICY = (
    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), "
    "microphone=(), payment=(), usb=()"
)
# Exception class name -> public wording. Raw exception text never reaches a public page.
CHECK_ERROR_LABELS: dict[str, str] = {
    "ConnectError": "Connection failed",
    "ConnectionError": "Connection failed",
    "ConnectionRefusedError": "Connection refused",
    "ConnectionResetError": "Connection reset",
    "ConnectionAbortedError": "Connection reset",
    "BrokenPipeError": "Connection reset",
    "RemoteProtocolError": "Connection closed unexpectedly",
    "ReadError": "Connection closed unexpectedly",
    "WriteError": "Connection closed unexpectedly",
    "EOFError": "Connection closed unexpectedly",
    "gaierror": "Name resolution failed",
    "NXDOMAIN": "Name resolution failed",
    "NoAnswer": "Name resolution failed",
    "NoNameservers": "Name resolution failed",
    "OSError": "Network error",
    "NetworkError": "Network error",
    "ConnectTimeout": "Connection timed out",
    "ReadTimeout": "Response timed out",
    "WriteTimeout": "Response timed out",
    "PoolTimeout": "Check timed out",
    "TimeoutError": "Check timed out",
    "TimeoutException": "Check timed out",
    "Timeout": "Check timed out",
    "LifetimeTimeout": "Check timed out",
    "timeout": "Check timed out",
    "DeadlineExceeded": "Check exceeded its time budget",
    "HTTPStatusError": "Upstream HTTP error",
    "TooManyRedirects": "Upstream redirect not followed",
    "UnsupportedProtocol": "Upstream redirect not followed",
    "SSLCertVerificationError": "TLS certificate verification failed",
    "CertificateError": "TLS certificate verification failed",
    "SSLError": "TLS handshake failed",
    "SSLEOFError": "TLS handshake failed",
    "SSLZeroReturnError": "TLS handshake failed",
    "JSONDecodeError": "Invalid JSON response",
    "DecodingError": "Unexpected response data",
    "UnicodeDecodeError": "Unexpected response data",
    "ValueError": "Unexpected response data",
    "KeyError": "Unexpected response data",
    "IndexError": "Unexpected response data",
    "TypeError": "Unexpected response data",
}
_MD_SPECIALS = re.compile(r"([\\`|\[\]<>])")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f  ]+")


def public_check_error(message: str | None) -> str:
    """Describe collection failures without disclosing internal exception details."""
    kind = (message or "").partition(":")[0].strip().rpartition(".")[2]
    return CHECK_ERROR_LABELS.get(kind, "Collection failed")


def markdown_inline(value: object, limit: int = 96) -> str:
    """Neutralise an upstream-controlled value for a Markdown line or table cell."""
    cleaned = _CONTROL_CHARS.sub(" ", str(value)).strip()
    if len(cleaned) > limit:
        cleaned = f"{cleaned[: limit - 1]}…"
    return _MD_SPECIALS.sub(r"\\\1", cleaned)


def register_extensions(app: Flask):
    db.init_app(app)
    csrf.init_app(app)
    migrate.init_app(app, db)
    limiter.init_app(app)


def register_blueprints(app: Flask):
    for name in BLUEPRINT_MODULES:
        module = import_module(f"apps.{name}.routes")
        app.register_blueprint(module.blueprint)

    from apps.public import machine, og_cards

    app.register_blueprint(machine.blueprint)
    app.register_blueprint(og_cards.blueprint)


def configure_logging(app: Flask):
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
    app.logger.handlers = [handler]
    app.logger.setLevel(app.config.get("LOG_LEVEL", logging.INFO))


def _apply_migrations(app: Flask):
    """Bring the schema to the current Alembic head; a failure aborts the boot."""
    from flask_migrate import upgrade

    migrations_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "migrations")
    is_postgres = db.engine.dialect.name == "postgresql"
    with db.engine.connect() as lock_conn:
        if is_postgres:
            lock_conn.execute(text("SELECT pg_advisory_lock(70421)"))
        try:
            tables = set(inspect(db.engine).get_table_names())
            if "sources" in tables and "alembic_version" not in tables:
                # Guessing a revision for an unversioned schema could skip or repeat
                # changes, so an operator has to bring it under version control first.
                raise RuntimeError(
                    "The database has application tables but no alembic_version table. "
                    "Upgrade it and record its revision before starting the app."
                )
            upgrade(directory=migrations_dir)
        finally:
            if is_postgres:
                lock_conn.execute(text("SELECT pg_advisory_unlock(70421)"))
                lock_conn.commit()
    app.logger.info("Database migrations applied")


def configure_database(app: Flask):
    @app.teardown_request
    def shutdown_session(exception=None):
        db.session.remove()

    if app.config.get("TESTING"):
        return

    with app.app_context():
        if app.config.get("AUTO_MIGRATE", True):
            _apply_migrations(app)

        if app.config.get("SEED_ON_BOOT", False):
            from apps.models.seed import seed_sources

            try:
                added = seed_sources()
                if added:
                    app.logger.info("Seeded %d initial source(s)", added)
            except Exception as exc:  # noqa: BLE001
                app.logger.warning("Seed on boot skipped: %s", exc)


def import_models():
    import_module("apps.models")


def register_cli(app: Flask):
    from apps.collector.runner import register_cli as register_collector_cli
    from apps.models.seed import register_cli as register_seed_cli
    from apps.storage_stats import register_cli as register_storage_cli

    register_seed_cli(app)
    register_collector_cli(app)
    register_storage_cli(app)


def register_health(app: Flask):
    @app.get("/health")
    @limiter.exempt
    def health():
        from apps.models import FetchRun, Source, utcnow

        try:
            db.session.execute(text("SELECT 1"))
            latest = FetchRun.query.order_by(FetchRun.checked_at.desc()).first()
            stale_after = int(app.config.get("HEALTH_COLLECTOR_STALE_SECONDS", 3600))
            age = (utcnow() - latest.checked_at).total_seconds() if latest else None
            stale = age is None or age > stale_after
            # Liveness stays 200 so a stalled collector does not take the site down;
            # monitors that should alert on staleness pass ?strict=1.
            code = 503 if stale and request.args.get("strict") == "1" else 200
            return (
                jsonify(
                    status="degraded" if stale else "ok",
                    collector_stale=stale,
                    brand=app.config["BRAND_NAME"],
                    sources=Source.query.filter_by(enabled=True).count(),
                    last_check_utc=(
                        latest.checked_at.strftime("%Y-%m-%dT%H:%M:%SZ") if latest else None
                    ),
                ),
                code,
            )
        except Exception:  # noqa: BLE001
            app.logger.exception("Health check failed")
            return jsonify(status="error"), 503


def register_filters(app: Flask):
    app.add_template_filter(public_check_error, "check_error")
    app.add_template_filter(markdown_inline, "md_inline")

    @app.template_filter("utc")
    def format_utc(dt: datetime | None) -> str:
        if dt is None:
            return "—"
        return dt.strftime("%Y-%m-%d %H:%M UTC")

    @app.template_filter("utc_sec")
    def format_utc_sec(dt: datetime | None) -> str:
        if dt is None:
            return "—"
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")

    @app.template_filter("ago")
    def format_ago(dt: datetime | None) -> str:
        if dt is None:
            return "never"
        from apps.models import utcnow

        delta = utcnow() - dt
        secs = int(delta.total_seconds())
        if secs < 0:
            return "just now"
        if secs < 60:
            return f"{secs}s ago"
        mins = secs // 60
        if mins < 60:
            return f"{mins}m ago"
        hours = mins // 60
        if hours < 48:
            return f"{hours}h ago"
        days = hours // 24
        return f"{days}d ago"


def _default_og_for_request(brand_name: str) -> tuple[str, str]:
    from apps.public.seo import og_image_url

    if not has_request_context():
        return og_image_url("brand"), f"{brand_name} | Public Cryptographic Canary"

    endpoint = request.endpoint or ""
    view_args = request.view_args or {}

    if endpoint == "public.methodology":
        return og_image_url("methodology"), f"Methodology & Coverage Boundaries | {brand_name}"
    if endpoint == "public.authenticity":
        return og_image_url("methodology"), f"Authenticity & Point-in-Time Proofs | {brand_name}"
    if endpoint == "public.glossary":
        return og_image_url("methodology"), f"Cryptographic Glossary | {brand_name}"
    if endpoint == "public.source_detail" and view_args.get("slug"):
        slug = view_args["slug"]
        return og_image_url("source", slug=slug), f"{slug} | {brand_name}"
    if endpoint == "public.event_detail" and view_args.get("slug"):
        slug = view_args["slug"]
        return og_image_url("event", slug=slug), f"{brand_name} Event Card"
    return og_image_url("brand"), f"{brand_name} | Public Cryptographic Canary"


def register_context(app: Flask):
    @app.context_processor
    def inject_site():
        from apps.public.agent_discovery import page_discovery_links
        from apps.public.jsonld import build_page_graph
        from apps.public.seo import canonical_url, og_image_url

        brand_name = app.config["BRAND_NAME"]
        default_og_image, default_og_image_alt = _default_og_for_request(brand_name)
        return {
            "brand_name": brand_name,
            "site_domain": app.config["SITE_DOMAIN"],
            "base_url": app.config["BASE_URL"],
            "digest_name": app.config["DIGEST_NAME"],
            "repo_url": app.config["REPO_URL"],
            "author_name": app.config["AUTHOR_NAME"],
            "author_url": app.config["AUTHOR_URL"],
            "twitter_site": app.config.get("TWITTER_SITE", ""),
            "contact_email": app.config.get("CONTACT_EMAIL", ""),
            "review_target_days": app.config.get("REVIEW_TARGET_DAYS", 0),
            "git_sha": app.config["GIT_SHA"],
            "is_debug": app.debug,
            "canonical_url": canonical_url(),
            "og_image_url": og_image_url,
            "default_og_image": default_og_image,
            "default_og_image_alt": default_og_image_alt,
            "agent_discovery_links": page_discovery_links(),
            "jsonld_graph": build_page_graph(),
        }


def _require_real_secret_key(app: Flask):
    if app.config.get("TESTING") or app.config.get("DEBUG"):
        return
    key = app.config.get("SECRET_KEY")
    if key and key.strip() and key.strip() != Config.PLACEHOLDER_SECRET_KEY:
        return
    raise RuntimeError(
        "Set SECRET_KEY to a securely generated value in the deployment environment."
    )


def _require_review_auth_config(app: Flask):
    """Production must be able to authenticate /review, so an empty edge secret is fatal."""
    if app.config.get("TESTING") or app.config.get("DEBUG"):
        return
    if not (app.config.get("EDGE_AUTH_SECRET") or "").strip():
        raise RuntimeError(
            "Set EDGE_AUTH_SECRET to the proof shared with the editorial reverse proxy."
        )
    if not app.config.get("REVIEW_ALLOWED_USERS"):
        app.logger.warning(
            "REVIEW_ALLOWED_USERS is empty: /review accepts any Remote-User that arrives "
            "with a valid edge proof."
        )


def _origin(url: str) -> str:
    parts = urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return ""
    return f"{parts.scheme}://{parts.netloc}"


def content_security_policy(app: Flask) -> str:
    # A deployment may allow one extra origin, for example a first-party script host.
    extra = _origin(app.config.get("CSP_EXTRA_ORIGIN") or "")
    allowed = f" {extra}" if extra else ""
    return "; ".join(
        (
            "default-src 'self'",
            f"script-src 'self' {ECHARTS_CDN_ORIGIN}{allowed}",
            # Inline styles stay allowed: ECharts writes style attributes into its tooltip
            # markup, and the templates carry style attributes. Scripts get no such allowance.
            "style-src 'self' 'unsafe-inline'",
            f"img-src 'self' data:{allowed}",
            "font-src 'self'",
            f"connect-src 'self'{allowed}",
            "object-src 'none'",
            "base-uri 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
        )
    )


def apply_security_headers(app: Flask, response: Response, policy: str) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Content-Security-Policy", policy)
    response.headers.setdefault("Permissions-Policy", PERMISSIONS_POLICY)
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if not app.debug:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"


def create_app(config):
    app = Flask(__name__)
    app.config.from_object(config)
    _require_real_secret_key(app)

    configure_logging(app)
    _require_review_auth_config(app)
    register_extensions(app)
    import_models()
    register_cli(app)
    register_blueprints(app)
    register_health(app)
    register_filters(app)
    register_context(app)
    configure_database(app)
    policy = content_security_policy(app)

    @app.after_request
    def security_headers(response):
        from apps.public.agent_discovery import add_link_headers, page_discovery_links

        apply_security_headers(app, response, policy)
        if response.status_code == 200 and response.mimetype == "text/html":
            add_link_headers(response, page_discovery_links())
        return response

    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=app.config["PROXY_FIX_X_FOR"],
        x_proto=app.config["PROXY_FIX_X_PROTO"],
        x_host=app.config["PROXY_FIX_X_HOST"],
    )
    return app
