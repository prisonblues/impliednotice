"""Application configuration for Implied Notice (impliednotice.com)."""

import logging
import os

from dotenv import load_dotenv

load_dotenv(override=False)


def _env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _env_list(name: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in os.getenv(name, "").split(",") if item.strip())


class Config:
    basedir = os.path.abspath(os.path.dirname(__file__))

    # --- Identity ---
    BRAND_NAME = os.getenv("BRAND_NAME", "").strip() or "Implied Notice"
    SITE_DOMAIN = os.getenv("SITE_DOMAIN", "").strip() or "impliednotice.com"
    BASE_URL = (os.getenv("BASE_URL", "").strip() or f"https://{SITE_DOMAIN}").rstrip("/")
    DIGEST_NAME = BRAND_NAME
    # Set empty to hide repository links in navigation and structured metadata.
    REPO_URL = os.getenv("REPO_URL", "https://github.com/prisonblues/impliednotice").strip()
    AUTHOR_NAME = "Rich Folsom"
    AUTHOR_URL = "https://fo.ls"
    TWITTER_SITE = os.getenv("TWITTER_SITE", "")
    OG_IMAGE_CACHE_DIR = os.getenv("OG_IMAGE_CACHE_DIR", "/tmp/impliednotice-og")

    # --- Core Flask ---
    PLACEHOLDER_SECRET_KEY = "dev-only-not-a-real-secret"
    SECRET_KEY = os.getenv("SECRET_KEY", PLACEHOLDER_SECRET_KEY)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    WTF_CSRF_TIME_LIMIT = None

    # --- Database ---
    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL", "postgresql://impliednotice:secret@localhost:5438/impliednotice"
    )
    if SQLALCHEMY_DATABASE_URI.startswith("postgres://"):
        SQLALCHEMY_DATABASE_URI = SQLALCHEMY_DATABASE_URI.replace("postgres://", "postgresql://", 1)
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {"hide_parameters": True}
    AUTO_MIGRATE = _env_bool("AUTO_MIGRATE", True)
    SEED_ON_BOOT = _env_bool("SEED_ON_BOOT", True)

    # --- Editorial review auth (trusted reverse-proxy + edge proof header) ---
    # A private editorial reverse proxy forwards Remote-User plus X-Edge-Auth
    # matching EDGE_AUTH_SECRET. The public reverse proxy strips Remote-* /
    # X-Edge-Auth headers and blocks /review/*.
    EDGE_AUTH_SECRET = os.getenv("EDGE_AUTH_SECRET", "")
    # Remote-User values allowed into /review. Empty accepts any non-empty Remote-User
    # that arrives with a valid edge proof.
    REVIEW_ALLOWED_USERS = _env_list("REVIEW_ALLOWED_USERS")
    # Development only: with DEBUG on, let loopback requests into /review without the proxy.
    REVIEW_ALLOW_INSECURE_LOCAL = _env_bool("REVIEW_ALLOW_INSECURE_LOCAL", False)

    # --- Reverse proxies ---
    # Trusted hops in front of gunicorn. Production is HAProxy -> nginx -> gunicorn, so two
    # X-Forwarded-For entries are trusted. Set to the real hop count or rate limits key on
    # the wrong address.
    PROXY_FIX_X_FOR = int(os.getenv("PROXY_FIX_X_FOR", "2"))
    PROXY_FIX_X_PROTO = int(os.getenv("PROXY_FIX_X_PROTO", "1"))
    PROXY_FIX_X_HOST = int(os.getenv("PROXY_FIX_X_HOST", "1"))

    # --- Editorial ---
    CONTACT_EMAIL = os.getenv("CONTACT_EMAIL", "hello@impliednotice.com").strip()
    # Days within which candidates are meant to be reviewed; shown publicly when set.
    REVIEW_TARGET_DAYS = int(os.getenv("REVIEW_TARGET_DAYS", "0") or 0)

    # --- One extra origin allowed by the Content-Security-Policy (empty = none) ---
    CSP_EXTRA_ORIGIN = os.getenv("CSP_EXTRA_ORIGIN", "").strip()

    # --- Collector ---
    COLLECT_USER_AGENT = os.getenv(
        "COLLECT_USER_AGENT",
        "ImpliedNotice/0.1 (+https://impliednotice.com/methodology)",
    )
    COLLECT_TIMEOUT_SECONDS = float(os.getenv("COLLECT_TIMEOUT_SECONDS", "15"))
    COLLECT_LOOP_SLEEP_SECONDS = int(os.getenv("COLLECT_LOOP_SLEEP_SECONDS", "60"))
    COLLECT_CONFIRM_CHANGES = _env_bool("COLLECT_CONFIRM_CHANGES", True)
    # DNSSEC answers are validated to the pinned root anchors, so the resolvers are
    # untrusted transport; two are queried so that a withdrawal needs both to agree.
    COLLECT_DOH_ENDPOINT = os.getenv("COLLECT_DOH_ENDPOINT", "https://cloudflare-dns.com/dns-query")
    COLLECT_SECONDARY_DOH_ENDPOINT = os.getenv(
        "COLLECT_SECONDARY_DOH_ENDPOINT", "https://dns.google/dns-query"
    )
    # A JWKS key change is reported once this many consecutive checks agree.
    COLLECT_OIDC_CONFIRM_POLLS = int(os.getenv("COLLECT_OIDC_CONFIRM_POLLS", "2"))
    # Wall-clock budget for one check, and for the bulk CCADB download.
    COLLECT_DEADLINE_SECONDS = float(os.getenv("COLLECT_DEADLINE_SECONDS", "45"))
    COLLECT_BULK_DEADLINE_SECONDS = float(os.getenv("COLLECT_BULK_DEADLINE_SECONDS", "300"))
    # Name of this collector's network vantage point, recorded on every check.
    COLLECT_VANTAGE = os.getenv("COLLECT_VANTAGE", "primary")
    COLLECTOR_HEARTBEAT_FILE = os.getenv("COLLECTOR_HEARTBEAT_FILE", "/tmp/collector-heartbeat")
    HEALTH_COLLECTOR_STALE_SECONDS = int(os.getenv("HEALTH_COLLECTOR_STALE_SECONDS", "3600"))

    # --- Point-in-time evidence anchoring ---
    AUTO_ANCHOR = _env_bool("AUTO_ANCHOR", True)
    ANCHOR_DRAND_CHAIN_HASH = os.getenv(
        "ANCHOR_DRAND_CHAIN_HASH",
        "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
    )
    ANCHOR_DRAND_URL = os.getenv(
        "ANCHOR_DRAND_URL",
        "https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/latest",
    )
    # Public key of the drand chain above (quicknet), used to verify every pulse we bind.
    # The same value is served by api.drand.sh and drand.cloudflare.com under /<chain>/info.
    ANCHOR_DRAND_PUBLIC_KEY = os.getenv(
        "ANCHOR_DRAND_PUBLIC_KEY",
        "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c"
        "8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb"
        "5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a",
    )
    # RFC 3161 authorities, each asked for its own token. ANCHOR_TSA_URL (one URL) is the
    # older setting and still applies when ANCHOR_TSA_URLS is unset. Plain http is usual
    # for RFC 3161: the token is signed.
    ANCHOR_TSA_URLS = tuple(
        url.strip()
        for url in os.getenv(
            "ANCHOR_TSA_URLS",
            os.getenv("ANCHOR_TSA_URL", "https://freetsa.org/tsr,http://timestamp.digicert.com"),
        ).split(",")
        if url.strip()
    )
    ANCHOR_OTS_URLS = (
        "https://a.pool.opentimestamps.org/digest",
        "https://b.pool.opentimestamps.org/digest",
    )

    # --- Monitoring ---
    GATUS_HEARTBEAT_URL = os.getenv("GATUS_HEARTBEAT_URL", "")
    GATUS_HEARTBEAT_TOKEN = os.getenv("GATUS_HEARTBEAT_TOKEN", "")

    # --- Rate limiting ---
    # memory:// counts per gunicorn worker. A shared store (redis://host:6379/0, which
    # Valkey also speaks) makes the configured limits exact across workers.
    RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    # Short socket timeouts so an unreachable store costs a request about a second
    # before the limiter falls back to in-memory counting.
    RATELIMIT_STORAGE_OPTIONS = (
        {} if RATELIMIT_STORAGE_URI.startswith("memory://")
        else {"socket_connect_timeout": 1, "socket_timeout": 1}
    )
    RATELIMIT_DEFAULT = os.getenv("RATELIMIT_DEFAULT", "120 per minute")
    RATELIMIT_EXPENSIVE = os.getenv("RATELIMIT_EXPENSIVE", "20 per minute")
    RATELIMIT_DOWNLOADS = os.getenv("RATELIMIT_DOWNLOADS", "60 per minute")
    RATELIMIT_REVIEW = os.getenv("RATELIMIT_REVIEW", "60 per minute")
    RATELIMIT_HEADERS_ENABLED = True

    # --- In-process cache for the computed homepage, status, charts and llms-full payloads ---
    PAYLOAD_CACHE_SECONDS = float(os.getenv("PAYLOAD_CACHE_SECONDS", "45"))
    LOG_LEVEL = logging.INFO
    GIT_SHA = os.getenv("GIT_SHA", "")


class ProductionConfig(Config):
    DEBUG = False
    SESSION_COOKIE_SECURE = True
    PREFERRED_URL_SCHEME = "https"


class DebugConfig(Config):
    DEBUG = True
    SESSION_COOKIE_SECURE = False


class TestConfig(Config):
    TESTING = True
    DEBUG = True
    AUTO_MIGRATE = False
    SEED_ON_BOOT = False
    AUTO_ANCHOR = False
    COLLECT_CONFIRM_CHANGES = False
    WTF_CSRF_ENABLED = False
    RATELIMIT_ENABLED = False
    RATELIMIT_STORAGE_URI = "memory://"
    RATELIMIT_STORAGE_OPTIONS = {}
    PAYLOAD_CACHE_SECONDS = 0
    BRAND_NAME = "Implied Notice"
    SITE_DOMAIN = "impliednotice.com"
    BASE_URL = "https://impliednotice.com"
    DIGEST_NAME = BRAND_NAME
    REVIEW_ALLOWED_USERS = ()
    REVIEW_ALLOW_INSECURE_LOCAL = False
    CSP_EXTRA_ORIGIN = ""
    SQLALCHEMY_DATABASE_URI = os.getenv("TEST_DATABASE_URL", "sqlite://")
    EDGE_AUTH_SECRET = "test-edge-secret"
    REPO_URL = "https://github.com/prisonblues/impliednotice"
    GATUS_HEARTBEAT_URL = ""
    GATUS_HEARTBEAT_TOKEN = ""


config_dict = {
    "Production": ProductionConfig,
    "Debug": DebugConfig,
    "Test": TestConfig,
}
