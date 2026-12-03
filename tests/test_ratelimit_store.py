"""The shared rate-limit store is optional at runtime: an outage must not take the site down."""

import pytest

from apps import create_app, db
from apps.config import TestConfig


class UnreachableStoreConfig(TestConfig):
    RATELIMIT_ENABLED = True
    # Nothing listens on port 1, so every store call fails fast without leaving loopback.
    RATELIMIT_STORAGE_URI = "redis://127.0.0.1:1/0"
    RATELIMIT_STORAGE_OPTIONS = {"socket_connect_timeout": 0.2, "socket_timeout": 0.2}
    RATELIMIT_DEFAULT = "3 per minute"
    SQLALCHEMY_DATABASE_URI = "sqlite://"


@pytest.fixture
def degraded_client():
    app = create_app(UnreachableStoreConfig)
    with app.app_context():
        db.create_all()
        yield app.test_client()
        db.session.remove()
        db.drop_all()
    # The limiter is a module-level extension: hand later tests a disabled one.
    create_app(TestConfig)


def test_unreachable_store_serves_requests_and_still_limits_in_memory(degraded_client):
    statuses = [degraded_client.get("/robots.txt").status_code for _ in range(5)]
    assert statuses == [200, 200, 200, 429, 429]


def test_tests_never_use_a_shared_store():
    assert TestConfig.RATELIMIT_STORAGE_URI == "memory://"
    assert TestConfig.RATELIMIT_STORAGE_OPTIONS == {}
