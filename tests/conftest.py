from pathlib import Path

import pytest
from flask_migrate import upgrade
from sqlalchemy import text

from apps import create_app, db
from apps.config import TestConfig
from apps.models.seed import seed_sources

MIGRATIONS_DIR = str(Path(__file__).resolve().parent.parent / "migrations")


def _reset_postgres_schema() -> None:
    """Empty the test database. The triggers refuse DELETE and TRUNCATE, so drop the schema."""
    with db.engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))


@pytest.fixture
def app():
    app = create_app(TestConfig)
    with app.app_context():
        on_postgres = db.engine.dialect.name == "postgresql"
        if on_postgres:
            # The migration is the only thing that creates the append-only triggers.
            _reset_postgres_schema()
            upgrade(directory=MIGRATIONS_DIR)
        else:
            db.create_all()
        seed_sources()
        yield app
        db.session.remove()
        if on_postgres:
            _reset_postgres_schema()
            db.engine.dispose()
        else:
            db.drop_all()


@pytest.fixture
def lift_append_only_guards(app):
    """Let a test stage rows that predate the PostgreSQL guards (a no-op on SQLite)."""

    def lift(table: str) -> None:
        if db.engine.dialect.name == "postgresql":
            db.session.execute(text(f'ALTER TABLE "{table}" DISABLE TRIGGER USER'))

    return lift


@pytest.fixture
def client(app):
    return app.test_client()
