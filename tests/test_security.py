"""Edge auth, CSRF, security headers and rate limits."""

import logging
import re

import pytest
from flask import Flask

from apps import _require_review_auth_config, content_security_policy, create_app, db
from apps.config import ProductionConfig, TestConfig
from apps.models import CollectorRequest

EDGE = {"X-Enforce-Edge-Auth": "1", "X-Edge-Auth": "test-edge-secret"}


class CsrfConfig(TestConfig):
    WTF_CSRF_ENABLED = True


class LimitedConfig(TestConfig):
    RATELIMIT_ENABLED = True
    RATELIMIT_DEFAULT = "3 per minute"
    RATELIMIT_EXPENSIVE = "2 per minute"


def _client_for(config):
    app = create_app(config)
    context = app.app_context()
    context.push()
    db.create_all()
    return app, context


@pytest.fixture
def csrf_client():
    app, context = _client_for(CsrfConfig)
    yield app.test_client()
    db.session.remove()
    db.drop_all()
    context.pop()


@pytest.fixture
def limited_client():
    app, context = _client_for(LimitedConfig)
    yield app.test_client()
    db.session.remove()
    db.drop_all()
    context.pop()


def test_review_post_without_csrf_token_is_rejected(csrf_client):
    rejected = csrf_client.post("/review/collect")
    assert rejected.status_code == 400
    assert CollectorRequest.query.count() == 0

    page = csrf_client.get("/review/").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    accepted = csrf_client.post("/review/collect", data={"csrf_token": token})
    assert accepted.status_code == 302
    assert CollectorRequest.query.count() == 1


def test_production_refuses_to_boot_without_edge_auth_secret():
    class Broken(ProductionConfig):
        SECRET_KEY = "k" * 48
        EDGE_AUTH_SECRET = "  "

    with pytest.raises(RuntimeError, match="EDGE_AUTH_SECRET"):
        create_app(Broken)


def test_production_warns_when_review_allow_list_is_empty(caplog):
    app = Flask("probe")
    app.config.update(EDGE_AUTH_SECRET="proof", REVIEW_ALLOWED_USERS=())
    with caplog.at_level(logging.WARNING, logger=app.logger.name):
        _require_review_auth_config(app)
    assert "REVIEW_ALLOWED_USERS is empty" in caplog.text


def test_empty_edge_secret_never_authenticates(app, client):
    app.config["EDGE_AUTH_SECRET"] = ""
    headers = {"X-Enforce-Edge-Auth": "1", "Remote-User": "rich", "X-Edge-Auth": ""}
    assert client.get("/review/", headers=headers).status_code == 403


def test_debug_alone_does_not_open_review(app, client):
    app.config["TESTING"] = False
    assert app.config["DEBUG"] is True
    assert client.get("/review/", headers={"Remote-User": "mallory"}).status_code == 403
    proxied = client.get("/review/", headers={**EDGE, "Remote-User": "rich"})
    assert proxied.status_code == 200


def test_insecure_local_review_needs_flag_and_direct_loopback(app, client):
    app.config["TESTING"] = False
    app.config["REVIEW_ALLOW_INSECURE_LOCAL"] = True

    local = client.get("/review/", headers={"Remote-User": "mallory"})
    assert local.status_code == 200
    assert "local-dev" in local.text
    assert "mallory" not in local.text

    remote = client.get("/review/", environ_overrides={"REMOTE_ADDR": "203.0.113.9"})
    assert remote.status_code == 403
    relayed = client.get("/review/", headers={"X-Forwarded-For": "203.0.113.9"})
    assert relayed.status_code == 403


def test_review_allow_list_limits_remote_users(app, client):
    app.config["REVIEW_ALLOWED_USERS"] = ("rich",)
    assert client.get("/review/", headers={**EDGE, "Remote-User": "mallory"}).status_code == 403
    assert client.get("/review/", headers={**EDGE, "Remote-User": "rich"}).status_code == 200


def test_security_headers_and_strict_script_policy(app, client):
    for path in ("/", "/glossary", "/api/status.json", "/review/"):
        headers = client.get(path).headers
        policy = dict(
            part.strip().split(" ", 1) for part in headers["Content-Security-Policy"].split(";")
        )
        assert policy["default-src"] == "'self'"
        assert policy["script-src"] == "'self' https://cdn.jsdelivr.net"
        assert policy["frame-ancestors"] == "'none'"
        assert policy["object-src"] == "'none'"
        assert policy["base-uri"] == "'self'"
        assert policy["form-action"] == "'self'"
        assert "camera=()" in headers["Permissions-Policy"]
        assert headers["Cross-Origin-Opener-Policy"] == "same-origin"
        assert headers["X-Content-Type-Options"] == "nosniff"


def test_pages_carry_no_inline_scripts_or_handlers(client):
    for path in ("/", "/glossary", "/sources/google-oidc", "/events", "/review/"):
        html = client.get(path).text
        for tag in re.findall(r"<script\b[^>]*>", html):
            assert "src=" in tag or 'type="application/ld+json"' in tag, f"{path}: {tag}"
        assert not re.search(r"<[^>]+\son[a-z]+\s*=", html), path
    assert client.get("/static/js/glossary-filter.js").status_code == 200


def test_extra_origin_enters_policy_only_when_configured(app):
    assert "extra.example" not in content_security_policy(app)
    app.config["CSP_EXTRA_ORIGIN"] = "https://extra.example/js/"
    policy = content_security_policy(app)
    assert "script-src 'self' https://cdn.jsdelivr.net https://extra.example;" in policy
    assert "connect-src 'self' https://extra.example;" in policy


def test_deployment_head_include_is_optional(client):
    assert client.get("/").status_code == 200


def test_expensive_endpoints_are_rate_limited_and_health_is_exempt(limited_client):
    statuses = [limited_client.get("/api/status.json").status_code for _ in range(3)]
    assert statuses == [200, 200, 429]
    assert [limited_client.get("/health").status_code for _ in range(6)] == [200] * 6
    # The default limit applies to routes without an explicit one.
    about = [limited_client.get("/about").status_code for _ in range(4)]
    assert about == [200, 200, 200, 429]
