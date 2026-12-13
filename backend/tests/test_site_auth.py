# Tests for optional site-wide HTTP Basic auth (SITE_USER / SITE_PASSWORD).
import base64
import os

os.environ["MONGODB_DATABASE"] = "sentinel_x_test"

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.site_auth import SiteAuthConfigError, validate_site_auth_settings

client = TestClient(app)

USER = "demo-viewer"
PASSWORD = "correct horse battery staple"

# Paths covering the API, the lab decoy, the REDLAB API and static files.
PROTECTED_PATHS = [
    "/api/auth/me",
    "/lab/whoami",
    "/lab/health",
    "/redlab/api/config",
    "/redlab/api/scenarios",
    "/",
    "/index.html",
    "/some/spa/route",
    "/attack/",
    "/api/healthz",
    "/api/health/extra",
]


def _basic(user: str, password: str) -> dict[str, str]:
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


@pytest.fixture(autouse=True)
def fresh_cookie_jar():
    # A good Basic login now sets a session cookie; keep tests independent.
    client.cookies.clear()
    yield
    client.cookies.clear()


@pytest.fixture
def auth_on(monkeypatch):
    monkeypatch.setattr(settings, "SITE_USER", USER)
    monkeypatch.setattr(settings, "SITE_PASSWORD", PASSWORD)


@pytest.fixture
def auth_off(monkeypatch):
    monkeypatch.setattr(settings, "SITE_USER", "")
    monkeypatch.setattr(settings, "SITE_PASSWORD", "")


# --- Off when unset ---

def test_auth_off_allows_requests_without_credentials(auth_off):
    assert client.get("/lab/whoami").status_code == 200
    assert client.get("/redlab/api/config").status_code == 200
    assert client.get("/api/health").status_code == 200


# --- On ---

@pytest.mark.parametrize("path", PROTECTED_PATHS)
def test_auth_on_rejects_missing_credentials(auth_on, path):
    r = client.get(path)
    assert r.status_code == 401
    assert r.headers["www-authenticate"].startswith("Basic ")


@pytest.mark.parametrize("path", PROTECTED_PATHS)
def test_auth_on_rejects_wrong_password(auth_on, path):
    assert client.get(path, headers=_basic(USER, "wrong")).status_code == 401


def test_auth_on_rejects_wrong_user(auth_on):
    assert client.get("/lab/whoami", headers=_basic("someone", PASSWORD)).status_code == 401


@pytest.mark.parametrize("header", ["Bearer abc", "Basic", "Basic !!!notbase64", "Basic " + base64.b64encode(b"nocolon").decode()])
def test_auth_on_rejects_malformed_header(auth_on, header):
    assert client.get("/lab/whoami", headers={"Authorization": header}).status_code == 401


def test_auth_on_rejects_post_without_credentials(auth_on):
    r = client.post("/redlab/api/runs", json={})
    assert r.status_code == 401


def test_auth_on_accepts_valid_credentials(auth_on):
    good = _basic(USER, PASSWORD)
    assert client.get("/lab/whoami", headers=good).status_code == 200
    assert client.get("/redlab/api/config", headers=good).status_code == 200


def test_auth_on_accepts_valid_credentials_for_static_files(auth_on):
    r = client.get("/", headers=_basic(USER, PASSWORD))
    assert r.status_code != 401


def test_auth_on_password_may_contain_colon(monkeypatch):
    monkeypatch.setattr(settings, "SITE_USER", USER)
    monkeypatch.setattr(settings, "SITE_PASSWORD", "pa:ss:word")
    assert client.get("/lab/whoami", headers=_basic(USER, "pa:ss:word")).status_code == 200


def test_health_is_exempt(auth_on):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["api"] == "ok"


# --- Startup validation ---

def test_validate_allows_unset_without_https():
    validate_site_auth_settings(site_user="", site_password="", https=False)


def test_validate_allows_set_with_https():
    validate_site_auth_settings(site_user=USER, site_password=PASSWORD, https=True)


def test_validate_refuses_https_without_credentials():
    with pytest.raises(SiteAuthConfigError):
        validate_site_auth_settings(site_user="", site_password="", https=True)


@pytest.mark.parametrize("user,password", [(USER, ""), ("", PASSWORD)])
def test_validate_refuses_half_configured(user, password):
    with pytest.raises(SiteAuthConfigError):
        validate_site_auth_settings(site_user=user, site_password=password, https=False)


def test_app_refuses_to_start_with_https_and_no_credentials(monkeypatch):
    monkeypatch.setattr(settings, "HTTPS", True)
    monkeypatch.setattr(settings, "SITE_USER", "")
    monkeypatch.setattr(settings, "SITE_PASSWORD", "")
    with pytest.raises(SiteAuthConfigError):
        with TestClient(app):
            pass


# --- Session cookie after Basic auth ---
# Chrome drops its cached Basic credentials after the decoy /lab/login 401s, so
# the next request goes out without them and Chrome shows the sign-in popup.
# A signed cookie set after a good Basic login keeps the browser authenticated.

import time

from app import site_auth
from app.database import get_db, init_db


def _set_cookie_headers(response) -> list[str]:
    return [v for k, v in response.headers.multi_items() if k.lower() == "set-cookie"]


def _site_cookie_header(response) -> str:
    matches = [h for h in _set_cookie_headers(response) if h.startswith(f"{site_auth.SITE_COOKIE_NAME}=")]
    assert len(matches) == 1, _set_cookie_headers(response)
    return matches[0]


def _cookie_value(header: str) -> str:
    return header.split(";", 1)[0].split("=", 1)[1]


def test_valid_basic_sets_signed_session_cookie(auth_on):
    r = TestClient(app).get("/lab/whoami", headers=_basic(USER, PASSWORD))
    assert r.status_code == 200
    header = _site_cookie_header(r)
    attrs = [a.strip().lower() for a in header.split(";")[1:]]
    assert "httponly" in attrs
    assert "samesite=strict" in attrs
    assert "path=/" in attrs
    assert any(a.startswith("max-age=") for a in attrs)
    assert "secure" not in attrs


def test_session_cookie_is_secure_when_https(auth_on, monkeypatch):
    monkeypatch.setattr(settings, "HTTPS", True)
    r = TestClient(app).get("/lab/whoami", headers=_basic(USER, PASSWORD))
    attrs = [a.strip().lower() for a in _site_cookie_header(r).split(";")[1:]]
    assert "secure" in attrs


def test_session_cookie_does_not_contain_password(auth_on):
    r = TestClient(app).get("/lab/whoami", headers=_basic(USER, PASSWORD))
    value = _cookie_value(_site_cookie_header(r))
    assert PASSWORD not in value
    assert base64.b64encode(PASSWORD.encode()).decode() not in value
    assert base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode() not in value


def test_no_cookie_set_without_valid_basic(auth_on):
    c = TestClient(app)
    assert _set_cookie_headers(c.get("/lab/whoami")) == []
    assert _set_cookie_headers(c.get("/lab/whoami", headers=_basic(USER, "wrong"))) == []


def test_session_cookie_alone_authenticates(auth_on):
    value = _cookie_value(_site_cookie_header(TestClient(app).get("/lab/whoami", headers=_basic(USER, PASSWORD))))
    fresh = TestClient(app)
    fresh.cookies.set(site_auth.SITE_COOKIE_NAME, value)
    assert fresh.get("/lab/whoami").status_code == 200
    assert fresh.get("/redlab/api/config").status_code == 200


@pytest.mark.parametrize("mutate", [
    lambda v: v[:-1] + ("A" if v[-1] != "A" else "B"),
    lambda v: "9999999999" + v[v.index("."):],
    lambda v: "",
    lambda v: "garbage",
])
def test_tampered_session_cookie_is_rejected(auth_on, mutate):
    value = _cookie_value(_site_cookie_header(TestClient(app).get("/lab/whoami", headers=_basic(USER, PASSWORD))))
    fresh = TestClient(app)
    fresh.cookies.set(site_auth.SITE_COOKIE_NAME, mutate(value))
    r = fresh.get("/lab/whoami")
    assert r.status_code == 401
    assert r.headers["www-authenticate"].startswith("Basic ")


def test_expired_session_cookie_is_rejected(auth_on):
    stale = site_auth.issue_site_cookie(now=time.time() - site_auth.SITE_COOKIE_MAX_AGE - 5)
    fresh = TestClient(app)
    fresh.cookies.set(site_auth.SITE_COOKIE_NAME, stale)
    assert fresh.get("/lab/whoami").status_code == 401


def test_session_cookie_rejected_after_user_change(auth_on, monkeypatch):
    value = site_auth.issue_site_cookie()
    monkeypatch.setattr(settings, "SITE_USER", "someone-else")
    fresh = TestClient(app)
    fresh.cookies.set(site_auth.SITE_COOKIE_NAME, value)
    assert fresh.get("/lab/whoami").status_code == 401


def test_session_cookie_rejected_after_password_change(auth_on, monkeypatch):
    value = site_auth.issue_site_cookie()
    monkeypatch.setattr(settings, "SITE_PASSWORD", "a different password")
    fresh = TestClient(app)
    fresh.cookies.set(site_auth.SITE_COOKIE_NAME, value)
    assert fresh.get("/lab/whoami").status_code == 401


def test_health_stays_public_and_sets_no_cookie(auth_on):
    r = TestClient(app).get("/api/health")
    assert r.status_code == 200
    assert _set_cookie_headers(r) == []


def test_decoy_login_401_then_cookie_only_requests_keep_working(auth_on):
    """Browser flow: Basic on the first request, then Basic dropped after decoy 401s."""
    init_db()
    db = get_db()
    for col in ("events", "detection_windows", "alerts", "incidents", "incident_logs",
                "lab_runs", "response_actions", "blocked_sources", "acknowledgements"):
        db[col].delete_many({})

    browser = TestClient(app)
    assert browser.get("/lab/whoami", headers=_basic(USER, PASSWORD)).status_code == 200
    assert browser.cookies.get(site_auth.SITE_COOKIE_NAME)

    # The decoy keeps answering 401, and none of these carry Basic credentials.
    for i in range(6):
        r = browser.post("/lab/login", json={"username": f"user_{i}", "password": "x"})
        assert r.status_code == 401
        assert r.json() == {"error": "invalid_credentials"}
        assert "www-authenticate" not in r.headers

    assert browser.get("/lab/health").status_code == 200
    assert db.alerts.find_one({"rule_id": "DET-AUTH"}) is not None
