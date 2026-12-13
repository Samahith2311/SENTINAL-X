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
