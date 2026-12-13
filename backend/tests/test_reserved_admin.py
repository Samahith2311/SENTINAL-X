import os
os.environ["MONGODB_DATABASE"] = "sentinel_x_test"

import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.database import get_db, init_db, close_db
from app.auth import verify_password
from app.bootstrap_admin import bootstrap_reserved_admin
import app.config as config_mod

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_db():
    init_db()
    db = get_db()
    for name in db.list_collection_names():
        db[name].delete_many({})
    yield
    for name in db.list_collection_names():
        db[name].delete_many({})
    close_db()


def test_bootstrap_password_length_policy(monkeypatch):
    """Bootstrap must reject passwords under 16 characters."""
    monkeypatch.setattr(config_mod.settings, "SENTINEL_BOOTSTRAP_ADMIN_PASSWORD", "TooShort123!")
    ret = bootstrap_reserved_admin()
    assert ret == 1

    db = get_db()
    assert db.users.count_documents({"username": "sentinel.admin"}) == 0


def test_bootstrap_empty_password_rejected(monkeypatch):
    """Bootstrap must reject empty password."""
    monkeypatch.setattr(config_mod.settings, "SENTINEL_BOOTSTRAP_ADMIN_PASSWORD", "")
    ret = bootstrap_reserved_admin()
    assert ret == 1


def test_bootstrap_success_and_idempotence(monkeypatch, capsys):
    """Bootstrap creates sentinel.admin atomically and is safe to run repeatedly."""
    valid_password = "CorrectHorseBatteryStaple2026!"
    monkeypatch.setattr(config_mod.settings, "SENTINEL_BOOTSTRAP_ADMIN_USERNAME", "sentinel.admin")
    monkeypatch.setattr(config_mod.settings, "SENTINEL_BOOTSTRAP_ADMIN_PASSWORD", valid_password)

    # First run: should create
    ret1 = bootstrap_reserved_admin()
    assert ret1 == 0
    captured1 = capsys.readouterr()
    assert "initialized successfully" in captured1.out

    db = get_db()
    user = db.users.find_one({"username": "sentinel.admin"})
    assert user is not None
    assert user["role"] == "admin"
    assert user["active"] is True
    assert user["is_reserved"] is True
    assert verify_password(user["password_hash"], valid_password) is True

    # Setup doc marked complete
    setup_doc = db.settings.find_one({"_id": "setup"})
    assert setup_doc.get("complete") is True

    # Second run: should be a clean no-op
    ret2 = bootstrap_reserved_admin()
    assert ret2 == 0
    captured2 = capsys.readouterr()
    assert "reserved administrator already initialized; no credential changes made" in captured2.out

    # User remains unchanged
    user_after = db.users.find_one({"username": "sentinel.admin"})
    assert user_after["password_hash"] == user["password_hash"]


def test_bootstrap_user_can_login(monkeypatch):
    """sentinel.admin created via bootstrap can log in via /api/auth/login."""
    valid_password = "SuperSecureMasterAdminSecret99!"
    monkeypatch.setattr(config_mod.settings, "SENTINEL_BOOTSTRAP_ADMIN_USERNAME", "sentinel.admin")
    monkeypatch.setattr(config_mod.settings, "SENTINEL_BOOTSTRAP_ADMIN_PASSWORD", valid_password)

    assert bootstrap_reserved_admin() == 0

    r_login = client.post(
        "/api/auth/login",
        json={"username": "sentinel.admin", "password": valid_password},
    )
    assert r_login.status_code == 200
    assert "csrf_token" in r_login.json()
    assert "sx_session" in r_login.cookies


def test_reserved_admin_protection_against_demotion_and_deactivation(monkeypatch):
    """Reserved admin cannot be demoted or deactivated."""
    valid_password = "MasterAdminSecret16CharsMin!"
    monkeypatch.setattr(config_mod.settings, "SENTINEL_BOOTSTRAP_ADMIN_USERNAME", "sentinel.admin")
    monkeypatch.setattr(config_mod.settings, "SENTINEL_BOOTSTRAP_ADMIN_PASSWORD", valid_password)
    assert bootstrap_reserved_admin() == 0

    # Log in as sentinel.admin
    r_login = client.post(
        "/api/auth/login",
        json={"username": "sentinel.admin", "password": valid_password},
    )
    csrf = r_login.json()["csrf_token"]
    cookies = {"sx_session": r_login.cookies.get("sx_session")}
    headers = {"X-CSRF-Token": csrf}

    # Attempt to demote sentinel.admin to analyst -> 403 Forbidden
    r_demote = client.patch(
        "/api/users/sentinel.admin",
        json={"role": "analyst"},
        cookies=cookies,
        headers=headers,
    )
    assert r_demote.status_code == 403
    assert r_demote.json()["detail"] == "cannot_demote_reserved_admin"

    # Attempt to deactivate sentinel.admin -> 403 Forbidden
    r_deactivate = client.patch(
        "/api/users/sentinel.admin",
        json={"active": False},
        cookies=cookies,
        headers=headers,
    )
    assert r_deactivate.status_code == 403
    assert r_deactivate.json()["detail"] == "cannot_deactivate_reserved_admin"

    # Attempt to delete sentinel.admin -> 403 Forbidden
    r_delete = client.delete(
        "/api/users/sentinel.admin",
        cookies=cookies,
        headers=headers,
    )
    assert r_delete.status_code == 403
    assert r_delete.json()["detail"] == "cannot_delete_reserved_admin"


def test_health_detailed_status():
    """Verify hardened /api/health endpoint structure and truthful reporting."""
    r = client.get("/api/health")
    assert r.status_code == 200
    data = r.json()
    assert data["api"] == "ok"
    assert data["mongo"] == "ok"
    assert data["lab_enabled"] is True
    assert data["reset_in_progress"] is False
    assert "time" in data
