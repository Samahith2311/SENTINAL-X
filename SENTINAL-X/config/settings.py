"""
config/settings.py — Application settings loaded from environment variables.
All defaults are documented here and in .env.example.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import List

BASE_DIR = Path(__file__).resolve().parent.parent


def _csv(val: str) -> List[str]:
    """Split a comma-separated environment variable into a list, filtering blanks."""
    return [v.strip() for v in val.split(",") if v.strip()]


class Settings:
    BASE_DIR: Path = BASE_DIR

    # Core
    secret_key: str = os.getenv("SECRET_KEY", secrets.token_hex(32))
    database_url: str = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{BASE_DIR.as_posix()}/data/sentinel_x.db",
    )
    log_level: str = os.getenv("LOG_LEVEL", "INFO").upper()

    # Network
    trusted_proxies: List[str] = _csv(os.getenv("TRUSTED_PROXIES", ""))
    redlab_origins: List[str] = _csv(
        os.getenv("REDLAB_ORIGINS", "http://localhost:9000")
    )
    lan_ip_override: str = os.getenv("LAN_IP_OVERRIDE", "")

    # Safety
    lab_allow_non_private_targets: bool = (
        os.getenv("LAB_ALLOW_NON_PRIVATE_TARGETS", "false").lower() == "true"
    )
    max_events_per_run: int = int(os.getenv("MAX_EVENTS_PER_RUN", "200"))
    max_concurrency_per_run: int = int(os.getenv("MAX_CONCURRENCY_PER_RUN", "5"))
    max_duration_seconds: int = int(os.getenv("MAX_DURATION_SECONDS", "120"))
    cooldown_seconds: int = int(os.getenv("COOLDOWN_SECONDS", "30"))

    # Auth
    session_ttl_seconds: int = int(os.getenv("SESSION_TTL_SECONDS", "3600"))
    login_rate_limit_attempts: int = int(
        os.getenv("LOGIN_RATE_LIMIT_ATTEMPTS", "10")
    )
    login_rate_limit_window_seconds: int = int(
        os.getenv("LOGIN_RATE_LIMIT_WINDOW_SECONDS", "60")
    )

    # Detection thresholds
    auth_burst_count: int = int(os.getenv("AUTH_BURST_COUNT", "5"))
    auth_burst_window_seconds: int = int(
        os.getenv("AUTH_BURST_WINDOW_SECONDS", "30")
    )
    recon_path_count: int = int(os.getenv("RECON_PATH_COUNT", "6"))
    recon_window_seconds: int = int(os.getenv("RECON_WINDOW_SECONDS", "30"))
    rate_abuse_requests: int = int(os.getenv("RATE_ABUSE_REQUESTS", "20"))
    rate_abuse_window_seconds: int = int(
        os.getenv("RATE_ABUSE_WINDOW_SECONDS", "10")
    )
    api_abuse_requests: int = int(os.getenv("API_ABUSE_REQUESTS", "10"))
    api_abuse_window_seconds: int = int(
        os.getenv("API_ABUSE_WINDOW_SECONDS", "20")
    )
    correlation_window_seconds: int = int(
        os.getenv("CORRELATION_WINDOW_SECONDS", "600")
    )
    block_ttl_seconds: int = int(os.getenv("BLOCK_TTL_SECONDS", "3600"))

    # Risk weights — additive, capped at 100
    risk_weight_auth_burst: int = 25
    risk_weight_recon: int = 20
    risk_weight_injection: int = 30
    risk_weight_rate_abuse: int = 15
    risk_weight_ua_suspicious: int = 10
    risk_weight_api_abuse: int = 20
    risk_weight_multistage_bonus: int = 15
    risk_weight_severity_critical: int = 20
    risk_weight_severity_high: int = 10
    risk_weight_severity_medium: int = 5
    risk_weight_severity_low: int = 0
    risk_weight_prior_history: int = 10
    risk_weight_ti_match: int = 20
    risk_decay_period_seconds: int = int(
        os.getenv("RISK_DECAY_PERIOD_SECONDS", "3600")
    )

    # Threat intelligence
    ti_offline_indicator_file: str = os.getenv(
        "TI_OFFLINE_INDICATOR_FILE",
        str(BASE_DIR / "data" / "threat_intel" / "indicators.json"),
    )
    cisa_kev_url: str = os.getenv(
        "CISA_KEV_URL",
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    )
    cisa_kev_enabled: bool = (
        os.getenv("CISA_KEV_ENABLED", "false").lower() == "true"
    )
    ti_online_enabled: bool = (
        os.getenv("TI_ONLINE_ENABLED", "false").lower() == "true"
    )

    # AI Analyst
    llm_provider: str = os.getenv("LLM_PROVIDER", "")
    llm_api_key: str = os.getenv("LLM_API_KEY", "")
    llm_model: str = os.getenv("LLM_MODEL", "")

    # Retention
    retention_days_events: int = int(os.getenv("RETENTION_DAYS_EVENTS", "90"))
    retention_days_audit: int = int(os.getenv("RETENTION_DAYS_AUDIT", "365"))

    # Legal
    legal_operator_name: str = os.getenv("LEGAL_OPERATOR_NAME", "")
    legal_contact_email: str = os.getenv("LEGAL_CONTACT_EMAIL", "")
    legal_governing_law: str = os.getenv("LEGAL_GOVERNING_LAW", "")

    # ATT&CK dataset
    attack_dataset_path: str = os.getenv(
        "ATTACK_DATASET_PATH",
        str(BASE_DIR / "data" / "attack" / "attack_enterprise.json"),
    )

    # Risk level thresholds — single source of truth used by backend and frontend
    risk_levels = {
        "critical": 75,
        "high": 50,
        "medium": 25,
        "low": 0,
    }


settings = Settings()
