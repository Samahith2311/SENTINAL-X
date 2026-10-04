"""backend/routers/settings_router.py - Expose non-secret configuration to the frontend."""
from fastapi import APIRouter
from config.settings import settings

router = APIRouter()

@router.get("")
def get_settings():
    return {
        "risk_levels": settings.risk_levels,
        "auth_burst_count": settings.auth_burst_count,
        "auth_burst_window_seconds": settings.auth_burst_window_seconds,
        "recon_path_count": settings.recon_path_count,
        "recon_window_seconds": settings.recon_window_seconds,
        "rate_abuse_requests": settings.rate_abuse_requests,
        "rate_abuse_window_seconds": settings.rate_abuse_window_seconds,
        "block_ttl_seconds": settings.block_ttl_seconds,
        "max_events_per_run": settings.max_events_per_run,
        "max_duration_seconds": settings.max_duration_seconds,
        "cooldown_seconds": settings.cooldown_seconds,
        "cisa_kev_enabled": settings.cisa_kev_enabled,
        "ti_online_enabled": settings.ti_online_enabled,
        "llm_provider": bool(settings.llm_provider),
        "retention_days_events": settings.retention_days_events,
        "retention_days_audit": settings.retention_days_audit,
        "legal_operator_name": settings.legal_operator_name or None,
        "legal_contact_email": settings.legal_contact_email or None,
        "legal_governing_law": settings.legal_governing_law or None,
    }