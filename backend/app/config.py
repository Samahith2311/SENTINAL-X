from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    MONGODB_URI: str = "mongodb://127.0.0.1:27017"
    MONGODB_DATABASE: str = "sentinel_x"
    LAN_IP: str = ""
    HTTPS: bool = False
    REDLAB_ALLOWED_ORIGINS: str = ""
    TRUSTED_PROXIES: str = ""
    # Header carrying the real client IP, set by the edge in front of the app
    # (e.g. "CF-Connecting-IP" on Render). Empty: use the peer / TRUSTED_PROXIES.
    CLIENT_IP_HEADER: str = ""

    # Optional site-wide HTTP Basic auth. Both empty: off. Required when HTTPS=true.
    SITE_USER: str = ""
    SITE_PASSWORD: str = ""

    LAB_ALLOW_NON_PRIVATE_TARGETS: bool = False
    LAB_MAX_REQUESTS_PER_RUN: int = 200
    LAB_MAX_CONCURRENCY: int = 1
    LAB_MAX_DURATION_SECONDS: int = 120
    LAB_COOLDOWN_SECONDS: int = 10
    LAB_MAX_PAYLOAD_BYTES: int = 16384
    LAB_ASSET_ID: str = "asset-lab-decoy"

    EVENT_SAMPLE_LIMIT: int = 10
    MAX_INCIDENT_LOG_ENTRIES: int = 50
    MAX_LIVE_FEED_ITEMS: int = 100
    MAX_TERMINAL_LINES: int = 500
    REPORT_MAX_EVIDENCE_ITEMS: int = 100
    REPORT_MAX_BYTES: int = 1048576

    DET_AUTH_THRESHOLD: int = 5
    DET_AUTH_WINDOW: int = 60
    DET_RECON_DISTINCT: int = 5
    DET_RECON_SENSITIVE: int = 3
    DET_RECON_WINDOW: int = 60
    DET_RATE_THRESHOLD: int = 40
    DET_RATE_WINDOW: int = 10
    DET_API_CALLS: int = 10
    DET_API_DISTINCT_IDS: int = 8
    DET_API_WINDOW: int = 30
    DET_API_4XX: int = 10
    DET_MULTISTAGE_CATEGORIES: int = 2

    CORRELATION_WINDOW_MINUTES: int = 10
    RISK_HALF_LIFE_MINUTES: int = 30

    BLOCK_TTL_SECONDS: int = 300
    RATE_LIMIT_PER_10S: int = 10
    AUTO_CONTAIN: bool = False

    SESSION_ABSOLUTE_HOURS: int = 8
    SESSION_IDLE_MINUTES: int = 30

    RETENTION_DAYS_EVENTS: int = 7
    RETENTION_DAYS_AUDIT: int = 90

    LEGAL_OPERATOR_NAME: str = ""
    LEGAL_CONTACT_EMAIL: str = ""
    LEGAL_GOVERNING_LAW: str = ""

    SENTINEL_BOOTSTRAP_ADMIN_USERNAME: str = "sentinel.admin"
    SENTINEL_BOOTSTRAP_ADMIN_PASSWORD: str = ""

    model_config = {"env_file": ".env", "extra": "ignore"}


settings = Settings()
