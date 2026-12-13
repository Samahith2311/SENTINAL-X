# Detection rules per SPEC §4 and §7
import re
from dataclasses import dataclass
from typing import Callable

from app.config import settings

# --- Signatures and Constants ---

DECOY_PATHS = {
    "/lab/admin",
    "/lab/backup",
    "/lab/.env",
    "/lab/.git/config",
    "/lab/wp-login.php",
    "/lab/phpmyadmin",
    "/lab/config.json",
    "/lab/server-status",
    "/lab/api/v1/users",
    "/lab/console",
    "/lab/debug",
    "/lab/old",
    "/lab/test",
    "/lab/login.bak",
}

SENSITIVE_PATHS = {
    "/lab/.env",
    "/lab/.git/config",
    "/lab/backup",
    "/lab/config.json",
    "/lab/admin",
}

SCANNER_SIGNATURES = [
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "gobuster",
    "dirbuster",
    "wfuzz",
    "hydra",
    "zgrab",
]

INERT_MARKER_REGEX = re.compile(
    r"SXLAB-(SQLI|XSS|CMD)-TEST-[0-9a-f]{4}", re.IGNORECASE
)

GENERIC_INJECTION_SHAPES = [
    re.compile(r"'(\s+or\s+|\s+OR\s+)('1'='1|1=1)", re.IGNORECASE),
    re.compile(r"<\s*script\b", re.IGNORECASE),
    re.compile(r";\s*(cat\s+/etc/|ls\b|id\b|whoami\b)", re.IGNORECASE),
]


@dataclass(frozen=True)
class RuleContext:
    source_ip: str
    endpoint_normalised: str
    method: str
    path: str
    status_code: int
    event_types: set[str]
    window_reader: Callable[[str, str, int], tuple[int, set[str]]]
    incident_categories: set[str]
    matched_marker: str | None = None
    matched_ua: str | None = None
    matched_ua_field: str | None = None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    title: str
    detail: str


# --- Pure Detection Functions ---

def rule_det_auth(ctx: RuleContext) -> Finding | None:
    """DET-AUTH: >= 5 auth_failed from one source in 60s."""
    count, _ = ctx.window_reader(ctx.source_ip, "authentication", settings.DET_AUTH_WINDOW)
    if count >= settings.DET_AUTH_THRESHOLD:
        return Finding(
            rule_id="DET-AUTH",
            category="authentication",
            severity="high",
            title="Authentication Burst Detected",
            detail=f"{count} authentication failures observed within {settings.DET_AUTH_WINDOW}s (threshold: {settings.DET_AUTH_THRESHOLD})",
        )
    return None


def rule_det_recon(ctx: RuleContext) -> Finding | None:
    """DET-RECON: >= 5 distinct decoy paths in 60s, or >= 3 sensitive-path hits in 60s."""
    count, distinct_paths = ctx.window_reader(ctx.source_ip, "reconnaissance", settings.DET_RECON_WINDOW)
    sensitive_hits = len(distinct_paths.intersection(SENSITIVE_PATHS))

    if len(distinct_paths) >= settings.DET_RECON_DISTINCT or sensitive_hits >= settings.DET_RECON_SENSITIVE:
        reason = (
            f"{len(distinct_paths)} distinct decoy paths probed"
            if len(distinct_paths) >= settings.DET_RECON_DISTINCT
            else f"{sensitive_hits} sensitive decoy files accessed"
        )
        return Finding(
            rule_id="DET-RECON",
            category="reconnaissance",
            severity="medium",
            title="Decoy Reconnaissance Probing Detected",
            detail=f"{reason} within {settings.DET_RECON_WINDOW}s",
        )
    return None


def rule_det_inj(ctx: RuleContext) -> Finding | None:
    """DET-INJ: any field matches lab marker or generic injection shape."""
    if ctx.matched_marker:
        return Finding(
            rule_id="DET-INJ",
            category="injection",
            severity="high",
            title="Injection Marker Detected",
            detail=f"Inert injection pattern identified: {ctx.matched_marker[:120]}",
        )
    return None


def rule_det_rate(ctx: RuleContext) -> Finding | None:
    """DET-RATE: >= 40 requests in 10s to /lab/* excluding whoami/health."""
    count, _ = ctx.window_reader(ctx.source_ip, "request_rate", settings.DET_RATE_WINDOW)
    if count >= settings.DET_RATE_THRESHOLD:
        return Finding(
            rule_id="DET-RATE",
            category="request rate",
            severity="medium",
            title="Request Rate Threshold Exceeded",
            detail=f"{count} requests observed in {settings.DET_RATE_WINDOW}s (threshold: {settings.DET_RATE_THRESHOLD})",
        )
    return None


def rule_det_ua(ctx: RuleContext) -> Finding | None:
    """DET-UA: User-Agent or X-Lab-Simulated-UA contains a scanner signature."""
    if ctx.matched_ua:
        field = ctx.matched_ua_field or "User-Agent"
        return Finding(
            rule_id="DET-UA",
            category="user agent",
            severity="low",
            title="Suspicious Scanner User-Agent",
            detail=f"Automated tool signature '{ctx.matched_ua}' detected in {field}",
        )
    return None


def rule_det_api(ctx: RuleContext) -> Finding | None:
    """DET-API: >= 10 calls to /lab/api/items* in 30s with >= 8 distinct ids, or >= 10 4xx."""
    count, distinct_ids = ctx.window_reader(ctx.source_ip, "api_abuse", settings.DET_API_WINDOW)
    four_xx_count, _ = ctx.window_reader(ctx.source_ip, "api_4xx", settings.DET_API_WINDOW)

    if (count >= settings.DET_API_CALLS and len(distinct_ids) >= settings.DET_API_DISTINCT_IDS) or four_xx_count >= settings.DET_API_4XX:
        reason = (
            f"{len(distinct_ids)} distinct IDs enumerated over {count} API calls"
            if len(distinct_ids) >= settings.DET_API_DISTINCT_IDS
            else f"{four_xx_count} 4xx errors observed on API decoy"
        )
        return Finding(
            rule_id="DET-API",
            category="api abuse",
            severity="medium",
            title="API Decoy Abuse Detected",
            detail=f"{reason} within {settings.DET_API_WINDOW}s",
        )
    return None


def rule_det_multi(ctx: RuleContext) -> Finding | None:
    """DET-MULTI: incident already holds >= 2 distinct categories from the rules above."""
    # Count distinct categories excluding multi-stage
    non_multi_categories = {c for c in ctx.incident_categories if c != "multi-stage"}
    if len(non_multi_categories) >= settings.DET_MULTISTAGE_CATEGORIES:
        cats_str = ", ".join(sorted(non_multi_categories))
        return Finding(
            rule_id="DET-MULTI",
            category="multi-stage",
            severity="critical",
            title="Multi-Stage Attack Campaign Correlated",
            detail=f"Compound attack activity detected spanning {len(non_multi_categories)} categories: {cats_str}",
        )
    return None


ALL_RULES = [
    rule_det_auth,
    rule_det_recon,
    rule_det_inj,
    rule_det_rate,
    rule_det_ua,
    rule_det_api,
    rule_det_multi,
]


def evaluate_rules(ctx: RuleContext) -> list[Finding]:
    """Run all pure rules against context, return all findings."""
    findings: list[Finding] = []
    for r in ALL_RULES:
        if r == rule_det_multi:
            for f in findings:
                if f.category:
                    ctx.incident_categories.add(f.category)
        f = r(ctx)
        if f:
            findings.append(f)
    return findings
