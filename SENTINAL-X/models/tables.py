"""
models/tables.py — All SQLAlchemy ORM table definitions.

Tables:
  users, assets, events, network_events, alerts, incidents,
  detections, attack_techniques, incident_techniques,
  threat_indicators, response_actions, audit_logs,
  blocked_sources, redlab_runs, terms_acceptances
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from models.database import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _uuid() -> str:
    return str(uuid.uuid4())


# ── Users ─────────────────────────────────────────────────────────────────────

class User(Base):
    __tablename__ = "users"

    id = Column(String(36), primary_key=True, default=_uuid)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(32), nullable=False, default="analyst")
    created_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    last_login = Column(DateTime(timezone=True), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True)

    audit_logs = relationship("AuditLog", back_populates="user", lazy="dynamic")


# ── Assets ────────────────────────────────────────────────────────────────────

class Asset(Base):
    __tablename__ = "assets"

    id = Column(String(36), primary_key=True, default=_uuid)
    name = Column(String(128), nullable=False)
    asset_type = Column(String(64), nullable=False)  # host, service, api, database
    ip_address = Column(String(45), nullable=True)
    hostname = Column(String(255), nullable=True)
    criticality = Column(String(16), nullable=False, default="medium")  # low/medium/high/critical
    description = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    is_active = Column(Boolean, nullable=False, default=True)


# ── Events ────────────────────────────────────────────────────────────────────

class Event(Base):
    """Raw ingest event from the /lab/ decoy endpoints."""
    __tablename__ = "events"

    id = Column(String(36), primary_key=True, default=_uuid)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=_now, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    source_port = Column(Integer, nullable=True)
    event_type = Column(String(64), nullable=False)
    endpoint = Column(String(512), nullable=False)
    method = Column(String(16), nullable=False)
    user_agent = Column(String(512), nullable=True)  # truncated to 512
    simulated_ua = Column(String(512), nullable=True)
    status_code = Column(Integer, nullable=True)
    severity = Column(String(16), nullable=True)
    risk_score = Column(Integer, nullable=True, default=0)
    detection_rule = Column(String(128), nullable=True)
    action = Column(String(64), nullable=True)
    lab_run_id = Column(String(128), nullable=True)
    lab_scenario = Column(String(128), nullable=True)
    lab_step = Column(String(128), nullable=True)
    body_excerpt = Column(Text, nullable=True)  # bounded to 512 chars
    metadata_ = Column("metadata", JSON, nullable=True)
    ingest_received_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    alert_committed_at = Column(DateTime(timezone=True), nullable=True)
    is_demo = Column(Boolean, nullable=False, default=False)

    __table_args__ = (
        Index("ix_events_source_ip_ts", "source_ip", "timestamp"),
    )


class NetworkEvent(Base):
    """Additional network-level detail (connection metadata)."""
    __tablename__ = "network_events"

    id = Column(String(36), primary_key=True, default=_uuid)
    event_id = Column(String(36), ForeignKey("events.id"), nullable=False, index=True)
    protocol = Column(String(16), nullable=True)
    dest_port = Column(Integer, nullable=True)
    xff_header = Column(String(512), nullable=True)
    xff_trusted = Column(Boolean, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_now)

    event = relationship("Event", foreign_keys=[event_id])


# ── Alerts ────────────────────────────────────────────────────────────────────

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String(36), primary_key=True, default=_uuid)
    incident_id = Column(String(36), ForeignKey("incidents.id"), nullable=True, index=True)
    event_id = Column(String(36), ForeignKey("events.id"), nullable=False)
    source_ip = Column(String(45), nullable=False, index=True)
    rule_name = Column(String(128), nullable=False)
    severity = Column(String(16), nullable=False)
    risk_score = Column(Integer, nullable=False, default=0)
    risk_factors = Column(JSON, nullable=True)   # list of {factor, points, detail}
    timestamp = Column(DateTime(timezone=True), nullable=False, default=_now, index=True)
    dedup_key = Column(String(256), nullable=True)  # source_ip + rule + window_start
    is_demo = Column(Boolean, nullable=False, default=False)

    event = relationship("Event", foreign_keys=[event_id])
    incident = relationship("Incident", back_populates="alerts", foreign_keys=[incident_id])


# ── Incidents ─────────────────────────────────────────────────────────────────

class Incident(Base):
    __tablename__ = "incidents"

    id = Column(String(36), primary_key=True, default=_uuid)
    campaign_id = Column(String(36), nullable=False, unique=True)  # stable campaign id
    source_ip = Column(String(45), nullable=False, index=True)
    title = Column(String(256), nullable=False)
    status = Column(String(32), nullable=False, default="open")  # open/investigating/contained/closed
    severity = Column(String(16), nullable=False, default="medium")
    risk_score = Column(Integer, nullable=False, default=0)
    risk_factors = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_now, index=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    last_event_at = Column(DateTime(timezone=True), nullable=True)
    stage_transitions = Column(JSON, nullable=True)  # [{stage, action, ts}]
    analyst_notes = Column(Text, nullable=True)
    is_demo = Column(Boolean, nullable=False, default=False)

    alerts = relationship("Alert", back_populates="incident", foreign_keys=[Alert.incident_id])
    techniques = relationship("IncidentTechnique", back_populates="incident")
    response_actions = relationship("ResponseAction", back_populates="incident")


# ── Detections ────────────────────────────────────────────────────────────────

class Detection(Base):
    """One record per rule firing, linked to the triggering event."""
    __tablename__ = "detections"

    id = Column(String(36), primary_key=True, default=_uuid)
    event_id = Column(String(36), ForeignKey("events.id"), nullable=False)
    alert_id = Column(String(36), ForeignKey("alerts.id"), nullable=True)
    rule_name = Column(String(128), nullable=False)
    rule_version = Column(String(16), nullable=False, default="1.0")
    severity = Column(String(16), nullable=False)
    evidence = Column(JSON, nullable=True)
    triggered_at = Column(DateTime(timezone=True), nullable=False, default=_now)

    event = relationship("Event", foreign_keys=[event_id])


# ── ATT&CK ────────────────────────────────────────────────────────────────────

class AttackTechnique(Base):
    """ATT&CK technique entries from the vendored dataset."""
    __tablename__ = "attack_techniques"

    id = Column(String(36), primary_key=True, default=_uuid)
    technique_id = Column(String(32), unique=True, nullable=False, index=True)
    name = Column(String(256), nullable=False)
    tactic = Column(String(128), nullable=False)
    description = Column(Text, nullable=True)
    url = Column(String(512), nullable=True)
    dataset_version = Column(String(64), nullable=False)
    dataset_date = Column(String(32), nullable=False)


class IncidentTechnique(Base):
    """Mapping of an incident to an ATT&CK technique, with evidence."""
    __tablename__ = "incident_techniques"

    id = Column(String(36), primary_key=True, default=_uuid)
    incident_id = Column(String(36), ForeignKey("incidents.id"), nullable=False, index=True)
    technique_id = Column(String(32), nullable=False, index=True)  # e.g. T1110.001
    detection_rule = Column(String(128), nullable=True)
    evidence = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_now)

    incident = relationship("Incident", back_populates="techniques")


# ── Threat Intelligence ────────────────────────────────────────────────────────

class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id = Column(String(36), primary_key=True, default=_uuid)
    indicator = Column(String(512), nullable=False)
    indicator_type = Column(String(32), nullable=False)  # ip, domain, url, hash, cve
    source = Column(String(128), nullable=False)
    confidence = Column(Integer, nullable=False, default=50)  # 0-100
    first_seen = Column(DateTime(timezone=True), nullable=True)
    last_seen = Column(DateTime(timezone=True), nullable=True)
    tags = Column(JSON, nullable=True)
    description = Column(Text, nullable=True)
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_now)

    __table_args__ = (
        Index("ix_ti_indicator_type", "indicator", "indicator_type"),
    )


# ── Response Actions ───────────────────────────────────────────────────────────

class ResponseAction(Base):
    __tablename__ = "response_actions"

    id = Column(String(36), primary_key=True, default=_uuid)
    incident_id = Column(String(36), ForeignKey("incidents.id"), nullable=True, index=True)
    source_ip = Column(String(45), nullable=True)
    action_type = Column(String(64), nullable=False)  # rate_limit, block, unblock, close, note
    reason = Column(String(512), nullable=True)
    triggered_by = Column(String(32), nullable=False, default="auto")  # auto or analyst user_id
    approved_by = Column(String(36), nullable=True)
    executed_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    metadata_ = Column("metadata", JSON, nullable=True)

    incident = relationship("Incident", back_populates="response_actions")


# ── Blocked Sources ────────────────────────────────────────────────────────────

class BlockedSource(Base):
    __tablename__ = "blocked_sources"

    id = Column(String(36), primary_key=True, default=_uuid)
    source_ip = Column(String(45), nullable=False, unique=True, index=True)
    reason = Column(String(512), nullable=False)
    rule_name = Column(String(128), nullable=True)
    incident_id = Column(String(36), nullable=True)
    blocked_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True)


# ── Audit Logs ────────────────────────────────────────────────────────────────

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String(36), primary_key=True, default=_uuid)
    user_id = Column(String(36), ForeignKey("users.id"), nullable=True, index=True)
    action = Column(String(128), nullable=False)
    target_type = Column(String(64), nullable=True)
    target_id = Column(String(36), nullable=True)
    detail = Column(JSON, nullable=True)
    source_ip = Column(String(45), nullable=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=_now, index=True)

    user = relationship("User", back_populates="audit_logs")


# ── REDLAB Runs ───────────────────────────────────────────────────────────────

class RedlabRun(Base):
    __tablename__ = "redlab_runs"

    id = Column(String(36), primary_key=True, default=_uuid)
    scenario = Column(String(128), nullable=False)
    target_url = Column(String(512), nullable=False)
    source_ip = Column(String(45), nullable=True)
    events_sent = Column(Integer, nullable=False, default=0)
    events_detected = Column(Integer, nullable=False, default=0)
    events_blocked = Column(Integer, nullable=False, default=0)
    status = Column(String(32), nullable=False, default="running")  # running/complete/stopped
    started_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    ended_at = Column(DateTime(timezone=True), nullable=True)
    metadata_ = Column("metadata", JSON, nullable=True)


# ── Terms Acceptances ─────────────────────────────────────────────────────────

class TermsAcceptance(Base):
    __tablename__ = "terms_acceptances"

    id = Column(String(36), primary_key=True, default=_uuid)
    terms_version = Column(String(32), nullable=False)
    source_ip = Column(String(45), nullable=False)
    user_agent = Column(String(512), nullable=True)
    context = Column(String(32), nullable=False)  # "redlab" or "defense_center"
    accepted_at = Column(DateTime(timezone=True), nullable=False, default=_now)
