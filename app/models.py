import uuid
from datetime import datetime, timedelta
from sqlalchemy import (
    UUID, Boolean, Column, DateTime, Integer, String, Text, func
)
from sqlalchemy.orm import DeclarativeBase
from .database import Base


# ---------- Users ----------
class User(Base):
    __tablename__ = "users"
    __allow_unmapped__ = True

    id: uuid.UUID = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, nullable=False)
    nickname: str = Column(String(128), nullable=False, default="")
    source: str = Column(String(64), nullable=False, default="play-rock.ru")
    telegram_id: int = Column(Integer, nullable=True, unique=True)
    created_at: datetime = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


# ---------- API Keys ----------
class ApiKey(Base):
    __tablename__ = "api_keys"
    __allow_unmapped__ = True

    id: uuid.UUID = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, nullable=False)
    key_prefix: str = Column(String(16), nullable=False, default="tm_live")
    key_hash: str = Column(String(64), nullable=False)
    user_id = Column(UUID(as_uuid=True), nullable=False)
    limit_type = Column(String(16), nullable=False, default="unlimited")
    token_limit = Column(Integer, nullable=True)
    tokens_used = Column(Integer, nullable=False, default=0)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    status = Column(String(16), nullable=False, default="active")
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    onboarding_sent = Column(Boolean, nullable=False, default=False)
    models_allowed = Column(String(500), nullable=True)


# ---------- Key Usage History ----------
class KeyUsage(Base):
    __tablename__ = "key_usage"
    __allow_unmapped__ = True

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, nullable=False)
    key_id = Column(UUID(as_uuid=True), nullable=False)
    user_id = Column(UUID(as_uuid=True), nullable=False)
    model = Column(String(100), nullable=False, default="unknown")
    input_tokens = Column(Integer, nullable=False, default=0)
    output_tokens = Column(Integer, nullable=False, default=0)
    total_tokens = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


# ---------- Audit Log ----------
class AuditLog(Base):
    __tablename__ = "audit_log"
    __allow_unmapped__ = True

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, nullable=False)
    actor = Column(String(32), nullable=False, default="admin")
    action = Column(String(64), nullable=False)
    target_key_id = Column(UUID(as_uuid=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


# ---------- Notifications Queue ----------
class NotificationQueue(Base):
    __tablename__ = "notification_queue"
    __allow_unmapped__ = True

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, nullable=False)
    key_id = Column(UUID(as_uuid=True), nullable=False)
    user_id = Column(UUID(as_uuid=True), nullable=False)
    type = Column(String(32), nullable=False)  # expiring_2d, tokens_5pct, tokens_exhausted, expired
    sent = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


# ---------- Provider Keys (задел) ----------
class ProviderKey(Base):
    __tablename__ = "provider_keys"
    __allow_unmapped__ = True

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, nullable=False)
    provider = Column(String(32), nullable=False, default="openai")
    key_type = Column(String(16), nullable=False, default="oauth")
    key_hash = Column(String(64), nullable=False)
    status = Column(String(16), nullable=False, default="active")
    token_limit = Column(Integer, nullable=True)
    tokens_used = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    last_checked_at = Column(DateTime(timezone=True), nullable=True, server_default=func.now())
