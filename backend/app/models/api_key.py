# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text
from app.core.database import Base
from app.core.timeutil import utcnow


class ApiKey(Base):
    """A read-only key other applications use to read NCM data over /api/v1.
    Only a SHA-256 hash of the key is stored; the key itself is shown once."""
    __tablename__ = "api_keys"
    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    prefix = Column(String(16), nullable=False, index=True)          # first characters, to recognise a key
    key_hash = Column(String(64), nullable=False, unique=True)
    scopes = Column(Text, nullable=False, default="[]")               # JSON list
    secrets = Column(Boolean, nullable=False, default=False)          # configs with passwords and keys (Super Admin only)
    allowed_ips = Column(Text, nullable=True)                         # comma-separated IPs / CIDRs; empty = any
    created_by = Column(String(100), nullable=True)
    created_at = Column(DateTime, default=utcnow)
    expires_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    revoked_by = Column(String(100), nullable=True)
    last_used_at = Column(DateTime, nullable=True)
    last_used_ip = Column(String(64), nullable=True)
    use_count = Column(Integer, nullable=False, default=0)
