# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

from sqlalchemy import Column, Integer, String, Text, DateTime
from app.core.database import Base
from app.core.timeutil import utcnow


class PortJob(Base):
    """A port configuration copy, move or swap on one device: the checked plan and what happened."""
    __tablename__ = "port_jobs"
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, nullable=False, index=True)
    op = Column(String(10), nullable=False)                          # copy | move | swap
    source = Column(String(100), nullable=False)
    target = Column(String(100), nullable=False)
    preview = Column(Text, nullable=False)                           # JSON from portops.plan()
    results = Column(Text, nullable=True)                            # JSON: push / rollback outcome
    status = Column(String(20), nullable=False, default="preview")   # preview | done | failed | verify_failed | rolled_back
    created_by = Column(String(100), nullable=True)
    created_at = Column(DateTime, default=utcnow)
    pushed_at = Column(DateTime, nullable=True)
    rolled_back_at = Column(DateTime, nullable=True)
