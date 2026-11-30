# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

from app.core.timeutil import utcnow
from sqlalchemy import Column, Integer, String, Text, DateTime
from app.core.database import Base


class VlanJob(Base):
    """A VLAN change: the checked plan (commands + rollback) and what happened when it was pushed."""
    __tablename__ = "vlan_jobs"
    id = Column(Integer, primary_key=True)
    vlan_id = Column(Integer, nullable=False)
    name = Column(String(64), nullable=True)
    mode = Column(String(20), nullable=False, default="manual")      # manual | auto
    preview = Column(Text, nullable=False)                           # JSON from vlanops.plan()
    results = Column(Text, nullable=True)                            # JSON per device
    status = Column(String(20), nullable=False, default="preview")   # preview | done | failed | verify_failed | rolled_back
    created_by = Column(String(100), nullable=True)
    created_at = Column(DateTime, default=utcnow)
    pushed_at = Column(DateTime, nullable=True)
    rolled_back_at = Column(DateTime, nullable=True)
