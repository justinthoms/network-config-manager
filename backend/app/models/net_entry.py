# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

from sqlalchemy import Column, DateTime, Integer, String
from app.core.database import Base


class NetEntry(Base):
    """One line of a device's MAC table (kind=mac) or ARP table (kind=arp), as last read."""
    __tablename__ = "net_entries"
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, nullable=False, index=True)
    kind = Column(String(3), nullable=False)          # mac | arp
    mac = Column(String(12), nullable=False, index=True)
    ip = Column(String(45), nullable=True, index=True)
    port = Column(String(100), nullable=True)
    vlan = Column(String(40), nullable=True)
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
