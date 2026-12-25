# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text
from app.core.database import Base
from app.core.timeutil import utcnow

class Device(Base):
    __tablename__ = "devices"
    id = Column(Integer, primary_key=True)
    hostname = Column(String(255), unique=True, nullable=False, index=True)
    management_ip = Column(String(100), nullable=False)
    vendor = Column(String(50), nullable=False)
    model = Column(String(100), nullable=True)
    username = Column(String(100), nullable=False)
    password_encrypted = Column(String(500), nullable=False)
    ssh_port = Column(Integer, default=22)
    protocol = Column(String(10), nullable=False, default="ssh")   # "ssh" or "telnet"
    site = Column(String(100), default="DEFAULT")
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utcnow)
    # Added in v2.10 (services/hostkeys.py): trusted SSH keys, and a different key that waits for an Admin
    host_keys = Column(Text, nullable=True)
    host_key_new = Column(Text, nullable=True)

    @property
    def host_key(self):
        return "changed" if self.host_key_new else "trusted" if self.host_keys else None
