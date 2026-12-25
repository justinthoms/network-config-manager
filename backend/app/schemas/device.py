# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

import re
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field


def _host(v: str) -> str:
    v = v.strip()
    if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.\-_:%]{0,253}[A-Za-z0-9])?", v):
        raise ValueError("Management address must be an IP address or a host name")
    return v


def _line(v: str) -> str:
    v = v.strip()
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError("Control characters are not allowed")
    return v


def _name(v: str) -> str:
    v = _line(v)
    if not v or v in (".", "..") or re.search(r"[/\\<>\"'`]", v):
        raise ValueError("Hostname is empty or has characters that are not allowed (/ \\ < > quotes)")
    return v


Host = Annotated[str, Field(min_length=1, max_length=255), AfterValidator(_host)]
Name = Annotated[str, Field(min_length=1, max_length=255), AfterValidator(_name)]
Line = Annotated[str, Field(max_length=100), AfterValidator(_line)]
Secret = Annotated[str, Field(max_length=500)]

class DeviceCreate(BaseModel):
    hostname: Name
    management_ip: Host
    vendor: Line
    model: Line | None = None
    username: Line
    password: Secret
    ssh_port: int = Field(default=22, ge=1, le=65535)
    protocol: str = "ssh"
    site: Line = "DEFAULT"

class DeviceUpdate(BaseModel):
    hostname: Name | None = None
    management_ip: Host | None = None
    vendor: Line | None = None
    model: Line | None = None
    username: Line | None = None
    password: Secret | None = None
    ssh_port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = None
    site: Line | None = None
    enabled: bool | None = None

class DeviceOut(BaseModel):
    id: int
    hostname: str
    management_ip: str
    vendor: str
    model: str | None
    username: str
    ssh_port: int
    protocol: str
    site: str
    enabled: bool
    host_key: str | None = None      # SSH key: "trusted", "changed" or not seen yet
    model_config = ConfigDict(from_attributes=True)
