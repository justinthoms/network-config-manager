# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

PERMISSIONS = {
    "dashboard.view",
    "devices.view", "devices.create", "devices.edit", "devices.delete", "devices.test", "devices.credentials",
    "backups.view", "backups.run", "backups.download", "backups.delete", "backups.diff",
    "schedules.view", "schedules.create", "schedules.edit", "schedules.delete",
    "files.view",
    "cloud.view", "cloud.sync", "cloud.manage",
    "ai.view", "ai.run", "ai.manage",
    "health.view", "health.run", "health.manage",
    "users.view", "users.create", "users.edit", "users.delete",
    "audit.view", "security.view",
    "system.view", "system.update",
    "vlan.view", "vlan.discover", "vlan.plan", "vlan.push", "vlan.manage",
    "ports.change",
    "api.manage", "alerts.manage",
}

ROLE_PERMISSIONS = {
    "super_admin": PERMISSIONS,
    "admin": {
        "dashboard.view",
        "devices.view", "devices.create", "devices.edit", "devices.delete", "devices.test", "devices.credentials",
        "backups.view", "backups.run", "backups.download", "backups.delete", "backups.diff",
        "schedules.view", "schedules.create", "schedules.edit", "schedules.delete",
        "files.view",
        "cloud.view", "cloud.sync", "cloud.manage",
        "ai.view", "ai.run", "ai.manage",
        "health.view", "health.run", "health.manage",
        "users.view", "users.create", "users.edit",
        "audit.view", "security.view", "system.view",
        "vlan.view", "vlan.discover",
        "api.manage", "alerts.manage",
    },
    "operator": {
        "dashboard.view",
        "devices.view", "devices.create", "devices.edit", "devices.test",
        "backups.view", "backups.run", "backups.download", "backups.diff",
        "schedules.view", "schedules.create", "schedules.edit",
        "files.view",
        "cloud.view", "cloud.sync",
        "ai.view", "ai.run",
        "health.view", "health.run",
        "vlan.view", "vlan.discover",
    },
    "viewer": {
        "dashboard.view", "devices.view", "backups.view", "backups.diff", "schedules.view",
        "files.view", "cloud.view", "ai.view", "health.view", "vlan.view",
    },
}
ROLES = ROLE_PERMISSIONS

# Anything that changes a device's configuration is for Super Admins only, whatever
# the permission table says (checked again at the point of use).
NETWORK_CHANGE = {"vlan.plan", "vlan.push", "vlan.manage", "ports.change"}


def has_permission(role: str, permission: str) -> bool:
    if permission in NETWORK_CHANGE and role != "super_admin":
        return False
    return permission in ROLE_PERMISSIONS.get(role, set())
