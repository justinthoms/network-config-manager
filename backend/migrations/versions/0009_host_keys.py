# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Store the trusted SSH host keys of each device, and a new key that waits for an Admin.

Revision ID: 0009_host_keys
Revises: 0008_config_state
"""
import sqlalchemy as sa
from alembic import op

revision = "0009_host_keys"
down_revision = "0008_config_state"
branch_labels = None
depends_on = None


def upgrade():
    have = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("devices")}
    for name in ("host_keys", "host_key_new"):
        if name not in have:
            op.add_column("devices", sa.Column(name, sa.Text))


def downgrade():
    raise NotImplementedError
