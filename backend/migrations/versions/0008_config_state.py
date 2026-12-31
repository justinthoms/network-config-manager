# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Store who last edited a device, and unsaved changes, with each backup.

Revision ID: 0008_config_state
Revises: 0007_two_factor
"""
import sqlalchemy as sa
from alembic import op

revision = "0008_config_state"
down_revision = "0007_two_factor"
branch_labels = None
depends_on = None


def upgrade():
    have = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("backups")}
    if "state" not in have:
        op.add_column("backups", sa.Column("state", sa.Text))


def downgrade():
    raise NotImplementedError
