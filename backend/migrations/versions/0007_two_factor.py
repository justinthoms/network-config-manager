# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Add two-step sign-in columns to users.

Revision ID: 0007_two_factor
Revises: 0006_api_keys
"""
import sqlalchemy as sa
from alembic import op

revision = "0007_two_factor"
down_revision = "0006_api_keys"
branch_labels = None
depends_on = None


def upgrade():
    have = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("users")}
    for col in (sa.Column("totp_secret", sa.Text), sa.Column("totp_enabled_at", sa.DateTime),
                sa.Column("totp_last_step", sa.Integer), sa.Column("totp_recovery", sa.Text)):
        if col.name not in have:
            op.add_column("users", col)


def downgrade():
    raise NotImplementedError
