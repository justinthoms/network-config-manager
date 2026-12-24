# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Add api_keys (read-only API for other applications).

Revision ID: 0006_api_keys
Revises: 0005_net_entries
"""
import sqlalchemy as sa
from alembic import op

revision = "0006_api_keys"
down_revision = "0005_net_entries"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    if "api_keys" in sa.inspect(bind).get_table_names():
        return
    op.create_table(
        "api_keys",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("prefix", sa.String(16), nullable=False, index=True),
        sa.Column("key_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("scopes", sa.Text, nullable=False, server_default="[]"),
        sa.Column("secrets", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("allowed_ips", sa.Text),
        sa.Column("created_by", sa.String(100)),
        sa.Column("created_at", sa.DateTime),
        sa.Column("expires_at", sa.DateTime),
        sa.Column("revoked_at", sa.DateTime),
        sa.Column("revoked_by", sa.String(100)),
        sa.Column("last_used_at", sa.DateTime),
        sa.Column("last_used_ip", sa.String(64)),
        sa.Column("use_count", sa.Integer, nullable=False, server_default="0"),
    )


def downgrade():
    raise NotImplementedError
