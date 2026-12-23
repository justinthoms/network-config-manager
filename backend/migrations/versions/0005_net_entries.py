# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Add net_entries (MAC and ARP tables for MAC / IP tracking).

Revision ID: 0005_net_entries
Revises: 0004_port_jobs
"""
import sqlalchemy as sa
from alembic import op

revision = "0005_net_entries"
down_revision = "0004_port_jobs"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    if "net_entries" in sa.inspect(bind).get_table_names():
        return
    op.create_table(
        "net_entries",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("device_id", sa.Integer, nullable=False, index=True),
        sa.Column("kind", sa.String(3), nullable=False),
        sa.Column("mac", sa.String(12), nullable=False, index=True),
        sa.Column("ip", sa.String(45), index=True),
        sa.Column("port", sa.String(100)),
        sa.Column("vlan", sa.String(40)),
        sa.Column("first_seen", sa.DateTime),
        sa.Column("last_seen", sa.DateTime),
    )


def downgrade():
    raise NotImplementedError
