# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Add port_jobs (port configuration copy / move / swap).

Revision ID: 0004_port_jobs
Revises: 0003_vlan_jobs
"""
import sqlalchemy as sa
from alembic import op

revision = "0004_port_jobs"
down_revision = "0003_vlan_jobs"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    if "port_jobs" in sa.inspect(bind).get_table_names():
        return
    op.create_table(
        "port_jobs",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("device_id", sa.Integer, nullable=False, index=True),
        sa.Column("op", sa.String(10), nullable=False),
        sa.Column("source", sa.String(100), nullable=False),
        sa.Column("target", sa.String(100), nullable=False),
        sa.Column("preview", sa.Text, nullable=False),
        sa.Column("results", sa.Text),
        sa.Column("status", sa.String(20), nullable=False, server_default="preview"),
        sa.Column("created_by", sa.String(100)),
        sa.Column("created_at", sa.DateTime),
        sa.Column("pushed_at", sa.DateTime),
        sa.Column("rolled_back_at", sa.DateTime),
    )


def downgrade():
    raise NotImplementedError
