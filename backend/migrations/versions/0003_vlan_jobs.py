# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Add vlan_jobs (VLAN provisioning).

Revision ID: 0003_vlan_jobs
Revises: 0002_device_protocol
"""
import sqlalchemy as sa
from alembic import op

revision = "0003_vlan_jobs"
down_revision = "0002_device_protocol"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    if "vlan_jobs" in sa.inspect(bind).get_table_names():
        return
    op.create_table(
        "vlan_jobs",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("vlan_id", sa.Integer, nullable=False),
        sa.Column("name", sa.String(64)),
        sa.Column("mode", sa.String(20), nullable=False, server_default="manual"),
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
