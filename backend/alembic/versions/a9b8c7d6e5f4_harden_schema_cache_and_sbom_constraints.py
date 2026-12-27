"""harden analysis_cache, findings.source, and sbom_vulnerabilities constraints

Revision ID: a9b8c7d6e5f4
Revises: f6a7b8c9d0e1
Create Date: 2026-03-01 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "a9b8c7d6e5f4"
down_revision: Union[str, None] = "f6a7b8c9d0e1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Deduplicate any NULL binary_sha256 cache entries, backfill to '',
    #    enforce NOT NULL, and widen operation for long mangled Ghidra symbols.
    op.execute(
        """
        DELETE FROM analysis_cache
        WHERE id NOT IN (
            SELECT DISTINCT ON (firmware_id, COALESCE(binary_sha256, ''), operation) id
            FROM analysis_cache
            ORDER BY firmware_id, COALESCE(binary_sha256, ''), operation, created_at DESC
        )
        """
    )
    op.execute("UPDATE analysis_cache SET binary_sha256 = '' WHERE binary_sha256 IS NULL")
    op.alter_column(
        "analysis_cache",
        "binary_sha256",
        existing_type=sa.String(length=64),
        nullable=False,
        server_default="",
    )
    op.alter_column(
        "analysis_cache",
        "operation",
        existing_type=sa.String(length=100),
        type_=sa.String(length=255),
        existing_nullable=False,
    )

    # 2. Align findings.source nullability with ORM model
    op.execute("UPDATE findings SET source = 'manual' WHERE source IS NULL")
    op.alter_column(
        "findings",
        "source",
        existing_type=sa.String(length=50),
        nullable=False,
        server_default="manual",
    )

    # 3. Align sbom_vulnerabilities.resolved_at to timezone-aware UTC and
    #    add unique index on (component_id, cve_id) after deduplication.
    op.execute(
        """
        ALTER TABLE sbom_vulnerabilities
        ALTER COLUMN resolved_at TYPE TIMESTAMP WITH TIME ZONE
        USING resolved_at AT TIME ZONE 'UTC'
        """
    )
    op.execute(
        """
        DELETE FROM sbom_vulnerabilities
        WHERE id NOT IN (
            SELECT DISTINCT ON (component_id, cve_id) id
            FROM sbom_vulnerabilities
            ORDER BY component_id, cve_id, created_at DESC
        )
        """
    )
    op.create_index(
        "uq_sbom_vulns_component_cve",
        "sbom_vulnerabilities",
        ["component_id", "cve_id"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("uq_sbom_vulns_component_cve", table_name="sbom_vulnerabilities")
    op.execute(
        """
        ALTER TABLE sbom_vulnerabilities
        ALTER COLUMN resolved_at TYPE TIMESTAMP WITHOUT TIME ZONE
        USING resolved_at AT TIME ZONE 'UTC'
        """
    )
    op.alter_column(
        "findings",
        "source",
        existing_type=sa.String(length=50),
        nullable=True,
        server_default="manual",
    )
    op.alter_column(
        "analysis_cache",
        "operation",
        existing_type=sa.String(length=255),
        type_=sa.String(length=100),
        existing_nullable=False,
    )
    op.alter_column(
        "analysis_cache",
        "binary_sha256",
        existing_type=sa.String(length=64),
        nullable=True,
        server_default=None,
    )
