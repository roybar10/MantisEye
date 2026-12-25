"""add attackers view

Revision ID: 84125124a8f3
Revises: 2930c59d1829
Create Date: 2026-12-25 23:37:34.322837

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '84125124a8f3'
down_revision: Union[str, Sequence[str], None] = '2930c59d1829'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create the attackers view. Attackers are derived from attacks on every
    read, so there is no second copy of the data to keep in sync."""
    op.execute("""
        CREATE VIEW attackers AS
        SELECT interface, attacker_mac,
               min(first_seen) AS first_seen,
               max(status = 'ongoing') AS is_ongoing,
               max(confirmed_at IS NOT NULL) AS is_confirmed
        FROM attacks
        GROUP BY interface, attacker_mac
    """)


def downgrade() -> None:
    """Drop the view. No data is lost, since it all lives in attacks."""
    op.execute("DROP VIEW attackers")