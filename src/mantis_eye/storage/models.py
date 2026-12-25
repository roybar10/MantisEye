"""Database tables for incidents and their history. Only portable column
types are used, so a later move to PostgreSQL stays manageable. Attackers have
no table: they are derived from attacks by (interface, attacker_mac)."""

from sqlalchemy import JSON, ForeignKey
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Shared registry of all tables, which Alembic compares to the database."""


class AttackRow(Base):
    """Current state of one incident, updated in place. confirmed_at is set
    once and never cleared, so it survives the ongoing and decayed statuses."""

    __tablename__ = "attacks"

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str]
    interface: Mapped[str]
    attacker_mac: Mapped[str]
    victim_mac: Mapped[str]
    status: Mapped[str]
    count: Mapped[int]
    first_seen: Mapped[float]
    last_seen: Mapped[float]
    confirmed_at: Mapped[float | None]
    claimed_ips: Mapped[list] = mapped_column(JSON)
    check_counts: Mapped[dict] = mapped_column(JSON)
    details: Mapped[dict] = mapped_column(JSON)


class AttackEventRow(Base):
    """One timeline entry, such as a status change or a check firing for the
    first time. Rows are only added, never updated."""

    __tablename__ = "attack_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    attack_id: Mapped[int] = mapped_column(ForeignKey("attacks.id"))
    timestamp: Mapped[float]
    event: Mapped[str]
    detail: Mapped[str | None]