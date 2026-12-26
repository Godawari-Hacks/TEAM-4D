"""SQLAlchemy declarative base for database models."""

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Base metadata used by Alembic and the application ORM."""
