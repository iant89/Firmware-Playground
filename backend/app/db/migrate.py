"""Runs Alembic migrations programmatically, so the app brings its schema up to date on startup."""

from pathlib import Path

from alembic import command
from alembic.config import Config

BACKEND_DIR = Path(__file__).resolve().parents[2]


def _alembic_config(database_url: str) -> Config:
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    # Escape "%" for ConfigParser, since database URLs can contain it.
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    return config


def upgrade_to_head(database_url: str) -> None:
    """Blocking. Call from a thread when an event loop is already running."""
    command.upgrade(_alembic_config(database_url), "head")


def downgrade_to_base(database_url: str) -> None:
    command.downgrade(_alembic_config(database_url), "base")
