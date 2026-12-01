import asyncio

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import create_async_engine

from app.config import Settings
from app.db.base import Base
from app.db.migrate import downgrade_to_base, upgrade_to_head


async def _schema_diff(url: str) -> list:
    engine = create_async_engine(url)
    async with engine.connect() as connection:
        diff = await connection.run_sync(
            lambda sync: compare_metadata(
                MigrationContext.configure(sync, opts={"compare_type": True}), Base.metadata
            )
        )
    await engine.dispose()
    return diff


async def _table_names(url: str) -> set[str]:
    engine = create_async_engine(url)
    async with engine.connect() as connection:
        names = await connection.run_sync(lambda sync: set(inspect(sync).get_table_names()))
    await engine.dispose()
    return names


def test_head_matches_the_models(settings: Settings) -> None:
    upgrade_to_head(settings.database_url)
    assert asyncio.run(_schema_diff(settings.database_url)) == []


def test_upgrade_is_idempotent(settings: Settings) -> None:
    upgrade_to_head(settings.database_url)
    upgrade_to_head(settings.database_url)
    assert asyncio.run(_schema_diff(settings.database_url)) == []


def test_downgrade_to_base_removes_application_tables(settings: Settings) -> None:
    upgrade_to_head(settings.database_url)
    downgrade_to_base(settings.database_url)
    tables = asyncio.run(_table_names(settings.database_url))
    assert not ({"projects", "artifacts", "jobs"} & tables)
    upgrade_to_head(settings.database_url)  # and it comes back up cleanly
    assert asyncio.run(_schema_diff(settings.database_url)) == []
