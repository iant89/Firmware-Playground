import asyncio
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app.config import Settings
from app.db import models  # noqa: F401
from app.db.base import Base
from app.main import create_app

TEST_DATABASE_URL = os.environ.get(
    "FP_TEST_DATABASE_URL", "postgresql+asyncpg://postgres:postgres@127.0.0.1:5432/fp_test"
)


async def _reset_schema() -> None:
    engine = create_async_engine(TEST_DATABASE_URL)
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.drop_all)
        await connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    await engine.dispose()


@pytest.fixture(autouse=True)
def clean_database() -> None:
    """Every test starts with an empty schema."""
    asyncio.run(_reset_schema())


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        database_url=TEST_DATABASE_URL,
        data_dir=tmp_path / "data",
        max_upload_bytes=1024 * 1024,
        job_workers=2,
        # Tests that need Binwalk turn it on themselves, so results do not depend on the host.
        binwalk_enabled=False,
    )


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings)) as test_client:
        yield test_client


@pytest.fixture
def sample_image() -> bytes:
    data = bytearray(b"\xff" * 0x3000)
    data[0x100:0x104] = b"\x27\x05\x19\x56"
    data[0x1000:0x1004] = b"hsqs"
    return bytes(data)
