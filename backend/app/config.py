from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration, read from `FP_*` environment variables."""

    model_config = SettingsConfigDict(env_prefix="FP_", env_file=".env", extra="ignore")

    database_url: str = "postgresql+asyncpg://postgres:postgres@127.0.0.1:5432/fp_dev"
    data_dir: Path = Path("data")
    max_upload_bytes: int = 512 * 1024 * 1024
    job_workers: int = 2


@lru_cache
def get_settings() -> Settings:
    return Settings()
