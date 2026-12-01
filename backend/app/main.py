from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api import routes, ws
from app.config import Settings, get_settings
from app.db.base import Base, make_engine, make_sessionmaker
from app.db import models  # noqa: F401  (registers tables on Base.metadata)
from app.jobs.runner import JobRunner
from app.storage.files import FileStore
from app.websocket.hub import Hub


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = make_engine(settings.database_url)
        async with engine.begin() as connection:
            # Schema is created on startup. Alembic migrations come with the first schema change.
            await connection.run_sync(Base.metadata.create_all)
        sessions = make_sessionmaker(engine)
        files = FileStore(settings.data_dir)
        hub = Hub()
        runner = JobRunner(sessions, hub, files, workers=settings.job_workers)
        app.state.settings = settings
        app.state.engine = engine
        app.state.sessions = sessions
        app.state.files = files
        app.state.hub = hub
        app.state.runner = runner
        await runner.start()
        try:
            yield
        finally:
            await runner.stop()
            await engine.dispose()

    app = FastAPI(title="Firmware Playground API", version="0.1.0", lifespan=lifespan)
    app.include_router(routes.router)
    app.include_router(ws.router)
    return app
