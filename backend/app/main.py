import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app import __version__
from app.api import analysis as analysis_api
from app.api import code as code_api
from app.api import compare as compare_api
from app.api import discovery as discovery_api
from app.api import exports as exports_api
from app.api import graph as graph_api
from app.api import intelligence as intelligence_api
from app.api import routes, sbom as sbom_api, ws
from app.config import Settings, get_settings
from app.db.base import make_engine, make_sessionmaker
from app.db.migrate import upgrade_to_head
from app.jobs.analysis import AnalysisService
from app.jobs.compare import ComparisonService
from app.jobs.discovery import DiscoveryService
from app.jobs.exports import ExportService
from app.jobs.inventory import InventoryService
from app.jobs.runner import JobRunner
from app.storage.files import FileStore
from app.tools.registry import discover_tools
from app.websocket.hub import Hub


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        # Migrations run in a worker thread: Alembic starts its own event loop.
        await asyncio.to_thread(upgrade_to_head, settings.database_url)
        engine = make_engine(settings.database_url)
        sessions = make_sessionmaker(engine)
        files = FileStore(settings.data_dir)
        hub = Hub()
        runner = JobRunner(sessions, hub, files, workers=settings.job_workers)
        discovery = DiscoveryService(settings, runner)
        analysis = AnalysisService(settings, runner)
        compare = ComparisonService(settings, runner, analysis)
        inventory = InventoryService(settings, runner, analysis)
        exports = ExportService(settings, runner, analysis, lambda: [t.__dict__ for t in discover_tools(discovery.binwalk, analysis.ghidra)])
        app.state.settings = settings
        app.state.engine = engine
        app.state.sessions = sessions
        app.state.files = files
        app.state.hub = hub
        app.state.runner = runner
        app.state.discovery = discovery
        app.state.analysis = analysis
        app.state.compare = compare
        app.state.inventory = inventory
        app.state.exports = exports
        await runner.start()
        try:
            yield
        finally:
            await runner.stop()
            await engine.dispose()

    app = FastAPI(title="Firmware Playground API", version=__version__, lifespan=lifespan)
    app.include_router(routes.router)
    app.include_router(discovery_api.router)
    app.include_router(analysis_api.router)
    app.include_router(code_api.router)
    app.include_router(intelligence_api.router)
    app.include_router(graph_api.router)
    app.include_router(compare_api.router)
    app.include_router(sbom_api.router)
    app.include_router(exports_api.router)
    app.include_router(ws.router)
    return app
