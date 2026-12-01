"""WebSocket progress feeds.

/ws/projects/{id} streams every job update for a project.
/ws/jobs/{id} streams updates for one job, starting with its current state.

Each message is JSON: {"type": "job", "job": <JobOut>}.
"""

import asyncio
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.db.models import JobRow, ProjectRow
from app.jobs.serialize import job_out

router = APIRouter()
CLOSE_NOT_FOUND = 4404


async def _stream(websocket: WebSocket, topic: str, initial: dict[str, Any] | None) -> None:
    hub = websocket.app.state.hub
    await websocket.accept()
    if initial is not None:
        await websocket.send_json(initial)
    queue = hub.subscribe(topic)

    async def forward() -> None:
        while True:
            await websocket.send_json(await queue.get())

    async def watch_for_disconnect() -> None:
        while True:
            await websocket.receive_text()  # clients send nothing; this detects a close

    sender = asyncio.create_task(forward())
    receiver = asyncio.create_task(watch_for_disconnect())
    try:
        await asyncio.wait({sender, receiver}, return_when=asyncio.FIRST_COMPLETED)
    except WebSocketDisconnect:
        pass
    finally:
        sender.cancel()
        receiver.cancel()
        hub.unsubscribe(topic, queue)


@router.websocket("/ws/projects/{project_id}")
async def project_feed(websocket: WebSocket, project_id: str) -> None:
    async with websocket.app.state.sessions() as session:
        exists = await session.get(ProjectRow, project_id) is not None
    if not exists:
        await websocket.close(code=CLOSE_NOT_FOUND)
        return
    await _stream(websocket, f"project:{project_id}", initial=None)


@router.websocket("/ws/jobs/{job_id}")
async def job_feed(websocket: WebSocket, job_id: str) -> None:
    async with websocket.app.state.sessions() as session:
        row = await session.get(JobRow, job_id)
        snapshot = {"type": "job", "job": job_out(row).model_dump()} if row is not None else None
    if snapshot is None:
        await websocket.close(code=CLOSE_NOT_FOUND)
        return
    await _stream(websocket, f"job:{job_id}", initial=snapshot)
