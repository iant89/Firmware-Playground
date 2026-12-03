"""Loads a project's inventory from the database and builds an SBOM document from it."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import __version__
from app.db.models import ArtifactRow, ComponentRow, ComponentVulnerabilityRow, InventoryRow, ProjectRow, VulnerabilityRow
from app.sbom.formats import cyclonedx, spdx

SBOM_FORMATS = ("cyclonedx", "spdx")


class NoInventory(LookupError):
    pass


def component_dict(c: ComponentRow) -> dict[str, Any]:
    return {
        "id": c.id, "name": c.name, "version": c.version, "product": c.product, "kind": c.kind, "cpe": c.cpe, "purl": c.purl,
        "confidence": c.confidence, "licenses": c.licenses or [], "evidence": c.evidence or [], "details": c.details or {},
        "primary_artifact_id": c.primary_artifact_id,
    }  # fmt: skip


async def sbom_document(session: AsyncSession, project_id: str, fmt: str) -> dict[str, Any]:
    project = await session.get(ProjectRow, project_id)
    if project is None:
        raise LookupError(project_id)
    inv = await session.get(InventoryRow, project_id)
    if inv is None:
        raise NoInventory("the component inventory has not been built yet")
    root = await session.get(ArtifactRow, project.firmware_artifact_id) if project.firmware_artifact_id else None
    firmware = None
    if root is not None:
        firmware = {"name": root.name, "sha256": root.sha256, "sha1": root.sha1, "md5": root.md5, "size": root.size, "architecture": root.architecture}
    comps = [component_dict(c) for c in (await session.scalars(select(ComponentRow).where(ComponentRow.project_id == project_id).order_by(ComponentRow.name, ComponentRow.version, ComponentRow.id))).all()]
    p = {"id": project.id, "name": project.name}
    i = {"digest": inv.digest, "built_at": inv.built_at}
    if fmt == "spdx":
        return spdx(project=p, firmware=firmware, inventory=i, components=comps, tool_version=__version__)
    links = (
        await session.execute(
            select(ComponentVulnerabilityRow, VulnerabilityRow)
            .join(VulnerabilityRow, ComponentVulnerabilityRow.vulnerability_id == VulnerabilityRow.id)
            .where(ComponentVulnerabilityRow.project_id == project_id)
            .order_by(VulnerabilityRow.cve_id)
        )
    ).all()
    vulns = [
        {"component_id": link.component_id, "cve_id": v.cve_id, "summary": v.summary, "score": v.score, "severity": v.severity, "vector": v.vector,
         "cwes": v.cwes or [], "references": v.references or [], "published": v.published, "matched_range": link.matched_range}
        for link, v in links
    ]  # fmt: skip
    return cyclonedx(project=p, firmware=firmware, inventory=i, components=comps, vulnerabilities=vulns, tool_version=__version__)
