"""Filesystem layout for project data. Originals are stored read-only and never rewritten."""

import os
import stat
from pathlib import Path, PurePosixPath

FIRMWARE_DIR = "firmware"
ORIGINAL_NAME = "original.bin"
ORIGINAL_RELPATH = f"{FIRMWARE_DIR}/{ORIGINAL_NAME}"


class FileStore:
    def __init__(self, root: Path) -> None:
        self.root = root
        (root / "projects").mkdir(parents=True, exist_ok=True)

    def project_dir(self, project_id: str) -> Path:
        return self.root / "projects" / project_id

    def firmware_dir(self, project_id: str) -> Path:
        return self.project_dir(project_id) / FIRMWARE_DIR

    def part_path(self, project_id: str) -> Path:
        return self.firmware_dir(project_id) / "upload.part"

    def original_path(self, project_id: str) -> Path:
        return self.project_dir(project_id) / ORIGINAL_RELPATH

    def finalize_original(self, project_id: str) -> Path:
        """Moves the completed upload into place and makes it read-only."""
        target = self.original_path(project_id)
        os.replace(self.part_path(project_id), target)
        os.chmod(target, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        return target

    def remove_partial(self, project_id: str) -> None:
        self.part_path(project_id).unlink(missing_ok=True)


def display_name(raw: str | None) -> str:
    """Keeps only the last path component, so client input can never escape the project directory."""
    if raw:
        candidate = PurePosixPath(raw.replace("\\", "/")).name
        cleaned = "".join(ch for ch in candidate if ch.isprintable())[:255].strip()
        if cleaned and cleaned not in (".", ".."):
            return cleaned
    return "firmware.bin"
