"""Filesystem layout for project data. Originals are stored read-only and never rewritten."""

import os
import shutil
import stat
from pathlib import Path, PurePosixPath

FIRMWARE_DIR = "firmware"
ORIGINAL_NAME = "original.bin"
ORIGINAL_RELPATH = f"{FIRMWARE_DIR}/{ORIGINAL_NAME}"
ARTIFACTS_DIR = "artifacts"
WORK_DIR = "work"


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

    def clear_derived(self, project_id: str) -> None:
        """Removes extracted artifacts and scratch space. The original firmware is untouched."""
        for name in (ARTIFACTS_DIR, WORK_DIR):
            target = self.project_dir(project_id) / name
            if target.exists():
                # Stored blobs are read-only; make them deletable first.
                for dirpath, _, filenames in os.walk(target):
                    os.chmod(dirpath, stat.S_IRWXU)
                    for filename in filenames:
                        path = Path(dirpath) / filename
                        if not path.is_symlink():
                            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
                shutil.rmtree(target)

    def resolve(self, project_id: str, storage_path: str) -> Path:
        """Absolute path of a stored artifact. Refuses anything that would leave the project directory."""
        base = self.project_dir(project_id).resolve()
        target = (base / storage_path).resolve()
        if base not in target.parents:
            raise ValueError("storage path escapes the project directory")
        return target


def display_name(raw: str | None) -> str:
    """Keeps only the last path component, so client input can never escape the project directory."""
    if raw:
        candidate = PurePosixPath(raw.replace("\\", "/")).name
        cleaned = "".join(ch for ch in candidate if ch.isprintable())[:255].strip()
        if cleaned and cleaned not in (".", ".."):
            return cleaned
    return "firmware.bin"
