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

    # Phase 2 discovery. Limits protect the host from hostile firmware (spec section 36).
    auto_discovery: bool = True
    signatures_dir: Path | None = None
    discovery_max_depth: int = 8
    discovery_max_artifacts: int = 20000
    discovery_max_bytes: int = 2 * 1024 * 1024 * 1024
    discovery_timeout_s: int = 1800
    extractor_memory_bytes: int = 1024 * 1024 * 1024
    extractor_cpu_s: int = 120
    extractor_wall_s: int = 300
    extractor_max_file_bytes: int = 512 * 1024 * 1024
    binwalk_enabled: bool = True
    binwalk_extract: bool = True
    binwalk_path: str | None = None

    # Phase 3 binary analysis. Analyzers run in sandboxed worker processes with these limits.
    auto_analysis: bool = True
    analysis_memory_bytes: int = 2 * 1024 * 1024 * 1024
    analysis_cpu_s: int = 120
    analysis_task_timeout_s: int = 180
    analysis_max_result_bytes: int = 64 * 1024 * 1024
    analysis_auto_max_artifacts: int = 5000

    # Phase 4 reverse engineering. Ghidra is optional; it runs headless in a dedicated worker lane.
    ghidra_enabled: bool = True
    ghidra_install_dir: Path | None = None
    ghidra_java_home: Path | None = None
    ghidra_workers: int = 1
    ghidra_max_memory: str = "2G"
    ghidra_cpus: int = 2
    ghidra_timeout_s: int = 1800
    ghidra_analysis_timeout_s: int = 1200
    ghidra_max_output_bytes: int = 256 * 1024 * 1024
    # Run Ghidra automatically on ELF executables after discovery (off by default: it is slow).
    ghidra_auto: bool = False
    ghidra_auto_max: int = 25

    # Phase 7 advanced research. Emulation and GDB run only in the isolated research worker
    # (`python -m app.research.worker`, the `research-worker` Compose service). The API talks to it through
    # this shared spool directory and refuses research jobs while the worker is missing or not isolated.
    research_enabled: bool = True
    research_spool: Path | None = None  # default: <data_dir>/research-spool
    research_workers: int = 1
    research_heartbeat_max_age_s: int = 15
    research_emulate_timeout_s: int = 30
    research_emulate_max_timeout_s: int = 600
    research_memory_bytes: int = 1 << 30
    research_rootfs_max_entries: int = 50000
    research_rootfs_max_bytes: int = 1 << 30
    research_max_result_bytes: int = 64 * 1024 * 1024
    research_trace_events: int = 20000
    # Phase 6 comparison. Diffs that read firmware bytes run in the analysis sandbox with the limits above.
    # Modified executables whose functions are compared automatically, per comparison (more can be diffed on demand).
    compare_max_binaries: int = 50
    # Largest file the binary diff accepts, per side.
    compare_max_file_bytes: int = 1024 * 1024 * 1024


@lru_cache
def get_settings() -> Settings:
    return Settings()
