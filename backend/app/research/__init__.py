"""Phase 7 advanced research: emulation, dynamic analysis, GDB, syscall tracing and symbolic execution.

Everything here that runs hostile code lives in the research worker (`app.research.worker`), a
separate process meant to run in its own container with no network, no capabilities, a read-only
view of the project data and its own resource limits (spec sections 36 and 47). The API never runs
QEMU, GDB or angr itself: it writes requests into a spool directory shared with the worker and reads
the results back (`app.research.spool`). See docs in Roadmap.md, Phase 7.
"""
