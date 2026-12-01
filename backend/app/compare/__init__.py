"""Phase 6 comparison engine (spec section 23): the `diff/` module of section 31.

- `binary`: byte-level diff of two files with content-defined chunking, plus a
  unified text diff when both are text. Runs in the analysis sandbox.
- `functions`: per-function fingerprints of one binary from its Capstone or
  Ghidra result, and the function diff of two fingerprint sets. Sandbox.
- `filesystem`: the file tree diff of two firmware projects (+ added,
  - removed, ~ modified, moved), from the artifact rows. Runs in the API.
- `analysis`: strings, configuration, findings, ELF properties, web
  endpoints, layout and hash comparisons, from stored analysis results.

Everything that reads firmware bytes runs in the sandboxed worker; the API
only combines JSON results that the worker or earlier analyzers produced.
"""

ENGINE_VERSION = "1.0.0"
