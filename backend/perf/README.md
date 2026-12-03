# Performance profile (Phase 8)

Spec section 30 allows Rust only "where profiling demonstrates a meaningful
performance requirement", and Phase 8 says to keep Python where it is fast
enough. This folder holds the profile that made those calls, and the script to
repeat it.

```bash
cd backend
.venv/bin/python -m perf.profile_hot_paths --size 256 --out perf/results   # timings, both backends
.venv/bin/python -m perf.profile_hot_paths --size 64 --cprofile            # where Python spends the time
```

`corpus.py` writes three deterministic images of the requested size:

- **mixed**: firmware-like. About 30% machine code (real binaries from the host), 10% text with
  URLs, credentials and version strings, 35% random bytes (compressed or encrypted data) and 25%
  `0xFF`/`0x00` padding, in blocks of 64 KiB to 4 MiB.
- **random**: all random bytes, like a large compressed or encrypted image.
- **erased**: all `0xFF`, like empty flash.

The binary diff compares the mixed image with a copy that has 1 MiB inserted in the middle.

## Results

256 MiB images, best of 2 runs, Python 3.13.18 on a 4-vCPU Intel Xeon at 2.1 GHz (the cloud
development container), 2026-12-03. Raw numbers are in `results/results.json`. Each operation
runs on one core.

| Operation | Image | Python | Rust layer | Speed-up |
| --- | --- | ---: | ---: | ---: |
| Strings (extract and classify) | mixed | 25.1 s | 5.1 s | 4.9x |
| Strings (extract and classify) | random | 30.5 s | 5.7 s | 5.4x |
| Strings (extract and classify) | erased | 16.6 s | 0.57 s | 29x |
| Binary diff | mixed, 2 × 256 MiB | 16.9 s | 2.1 s | 8.0x |
| Signature scan | random | 4.58 s | 0.16 s | 28x |
| Signature scan | erased | 0.93 s | 0.08 s | 11x |
| Signature scan | mixed | 0.23 s | 0.03 s | 9x |
| Hashing (MD5, SHA-1, SHA-256, histogram) | mixed | 1.31 s | (Python) | |
| Entropy (4 KiB windows) | mixed | 1.60 s | (Python) | |

The mixed-image signature scan is short because it reaches the 2,000-hit cap early; the random
image, which has few real structures, shows the cost of a whole-file scan. Results from the two
backends are identical in every case (`tests/test_native.py`).

## What the profile showed

With `--cprofile` on the 64 MiB mixed image (Python only), 13.7 s of 15.0 s went to the strings
analyzer: 8.6 s in `_iter_runs` (the ASCII/UTF-8 regular expression, about 18 MiB/s) and 2.8 s in
the UTF-16 expressions (about 48 MiB/s), with 3.7 s in `classify`. The binary diff spent 1.9 s of
2.6 s in `_Chunker._candidates` (NumPy prefix sums, gathers and masks over every byte). The
signature scan's time was all inside `re.finditer` over the 37-magic alternation; validating
candidates took 0.03 s.

Hashing is bound by `hashlib` (MD5 about 620 MiB/s, SHA-1 and SHA-256 about 1.1 GiB/s with
hardware SHA) and `numpy.bincount` (about 145 MiB/s). Entropy is NumPy throughout.

## Decisions

| Path | Decision | Why |
| --- | --- | --- |
| String run scanning | **Rust** (`narrow_runs`, `utf16_runs`) | Slowest path and it grew with image size: 30 s for 256 MiB. The regular expressions are the cost. |
| String classification | Python | 15 regular expressions per string, but capped at 200,000 strings, so at most about 3.7 s whatever the image size. Python's `re` semantics (look-behinds, `\b`) would be hard to match exactly elsewhere. |
| Binary diff chunking | **Rust** (`cdc_candidates`) | 30 MiB/s; a 2 × 256 MiB comparison took 17 s, and every comparison diffs the two images plus each modified file. |
| Binary diff alignment and trimming | Python | `difflib` runs on about 65,000 chunk digests per file, which is fast; trimming reads at most 1 MiB per region. |
| Signature magic search | **Rust** (`MagicFinder`, Aho-Corasick) | 56 MiB/s on compressed data, and discovery scans the image, every carved region and every binary over 256 KiB. |
| Signature validation (parsers) | Python | 0.03 s per 64 MiB. The parsers read small headers; moving them would duplicate a lot of format code for no gain. |
| Hashing | Python | 156 to 222 MiB/s, 1.1 to 1.6 s for 256 MiB, nearly all in `hashlib` C code. A Rust histogram would save about 0.3 s per 256 MiB; not worth a second implementation. |
| Entropy | Python | 112 to 193 MiB/s, at most 2.3 s for 256 MiB, and NumPy does the work. Same reasoning. |
| Extraction | Python | Decompression is already C (`zlib`, `lzma`, `bz2`) inside sandboxed child processes; the Python code around it only moves files. |
| Filesystem parsing, parallel artifact processing | Python | Not CPU-bound in this profile. Revisit if a profile of a large multi-filesystem image says otherwise. |

## How the Rust layer is kept safe

- **Same results.** Each kernel reproduces the exact matches of the Python code it replaces,
  including the regex engine's leftmost-longest, non-overlapping rules and chunk boundaries.
  `tests/test_native.py` runs both on random, adversarial and real fixture data, across slice and
  block boundaries, and compares whole analyzer results.
- **Optional.** `app/native.py` loads `fp_native` if it is installed and matches this checkout's
  kernel API version; otherwise, or with `FP_NATIVE=off`, every caller uses its Python code.
- **No copies, no GIL.** Kernels read the caller's buffer (bytes or `mmap`) in place and release
  the GIL while they run. They allocate only their result lists, and the strings scanner works in
  16 MiB slices so its output stays bounded on large images.
- **Hostile input.** The kernels only read within the buffer, with bounds-checked indexing and no
  `unsafe` beyond borrowing the buffer. They run in the same sandboxed worker processes as before.
