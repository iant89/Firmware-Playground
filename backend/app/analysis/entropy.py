"""Windowed Shannon entropy (spec section 18).

The file is cut into fixed-size windows and each window's entropy is reported
as a fraction of the 8 bits/byte maximum, so the chart reads 0.0 to 1.0.
Neighbouring windows of the same class are merged into regions; each region
has an offset, so the UI can jump from the chart to the hex viewer.

Window size is configurable. To keep the chart readable and the result small,
the window grows when a file would produce more than `max_points` windows; the
size actually used is part of the result.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import numpy as np

DEFAULT_WINDOW = 4096
MIN_WINDOW = 64
MAX_WINDOW = 16 << 20
MAX_POINTS = 4096
READ_CHUNK = 8 << 20

# Class thresholds as a fraction of 8 bits/byte.
CLASSES = [
    (0.05, "empty"),  # erased flash, zero fill
    (0.55, "low"),  # text, tables, sparse data
    (0.85, "code"),  # machine code and structured data
    (0.97, "high"),  # compressed or packed
    (1.01, "random"),  # encrypted, compressed with a strong codec, or random
]


def classify(value: float) -> str:
    for limit, name in CLASSES:
        if value < limit:
            return name
    return "random"


def window_entropy(data: np.ndarray, window: int) -> np.ndarray:
    """Entropy (0..1) of each full or partial window in `data`."""
    if data.size == 0:
        return np.zeros(0)
    count = -(-data.size // window)
    out = np.empty(count)
    for i in range(count):
        block = data[i * window : (i + 1) * window]
        hist = np.bincount(block, minlength=256)
        p = hist[hist > 0] / block.size
        out[i] = float(-(p * np.log2(p)).sum()) / 8.0
    return out


def effective_window(size: int, requested: int, max_points: int = MAX_POINTS) -> int:
    window = max(MIN_WINDOW, min(int(requested), MAX_WINDOW))
    while size and -(-size // window) > max_points:
        window *= 2
    return window


def analyze_entropy(path: Path, window: int = DEFAULT_WINDOW, max_points: int = MAX_POINTS) -> dict[str, Any]:
    size = os.path.getsize(path)
    used = effective_window(size, window, max_points)
    values: list[np.ndarray] = []
    histogram = np.zeros(256, dtype=np.int64)
    # Read whole multiples of the window so no window straddles two chunks.
    chunk = max(used, (READ_CHUNK // used) * used)
    with open(path, "rb") as handle:
        while block := handle.read(chunk):
            arr = np.frombuffer(block, dtype=np.uint8)
            histogram += np.bincount(arr, minlength=256)
            values.append(window_entropy(arr, used))
    series = np.concatenate(values) if values else np.zeros(0)
    total = int(histogram.sum())
    overall = 0.0
    if total:
        p = histogram[histogram > 0] / total
        overall = float(-(p * np.log2(p)).sum())

    points = [round(float(v), 4) for v in series]
    regions = merge_regions(points, used, size)
    return {
        "size": size,
        "window": used,
        "requested_window": int(window),
        "overall": round(overall, 4),  # bits per byte
        "points": points,  # fraction of 8 bits per byte, one per window
        "regions": regions,
        "classes": [name for _, name in CLASSES],
        "stats": {
            "min": round(float(series.min()), 4) if series.size else 0.0,
            "max": round(float(series.max()), 4) if series.size else 0.0,
            "mean": round(float(series.mean()), 4) if series.size else 0.0,
            "high_fraction": round(float((series >= 0.97).mean()), 4) if series.size else 0.0,
        },
    }


def merge_regions(points: list[float], window: int, size: int, max_regions: int = 2000) -> list[dict[str, Any]]:
    """Runs of windows with the same class. Very short runs merge into their neighbour when there are too many."""
    regions: list[dict[str, Any]] = []
    for i, value in enumerate(points):
        kind = classify(value)
        start = i * window
        end = min(size, start + window)
        if regions and regions[-1]["class"] == kind:
            r = regions[-1]
            r["size"] = end - r["offset"]
            r["_sum"] += value
            r["_n"] += 1
            r["max"] = max(r["max"], value)
        else:
            regions.append({"offset": start, "size": end - start, "class": kind, "_sum": value, "_n": 1, "max": value})
    while len(regions) > max_regions:
        # Fold the smallest region into its previous neighbour until the list is short enough.
        idx = min(range(1, len(regions)), key=lambda j: regions[j]["size"])
        prev, cur = regions[idx - 1], regions.pop(idx)
        prev["size"] += cur["size"]
        prev["_sum"] += cur["_sum"]
        prev["_n"] += cur["_n"]
        prev["max"] = max(prev["max"], cur["max"])
    for r in regions:
        r["mean"] = round(r.pop("_sum") / r.pop("_n"), 4)
        r["max"] = round(r["max"], 4)
    return regions
