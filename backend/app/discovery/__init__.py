"""Phase 2 firmware discovery: signatures, structure detection and recursive extraction.

Everything in this package treats its input as hostile (spec section 36). Header
parsers only read bounded byte ranges. Anything that decompresses or walks a
container format runs in a separate, resource-limited process (see `sandbox`).
"""
