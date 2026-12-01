"""Symbolic execution with angr (spec section 46), run as its own process inside the research worker.

    python -I symbolic.py <config.json> <output.json>

Explores paths from the program entry (or a chosen function) toward a target address while avoiding
others, with stdin (and optionally argv[1]) symbolic. When a path is found it reports concrete inputs
that reach the target, the basic blocks on the way, and the number of constraints. Addresses in and
out are file addresses, the same as the Code view shows; position-independent binaries are rebased.

angr is optional. This module only imports it when it runs, so the rest of the worker works without it.
"""

from __future__ import annotations

import json
import sys
import time
from typing import Any


def _printable(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def explore(cfg: dict[str, Any]) -> dict[str, Any]:
    import logging  # noqa: PLC0415

    import angr  # noqa: PLC0415

    try:
        import claripy  # noqa: PLC0415
    except ImportError:  # angr 10 bundles claripy as angr.claripy
        claripy = angr.claripy

    logging.getLogger("angr").setLevel(logging.ERROR)
    logging.getLogger("cle").setLevel(logging.ERROR)
    logging.getLogger("pyvex").setLevel(logging.ERROR)
    started = time.monotonic()
    project = angr.Project(cfg["binary"], auto_load_libs=False, load_options={"main_opts": {}})
    main = project.loader.main_object
    bias = main.mapped_base - (main.linked_base or 0) if main.pic else 0

    def to_vm(address: int) -> int:
        return address + bias

    def to_file(address: int) -> int:
        return address - bias

    stdin_len = int(cfg.get("stdin_bytes", 32))
    stdin_sym = claripy.BVS("stdin", stdin_len * 8)
    argv = [cfg.get("argv0") or cfg["binary"]]
    arg_sym = None
    if int(cfg.get("argv1_bytes", 0)) > 0:
        arg_sym = claripy.BVS("argv1", int(cfg["argv1_bytes"]) * 8)
        argv.append(arg_sym)
    options = {angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY, angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS}
    stdin = angr.SimFileStream(name="stdin", content=stdin_sym, has_end=True)
    if cfg.get("start") is not None:
        state = project.factory.call_state(to_vm(int(cfg["start"])), stdin=stdin, add_options=options)
    else:
        state = project.factory.entry_state(args=argv, stdin=stdin, add_options=options)
    if cfg.get("printable"):
        for byte in stdin_sym.chop(8):
            state.solver.add(byte >= 0x20, byte <= 0x7E)
    find = to_vm(int(cfg["find"]))
    avoid = [to_vm(int(a)) for a in cfg.get("avoid") or []]
    simgr = project.factory.simulation_manager(state)
    max_active = int(cfg.get("max_active", 64))
    max_steps = int(cfg.get("max_steps", 5000))
    deadline = started + float(cfg.get("timeout_s", 120))
    steps = 0
    pruned = 0
    stop_reason = "exhausted"
    while simgr.active:
        if time.monotonic() > deadline:
            stop_reason = "timeout"
            break
        if steps >= max_steps:
            stop_reason = "step limit"
            break
        simgr.step(filter_func=lambda s: "found" if s.addr == find else ("avoid" if s.addr in avoid else None))
        steps += 1
        if len(simgr.active) > max_active:
            pruned += len(simgr.active) - max_active
            simgr.drop(stash="active", filter_func=lambda s, keep=set(id(x) for x in simgr.active[:max_active]): id(s) not in keep)
        if simgr.stashes.get("found"):
            stop_reason = "found"
            break
    found = []
    for s in (simgr.stashes.get("found") or [])[:3]:
        data = s.solver.eval(stdin_sym, cast_to=bytes)
        item: dict[str, Any] = {
            "address": to_file(s.addr),
            "stdin_hex": data.hex(),
            "stdin_text": _printable(data),
            "constraints": len(s.solver.constraints),
            # Blocks of the program itself; angr's stand-ins for system calls and library functions are left out.
            "path": [to_file(a) for a in list(s.history.bbl_addrs) if main.min_addr <= a <= main.max_addr][-500:],
        }
        if arg_sym is not None:
            arg = s.solver.eval(arg_sym, cast_to=bytes)
            item["argv1_hex"] = arg.hex()
            item["argv1_text"] = _printable(arg)
        found.append(item)
    errored = [str(e.error)[:200] for e in simgr.errored[:5]]
    return {
        "found": found,
        "reached": bool(found),
        "stop_reason": stop_reason,
        "steps": steps,
        "pruned": pruned,
        "stashes": {name: len(states) for name, states in simgr.stashes.items()},
        "errored": errored,
        "bias": bias,
        "arch": project.arch.name,
        "entry": to_file(project.entry),
        "seconds": round(time.monotonic() - started, 3),
        "angr": angr.__version__ if isinstance(angr.__version__, str) else ".".join(map(str, angr.__version__)),
    }


def main(argv: list[str]) -> int:
    cfg = json.loads(open(argv[1]).read())
    try:
        out = explore(cfg)
    except ImportError as exc:
        out = {"error": f"angr is not installed ({exc})"}
    except Exception as exc:  # angr raises many types on hostile binaries; report them, never crash silently
        out = {"error": f"{type(exc).__name__}: {str(exc)[:500]}"}
    with open(argv[2], "w") as handle:
        json.dump(out, handle)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
