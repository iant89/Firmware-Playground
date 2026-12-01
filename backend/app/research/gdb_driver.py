"""GDB batch driver, loaded with `gdb -batch -x gdb_driver.py` inside the research worker.

It runs in GDB's embedded Python (not the application's), reads its configuration from the JSON file
named by FP_GDB_CONFIG, attaches to QEMU's GDB stub on the loopback interface, sets breakpoints
(addresses as shown in the Code view, or symbol names), and at each stop records the program
counter, the function, registers, a short backtrace and words from the top of the stack. It writes
one JSON file and kills the program. PIE binaries are rebased using the auxiliary vector (AT_ENTRY).
"""

import json
import os
import re
import time

import gdb  # type: ignore[import-not-found]

REG_LINE = re.compile(r"^(\w+)\s+(0x[0-9a-fA-F]+|-?\d+)")
ENTRY = re.compile(r"AT_ENTRY\s+.*?(0x[0-9a-fA-F]+)")


def run(command, to_string=True):
    return gdb.execute(command, to_string=to_string)


def alive():
    try:
        inferior = gdb.selected_inferior()
        return inferior.pid != 0 and len(inferior.threads()) > 0
    except gdb.error:
        return False


def registers(limit):
    out = {}
    try:
        text = run("info registers")
    except gdb.error:
        return out
    for line in text.splitlines():
        m = REG_LINE.match(line.strip())
        if m and len(out) < limit:
            value = m.group(2)
            out[m.group(1)] = int(value, 16) if value.startswith("0x") else int(value)
    return out


def stack_words(count, size):
    letter = "g" if size == 8 else "w"
    try:
        text = run(f"x/{count}{letter}x $sp")
    except gdb.error as exc:
        return {"error": str(exc)[:200], "words": []}
    words = [int(w, 16) for w in re.findall(r"0x[0-9a-fA-F]+", "\n".join(line.split(":", 1)[1] for line in text.splitlines() if ":" in line))]
    return {"words": words[:count]}


def main():
    cfg = json.load(open(os.environ["FP_GDB_CONFIG"]))
    out = {"stops": [], "breakpoints": [], "exited": False, "exit_code": None, "bias": 0, "errors": [], "log": []}
    for setting in ("pagination off", "confirm off", "width 0", "height 0", "print pretty off", "breakpoint pending off", "auto-load safe-path /nonexistent"):
        try:
            run("set " + setting)
        except gdb.error as exc:
            out["errors"].append(f"set {setting}: {exc}"[:200])
    try:
        run(f"set sysroot {cfg['sysroot']}")
        run(f"file {cfg['binary']}")
    except gdb.error as exc:
        out["errors"].append(f"load: {exc}"[:300])
    # QEMU opens its stub a moment after it starts; retry instead of probing (a probe would use up the stub).
    connected = False
    for _ in range(50):
        try:
            run(f"target remote 127.0.0.1:{cfg['port']}")
            connected = True
            break
        except gdb.error as exc:
            last = str(exc)
            time.sleep(0.1)
    if not connected:
        out["errors"].append(f"connect: {last}"[:300])
        json.dump(out, open(cfg["output"], "w"))
        return
    bias = 0
    if cfg.get("pie"):
        try:
            m = ENTRY.search(run("info auxv"))
            if m:
                bias = int(m.group(1), 16) - int(cfg["entry"])
        except gdb.error as exc:
            out["errors"].append(f"auxv: {exc}"[:200])
    out["bias"] = bias
    for bp in cfg.get("breakpoints", []):
        if re.match(r"^(0x[0-9a-fA-F]+|\d+)$", str(bp)):
            spec = f"*{int(bp, 0) + bias:#x}"
        elif re.match(r"^[A-Za-z_.$@][\w.$@]*$", str(bp)):
            spec = str(bp)
        else:
            out["breakpoints"].append({"spec": str(bp)[:80], "location": None, "ok": False, "error": "not an address or a symbol name"})
            continue
        try:
            text = run(f"break {spec}") or ""
            if "pending" in text.lower() or "no symbol" in text.lower():
                run("delete $bpnum")
                out["breakpoints"].append({"spec": str(bp), "location": spec, "ok": False, "error": f"no symbol {spec} in this program"})
                continue
            out["breakpoints"].append({"spec": str(bp), "location": spec, "ok": True})
        except gdb.error as exc:
            out["breakpoints"].append({"spec": str(bp), "location": spec, "ok": False, "error": str(exc)[:200]})
    word = int(cfg.get("pointer_size", 4))
    max_stops = int(cfg.get("max_stops", 10))
    for _ in range(max_stops):
        try:
            run("continue")
        except gdb.error as exc:
            if "connection closed" in str(exc).lower() or "not being run" in str(exc).lower():
                out["exited"] = True
            else:
                out["errors"].append(f"continue: {exc}"[:200])
            break
        if not alive():
            out["exited"] = True
            break
        try:
            frame = gdb.selected_frame()
            pc = int(frame.pc())
            name = frame.name()
        except gdb.error:
            pc, name = None, None
        try:
            backtrace = run(f"bt {int(cfg.get('backtrace', 8))}").strip().splitlines()[:16]
        except gdb.error as exc:
            backtrace = [f"(backtrace unavailable: {exc})"[:200]]
        out["stops"].append({
            "pc": pc,
            "address": (pc - bias) if pc is not None else None,
            "function": name,
            "registers": registers(int(cfg.get("max_registers", 80))),
            "backtrace": [line[:300] for line in backtrace],
            "stack": stack_words(int(cfg.get("stack_words", 16)), word),
        })
    try:
        exit_code = gdb.parse_and_eval("$_exitcode")
        out["exit_code"] = None if str(exit_code) == "void" else int(exit_code)
    except gdb.error:
        pass
    with open(cfg["output"], "w") as handle:
        json.dump(out, handle)
    if alive():
        try:
            run("kill")
        except gdb.error:
            pass


main()
