"""Applies resource limits to itself, then replaces itself with the given command.

    python -I limited_exec.py '<limits json>' -- tool args...

Child processes the tool starts inherit the limits.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I leaves the script directory off

from worker import apply_limits  # noqa: E402

if __name__ == "__main__":
    split = sys.argv.index("--")
    apply_limits(json.loads(sys.argv[1]))
    command = sys.argv[split + 1 :]
    os.execvp(command[0], command)
