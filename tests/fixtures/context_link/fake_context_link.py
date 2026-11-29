"""A stand-in for the context-link binary, driven by a JSON config file.

Run as ``python fake_context_link.py <config.json> <context-link args...>``
(tests wrap it in a small executable script). The config's keys:

- ``record_out``: path to write ``{"argv", "cwd", "env_keys"}`` to (JSON)
- ``stdout_file`` / ``stdout``: what to print (a file's bytes, or a string)
- ``exit_code`` (default 0) and ``stderr``
- ``sleep``: seconds to sleep before printing (for timeouts)

Like the real binary, it writes an index DB at ``--db-path``, or at
``<project root>/.context-link.db`` when no ``--db-path`` is given.
"""

import json
import os
import sys
import time
from pathlib import Path


def _flag(args: list[str], name: str) -> str | None:
    for i, arg in enumerate(args):
        if arg == name and i + 1 < len(args):
            return args[i + 1]
        if arg.startswith(name + "="):
            return arg.split("=", 1)[1]
    return None


def main() -> int:
    config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    args = sys.argv[2:]
    if config.get("record_out"):
        record = {"argv": args, "cwd": str(Path.cwd()), "env_keys": sorted(os.environ)}
        Path(config["record_out"]).write_text(json.dumps(record), encoding="utf-8")

    root = Path(_flag(args, "--project-root") or ".")
    db = Path(_flag(args, "--db-path") or root / ".context-link.db")
    db.parent.mkdir(parents=True, exist_ok=True)
    db.write_bytes(b"")

    if config.get("sleep"):
        time.sleep(config["sleep"])
    if config.get("stderr"):
        sys.stderr.write(config["stderr"])
    if config.get("stdout_file"):
        sys.stdout.buffer.write(Path(config["stdout_file"]).read_bytes())
    elif "stdout" in config:
        sys.stdout.write(config["stdout"])
    sys.stdout.flush()
    return int(config.get("exit_code", 0))


if __name__ == "__main__":
    sys.exit(main())
