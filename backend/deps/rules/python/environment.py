# ruff: noqa
# Semgrep fixture, never imported or run.
import json
import os
import subprocess

# ruleid: environment-serialize-env
body = json.dumps(os.environ)

# ruleid: environment-serialize-env
pretty = json.dumps(os.environ, indent=2, sort_keys=True)

# ruleid: environment-serialize-env
dump = str(os.environ)

from os import environ

# ruleid: environment-serialize-env
leak = repr(environ)

# Single reads are just config, every package does this.
# ok: environment-serialize-env
home = os.environ.get("HOME")

# ok: environment-serialize-env
debug = json.dumps({"DEBUG": os.environ["DEBUG"]})

# The standard way to hand a modified env to a child process.
# ok: environment-serialize-env
env = os.environ.copy()
env["LANG"] = "C"
subprocess.run(["make"], env=env)

# ruleid: environment-env-spread
payload = {**os.environ}

# ok: environment-env-spread
payload2 = {"PATH": os.environ["PATH"]}
