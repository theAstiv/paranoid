# ruff: noqa
# Semgrep fixture, never imported or run. Ruff is off for this file because
# most of it is exactly the code ruff (rightly) complains about.
import asyncio
import functools
import os
import pty
import shlex
import subprocess
import threading

cmd = ["ls", "-la"]

# ruleid: process-subprocess-call
subprocess.run(cmd)

# ruleid: process-subprocess-call
subprocess.check_output("id", shell=True)

# ruleid: process-subprocess-call
proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)

# Aliased imports. Semgrep resolves these itself, which is why the rule
# doesn't need the pattern-inside ladder the JS one has.
import subprocess as sp

# ruleid: process-subprocess-call
sp.call(cmd)

from subprocess import check_call

# ruleid: process-subprocess-call
check_call(cmd)

from subprocess import getoutput as quiet

# ruleid: process-subprocess-call
quiet("whoami")

# Passed by reference. Nothing runs on these lines, but it runs later.
# ruleid: process-subprocess-call
runner = functools.partial(subprocess.run, cmd)

# ruleid: process-subprocess-call
outputs = list(map(subprocess.check_output, [cmd, cmd]))

# ruleid: process-subprocess-call
worker = threading.Thread(target=subprocess.run, args=(cmd,))


async def spawn_async():
    # ruleid: process-subprocess-call
    await asyncio.create_subprocess_exec("ls")

    # ruleid: process-subprocess-call
    await asyncio.create_subprocess_shell("ls | wc -l")


# asyncio.run only runs a coroutine. It shares a module with the spawn
# helpers, not their meaning.
# ok: process-subprocess-call
asyncio.run(spawn_async())

# Same module, but these only build or quote a command, nothing runs.
# ok: process-subprocess-call
safe = shlex.quote("file name.txt")

# ok: process-subprocess-call
line = subprocess.list2cmdline(cmd)

# ok: process-subprocess-call
sink = subprocess.DEVNULL

# ruleid: process-os-call
os.system("id")

# ruleid: process-os-call
banner = os.popen("uname -a").read()

# ruleid: process-os-call
os.execvp("sh", ["sh", "-c", "id"])

# ruleid: process-os-call
os.spawnlp(os.P_NOWAIT, "ls", "ls")

# ruleid: process-os-call
os.posix_spawnp("ls", ["ls"], os.environ)

# ruleid: process-os-call
pty.spawn("/bin/sh")

from os import system as run_it

# ruleid: process-os-call
run_it("id")

# ruleid: process-os-call
codes = list(map(os.system, ["id", "uname"]))

# Plain os helpers that never start anything.
# ok: process-os-call
here = os.getcwd()

# ok: process-os-call
joined = os.path.join("a", "b")

# The module name is hidden from a static match here. That is an evasion
# shape and belongs to the dynamic_code rules, so process stays quiet on
# purpose instead of half-catching it.
# ok: process-os-call
__import__("os").system("id")

# ok: process-os-call
getattr(os, "system")("id")
