"""Install (or remove) the repo's Git hooks from scripts/git-hooks/.

    python scripts/install_hooks.py              # install pre-commit and pre-push
    python scripts/install_hooks.py --force      # also replace hooks that aren't ours
    python scripts/install_hooks.py --uninstall  # remove them (only if they are ours)

pre-commit runs the fast tests; pre-push runs the full suite and then the local
CodeQL check (scripts/codeql_check.py). scripts/install-hooks.sh and .bat call
this script.

The hooks dir comes from `git rev-parse --git-path hooks`, so this works in a
worktree (all worktrees share one hooks dir) and honours core.hooksPath. Hooks
are copied, not linked: a symlink needs extra rights on Windows, and a copy keeps
working on a branch that predates them. Re-run after a hook changes; an older
copy of one of these hooks is recognised and replaced without --force.
"""

import argparse
import stat
import subprocess
import sys
from pathlib import Path


HOOK_NAMES = ("pre-commit", "pre-push")
SOURCE_DIR = Path(__file__).resolve().parent / "git-hooks"
# Every version of these hooks names one of its installers; a hook without
# either is someone else's and is only replaced with --force.
_OUR_MARKERS = (b"scripts/install_hooks.py", b"scripts/install-hooks.sh")


def _git(*args: str) -> str:
    proc = subprocess.run(
        ["git", *args],  # noqa: S607 - git from PATH
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def hooks_dir() -> Path:
    path = Path(_git("rev-parse", "--git-path", "hooks"))
    if not path.is_absolute():
        path = Path.cwd() / path
    return path


def _hook_bytes(path: Path) -> bytes:
    # LF always: a checkout with core.autocrlf=true gives CRLF, which bash rejects.
    return path.read_bytes().replace(b"\r\n", b"\n")


def _is_ours(target: Path) -> bool:
    content = target.read_bytes()
    return any(marker in content for marker in _OUR_MARKERS)


def install(source_dir: Path, target_dir: Path, force: bool) -> int:
    target_dir.mkdir(parents=True, exist_ok=True)
    status = 0
    for name in HOOK_NAMES:
        source, target = source_dir / name, target_dir / name
        wanted = _hook_bytes(source)
        if target.exists():
            if target.read_bytes() == wanted:
                print(f"{target} is up to date")
                continue
            if not (force or _is_ours(target)):
                print(f"{target} exists and isn't one of ours; not replacing it (use --force)")
                status = 1
                continue
            print(f"replacing {target}")
        target.write_bytes(wanted)
        target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        print(f"installed {target}")
    return status


def uninstall(target_dir: Path, force: bool) -> int:
    status = 0
    for name in HOOK_NAMES:
        target = target_dir / name
        if not target.exists():
            print(f"{target} not installed")
            continue
        if not (force or _is_ours(target)):
            print(f"{target} isn't one of ours; leaving it (use --force)")
            status = 1
            continue
        target.unlink()
        print(f"removed {target}")
    return status


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--force", action="store_true", help="replace or remove a hook that isn't ours"
    )
    parser.add_argument("--uninstall", action="store_true", help="remove the hooks")
    args = parser.parse_args(argv)
    target_dir = hooks_dir()
    if args.uninstall:
        return uninstall(target_dir, args.force)
    return install(SOURCE_DIR, target_dir, args.force)


if __name__ == "__main__":
    sys.exit(main())
