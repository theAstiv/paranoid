"""Install (or remove) the CodeQL pre-push hook from scripts/hooks/.

    python scripts/install_hooks.py              # install
    python scripts/install_hooks.py --force      # replace a different pre-push hook
    python scripts/install_hooks.py --uninstall  # remove it (only if it is ours)

The hooks dir comes from `git rev-parse --git-path hooks`, so this works in a
worktree and honours core.hooksPath. The hook is copied, not linked: a symlink
needs extra rights on Windows, and a copy keeps working on a branch that
predates scripts/hooks/. Re-run after the hook changes.
"""

import argparse
import stat
import subprocess
import sys
from pathlib import Path


HOOK_NAMES = ("pre-push",)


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


def _same_hook(source: Path, target: Path) -> bool:
    return _hook_bytes(source) == _hook_bytes(target)


def install(source_dir: Path, target_dir: Path, force: bool) -> int:
    target_dir.mkdir(parents=True, exist_ok=True)
    status = 0
    for name in HOOK_NAMES:
        source, target = source_dir / name, target_dir / name
        if target.exists() and not _same_hook(source, target):
            if not force:
                print(f"{target} exists and differs; not replacing it (use --force)")
                status = 1
                continue
            print(f"replacing {target}")
        target.write_bytes(_hook_bytes(source))
        target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        print(f"installed {target}")
    return status


def uninstall(source_dir: Path, target_dir: Path, force: bool) -> int:
    status = 0
    for name in HOOK_NAMES:
        source, target = source_dir / name, target_dir / name
        if not target.exists():
            print(f"{target} not installed")
            continue
        if not force and not _same_hook(source, target):
            print(f"{target} isn't this repo's hook; leaving it (use --force)")
            status = 1
            continue
        target.unlink()
        print(f"removed {target}")
    return status


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--force", action="store_true", help="replace or remove a different hook")
    parser.add_argument("--uninstall", action="store_true", help="remove the hook")
    args = parser.parse_args(argv)
    source_dir = Path(__file__).resolve().parent / "hooks"
    target_dir = hooks_dir()
    if args.uninstall:
        return uninstall(source_dir, target_dir, args.force)
    return install(source_dir, target_dir, args.force)


if __name__ == "__main__":
    sys.exit(main())
