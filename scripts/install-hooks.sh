#!/usr/bin/env bash
# Install the Git hooks (pre-commit: fast tests; pre-push: full tests + CodeQL).
#
# Usage:
#   ./scripts/install-hooks.sh              # install
#   ./scripts/install-hooks.sh --uninstall  # remove
#
# A wrapper around scripts/install_hooks.py, which does the work (and finds the
# hooks dir correctly from a worktree).

set -e

REPO_ROOT=$(git rev-parse --show-toplevel)

if command -v python3 &> /dev/null && python3 -c "import sys; sys.exit(sys.version_info < (3, 12))" 2> /dev/null; then
    PYTHON=python3
elif command -v python &> /dev/null; then
    PYTHON=python
else
    echo "❌ Python not found. Please install Python 3.12+"
    exit 1
fi

"$PYTHON" "$REPO_ROOT/scripts/install_hooks.py" "$@"

echo ""
echo "Now when you:"
echo "  • git commit  → fast tests run"
echo "  • git push    → the full suite runs, then the CodeQL check (on a branch's first push;"
echo "                  PARANOID_CODEQL_ON=always for every push)"
echo ""
echo "To bypass (use sparingly): git commit --no-verify · git push --no-verify ·"
echo "SKIP_CODEQL=1 git push (CodeQL only)"
