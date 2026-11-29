@echo off
REM Install the Git hooks (pre-commit: fast tests; pre-push: full tests + CodeQL).
REM
REM Usage:
REM   scripts\install-hooks.bat              install
REM   scripts\install-hooks.bat --uninstall  remove
REM
REM A wrapper around scripts\install_hooks.py, which does the work (and finds the
REM hooks dir correctly from a worktree).

setlocal

for /f "delims=" %%i in ('git rev-parse --show-toplevel') do set "REPO_ROOT=%%i"
if not defined REPO_ROOT (
    echo ERROR: Not a git repository. Run this from inside the paranoid repo.
    exit /b 1
)

python "%REPO_ROOT%\scripts\install_hooks.py" %*
if errorlevel 1 exit /b %errorlevel%

echo.
echo Now when you:
echo   * git commit  -^> fast tests run
echo   * git push    -^> the full suite runs, then the CodeQL check (on a branch's first push;
echo                    PARANOID_CODEQL_ON=always for every push^)
echo.
echo To bypass (use sparingly^): git commit --no-verify, git push --no-verify,
echo set SKIP_CODEQL=1 before git push (CodeQL only^)

endlocal
