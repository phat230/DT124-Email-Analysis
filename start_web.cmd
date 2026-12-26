@echo off
setlocal
pushd "%~dp0"
where python >nul 2>&1
if errorlevel 1 (
    echo Python 3.11 or later is required. Run python --version to check.
    popd
    pause
    exit /b 1
)
python scripts\serve_web.py --open %*
set "dt124_exit=%errorlevel%"
popd
if not "%dt124_exit%"=="0" pause
exit /b %dt124_exit%
