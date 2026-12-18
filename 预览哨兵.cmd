@echo off
setlocal
chcp 65001 >nul
pushd "%~dp0" || exit /b 1
if exist "windows\python\python.exe" (
    "windows\python\python.exe" -X utf8 -B windows\launch.py preview
) else (
    where py.exe >nul 2>&1
    if errorlevel 1 (
        python -X utf8 -B windows\launch.py preview
    ) else (
        py -3 -X utf8 -B windows\launch.py preview
    )
)
set "rc=%errorlevel%"
if not "%rc%"=="0" pause
popd
exit /b %rc%
