@echo off
setlocal enabledelayedexpansion
rem One-click dev launcher for StoneWall Desktop. ASCII-safe, CRLF, no BOM.
rem If this window closes instantly: read start-dev.log next to this file.

cd /d "%~dp0"

set "LOGS=start-dev.log"
echo === start-dev %DATE% %TIME% > "%LOGS%"

if not exist "package.json" goto no_pkg
where.exe npm >nul 2>&1
if errorlevel 1 goto no_npm
where.exe cargo >nul 2>&1
if errorlevel 1 goto no_cargo

if not exist "node_modules\@tauri-apps\cli" goto do_install
goto run_dev

:do_install
echo [*] npm install ... >> "%LOGS%"
call npm install >> "%LOGS%" 2>&1
if errorlevel 1 goto install_fail

:run_dev
taskkill /IM stonewall-desktop.exe /F >nul 2>&1
taskkill /IM cargo.exe /F >nul 2>&1
echo [*] Starting "npm run dev" in %CD% ... output: start-dev.log
call npm run dev >> "%LOGS%" 2>&1
set "RC=!errorlevel!"
echo.
echo npm run dev exited with code !RC!. Last lines: start-dev.log
type "%LOGS%"
pause
exit /b 0

:no_pkg
echo [FAIL] package.json not found in %CD% >> "%LOGS%"
echo Place start-dev.cmd inside the stonewall-desktop project folder.
pause
exit /b 1

:no_npm
echo [FAIL] npm not found on PATH >> "%LOGS%"
echo Install Node.js (nodejs.org) and reopen this file.
pause
exit /b 1

:no_cargo
echo [FAIL] cargo not found on PATH >> "%LOGS%"
echo Install Rust / add %%USERPROFILE%%\.cargo\bin to PATH, then reopen.
pause
exit /b 1

:install_fail
echo [FAIL] npm install failed - see start-dev.log >> "%LOGS%"
echo npm install failed. Details in start-dev.log.
pause
exit /b 1
