@echo off
title VEKLOM Modular Command Factory (COOP/COEP + veklomd.exe)
cd /d "%~dp0"
echo ========================================================================
echo   VEKLOM MODULAR COMMAND FACTORY - Sovereign Windows 11 Spatial OS
echo   COOP/COEP SharedArrayBuffer (RCPT-1410) + Live veklomd.exe Hardware
echo ========================================================================
echo.
start "" http://127.0.0.1:47900
node "%~dp0command-factory\server.mjs"
pause
