@echo off
setlocal
set VNP_HOST=127.0.0.1
set VNP_PORT=8089
if "%DATABASE_URL%"=="" set DATABASE_URL=postgres://veklom:localdev@127.0.0.1:5432/veklom_vnp
set VNP_ALLOW_DEMO_DATA=false
echo Starting VEKLOM VNP Node on http://%VNP_HOST%:%VNP_PORT%/health ...
node "%~dp0vnp-node\server.mjs"
