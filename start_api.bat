@echo off
title BlackWolf Security - API Server
color 0A
echo.
echo  ===============================================
echo       BLACKWOLF SECURITY - API SERVER
echo  ===============================================
echo       Enterprise Botnet Defense Platform
echo       Contacto: alejandro.cto@blackwolfsec.io
echo  ===============================================
echo.
echo  [*] Iniciando servidor API en http://localhost:8000
echo  [*] Documentacion: http://localhost:8000/api/docs
echo.
cd /d "%~dp0central_server\api_gateway"
python main.py
pause

