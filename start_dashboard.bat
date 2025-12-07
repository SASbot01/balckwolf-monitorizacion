@echo off
title BlackWolf Security - Dashboard
color 0B
echo.
echo  ===============================================
echo       BLACKWOLF SECURITY - DASHBOARD
echo  ===============================================
echo       Enterprise Botnet Defense Platform
echo       Contacto: alejandro.cto@blackwolfsec.io
echo  ===============================================
echo.
echo  [*] Iniciando dashboard en http://localhost:5000
echo  [*] Credenciales:
echo      Email: alejandro.cto@blackwolfsec.io
echo      Password: BlackWolf2024!
echo.
cd /d "%~dp0dashboard\company_portal"
python app.py
pause

