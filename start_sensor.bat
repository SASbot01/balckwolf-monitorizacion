@echo off
title BlackWolf Security - Network Sensor
color 0E
echo.
echo  ===============================================
echo       BLACKWOLF SECURITY - NETWORK SENSOR
echo  ===============================================
echo       Enterprise Botnet Defense Platform
echo       Contacto: alejandro.cto@blackwolfsec.io
echo  ===============================================
echo.
echo  [*] Iniciando sensor de red...
echo  [*] Conectando a servidor central...
echo.
cd /d "%~dp0edge_nodes\network_sensor"
python enterprise_sensor.py --company blackwolfsec.io --apikey demo-api-key --server http://localhost:8000
pause

