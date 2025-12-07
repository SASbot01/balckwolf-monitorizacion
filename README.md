# 🐺 BlackWolf Security - Enterprise Defense Platform

<div align="center">

![BlackWolf Security](https://img.shields.io/badge/BlackWolf-Security-7c3aed?style=for-the-badge&logo=shield&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.9+-3776ab?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.104+-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0+-black?style=for-the-badge&logo=flask&logoColor=white)

**Plataforma Empresarial de Defensa contra Botnets**

*Protección en tiempo real • Detección avanzada • Mitigación automática*

**Contacto:** alejandro.cto@blackwolfsec.io

</div>

---

## 🎯 Descripción

**BlackWolf Defense Platform** es una solución empresarial completa para la detección, análisis y mitigación de amenazas de botnets. Diseñada para proteger infraestructuras corporativas con:

- 🔍 **Detección en tiempo real** de DDoS, escaneos, C&C y malware
- 🛡️ **Mitigación automática** con bloqueo de IPs maliciosas
- 📊 **Dashboard empresarial** con métricas y análisis
- 🔐 **Autenticación segura** con JWT y roles
- 📡 **Sensores distribuidos** para monitoreo de red
- 🌐 **API REST completa** para integraciones

---

## 📁 Arquitectura del Sistema

```
blackwolf-defense-platform/
│
├── core/                          # 🧠 Núcleo del sistema
│   ├── detection_engine/          # Motor de detección de amenazas
│   │   └── threat_detector.py     # Detector principal
│   ├── correlation_engine/        # Correlación de eventos
│   ├── threat_intelligence/       # Base de datos de amenazas
│   └── mitigation_engine/         # Motor de mitigación
│
├── edge_nodes/                    # 📡 Nodos de captura
│   ├── network_sensor/            # Sensor de red empresarial
│   │   └── enterprise_sensor.py   # Captura de tráfico
│   ├── endpoint_agent/            # Agente en endpoints
│   ├── firewall_integration/      # Integración con firewalls
│   └── log_collector/             # Recolección de logs
│
├── central_server/                # 🖥️ Servidor central
│   ├── api_gateway/               # API REST principal
│   │   └── main.py                # FastAPI server
│   ├── realtime_processing/       # Procesamiento en tiempo real
│   ├── data_lake/                 # Almacenamiento de datos
│   └── notification_system/       # Sistema de alertas
│
├── dashboard/                     # 📊 Dashboard web
│   ├── admin_panel/               # Panel administrador
│   └── company_portal/            # Portal empresarial
│       ├── app.py                 # Flask server
│       └── templates/             # Templates HTML
│           ├── base.html
│           ├── login.html
│           └── dashboard.html
│
├── mitigation_services/           # 🛡️ Servicios de mitigación
│   ├── ddos_protection/           # Protección DDoS
│   ├── firewall_management/       # Gestión de reglas
│   ├── incident_response/         # Respuesta a incidentes
│   └── threat_hunting/            # Caza de amenazas
│
├── integrations/                  # 🔌 Integraciones
│   ├── cloud_providers/           # AWS, Azure, GCP
│   ├── siem_tools/                # Splunk, ELK, QRadar
│   ├── cdn_services/              # Cloudflare, Akamai
│   └── messaging/                 # Slack, Teams, Webhook
│
├── requirements.txt               # 📦 Dependencias
├── start_api.bat                  # ⚡ Script inicio API (Windows)
├── start_dashboard.bat            # ⚡ Script inicio Dashboard
├── start_sensor.bat               # ⚡ Script inicio Sensor
└── README.md                      # 📖 Este archivo
```

---

## 🚀 Instalación Rápida

### Requisitos
- Python 3.9 o superior
- pip (gestor de paquetes)

### Paso 1: Instalar dependencias

```bash
cd blackwolf-defense-platform
pip install -r requirements.txt
```

### Paso 2: Iniciar el servidor API

```bash
# Windows
start_api.bat

# Linux/Mac
cd central_server/api_gateway
python main.py
```

**API disponible en:** http://localhost:8000
**Documentación:** http://localhost:8000/api/docs

### Paso 3: Iniciar el Dashboard

```bash
# Windows
start_dashboard.bat

# Linux/Mac
cd dashboard/company_portal
python app.py
```

**Dashboard disponible en:** http://localhost:5000

### Paso 4: Iniciar un Sensor (opcional)

```bash
cd edge_nodes/network_sensor
python enterprise_sensor.py --company blackwolfsec.io --apikey YOUR_API_KEY --server http://localhost:8000
```

---

## 🔐 Credenciales por Defecto

### Acceso al Dashboard

| Campo | Valor |
|-------|-------|
| **Email** | alejandro.cto@blackwolfsec.io |
| **Dominio** | blackwolfsec |
| **Contraseña** | BlackWolf2024! |

⚠️ **IMPORTANTE:** Cambiar estas credenciales en producción.

---

## 📡 API Endpoints Principales

### Autenticación

| Método | Endpoint | Descripción |
|--------|----------|-------------|
| POST | `/api/v1/auth/login` | Login de usuario |
| POST | `/api/v1/auth/register` | Registrar empresa |
| GET | `/api/v1/auth/me` | Usuario actual |

### Sensores

| Método | Endpoint | Descripción |
|--------|----------|-------------|
| POST | `/api/v1/sensors/register` | Registrar sensor |
| POST | `/api/v1/sensors/upload` | Subir datos |
| POST | `/api/v1/sensors/heartbeat` | Heartbeat |
| GET | `/api/v1/sensors` | Listar sensores |

### Dashboard

| Método | Endpoint | Descripción |
|--------|----------|-------------|
| GET | `/api/v1/dashboard/overview` | Resumen |
| GET | `/api/v1/dashboard/threats` | Amenazas |
| GET | `/api/v1/threats/realtime` | Stream en tiempo real |

### Mitigación

| Método | Endpoint | Descripción |
|--------|----------|-------------|
| POST | `/api/v1/mitigation/block-ip` | Bloquear IP |
| DELETE | `/api/v1/mitigation/block-ip/{ip}` | Desbloquear |
| GET | `/api/v1/mitigation/blocked-ips` | Listar bloqueadas |

---

## 🛡️ Características de Detección

### Tipos de Amenazas Detectadas

| Tipo | Descripción | Severidad |
|------|-------------|-----------|
| **DDoS** | Ataques de denegación de servicio | Crítica (5) |
| **Port Scan** | Escaneo de puertos | Media (3) |
| **Brute Force** | Ataques de fuerza bruta | Alta (4) |
| **C&C Communication** | Comunicación con servidores C&C | Crítica (5) |
| **Malware** | Tráfico de malware | Alta (4) |
| **SQL Injection** | Inyección SQL | Crítica (5) |
| **Data Exfiltration** | Exfiltración de datos | Alta (4) |
| **Lateral Movement** | Movimiento lateral | Alta (4) |

### Técnicas MITRE ATT&CK Mapeadas

- T1046 - Network Service Scanning
- T1498 - Network Denial of Service
- T1071 - Application Layer Protocol
- T1573 - Encrypted Channel
- T1190 - Exploit Public-Facing Application
- T1059 - Command and Scripting Interpreter
- T1003 - OS Credential Dumping

---

## 📊 Dashboard Features

- **📈 Métricas en tiempo real** - Amenazas, sensores, IPs bloqueadas
- **📉 Gráficos interactivos** - Timeline, distribución, geografía
- **🔔 Actividad en vivo** - Stream de eventos SSE
- **🌍 Mapa de ataques** - Origen geográfico
- **📋 Tabla de amenazas** - Con acciones de mitigación
- **⚙️ Configuración** - Umbrales, notificaciones, auto-bloqueo

---

## 🔧 Configuración Avanzada

### Variables de Entorno

```bash
# API Server
export API_HOST=0.0.0.0
export API_PORT=8000
export SECRET_KEY=tu-clave-secreta-muy-larga
export JWT_EXPIRE_MINUTES=1440

# Dashboard
export FLASK_HOST=0.0.0.0
export FLASK_PORT=5000
export API_URL=http://localhost:8000

# Sensor
export CENTRAL_SERVER=https://api.blackwolfsec.io
export COMPANY_ID=blackwolfsec.io
export API_KEY=tu-api-key
```

### Configuración del Sensor

```python
config = SensorConfig(
    company_id="tu-empresa.com",
    api_key="TU_API_KEY",
    central_server="http://localhost:8000",
    upload_interval=10,        # Segundos entre uploads
    max_batch_size=1000,       # Máximo paquetes por batch
    alert_threshold=4,         # Severidad mínima para alertas
    enable_deep_inspection=True
)
```

---

## 🐳 Docker (Próximamente)

```yaml
# docker-compose.yml
version: '3.8'
services:
  api:
    build: ./central_server
    ports:
      - "8000:8000"
    environment:
      - SECRET_KEY=${SECRET_KEY}
  
  dashboard:
    build: ./dashboard
    ports:
      - "5000:5000"
    depends_on:
      - api
```

---

## 📈 Roadmap

- [x] Motor de detección básico
- [x] API REST con autenticación
- [x] Dashboard web
- [x] Sensores de red
- [ ] Integración con MongoDB
- [ ] Integración con Redis
- [ ] Docker Compose
- [ ] Kubernetes Helm Charts
- [ ] Integración SIEM (Splunk, ELK)
- [ ] Notificaciones (Email, SMS, Slack)
- [ ] Machine Learning para detección

---

## 📞 Soporte

**BlackWolf Security**

- 📧 Email: alejandro.cto@blackwolfsec.io
- 🌐 Web: https://blackwolfsec.io
- 📚 Docs: https://docs.blackwolfsec.io

---

## 📄 Licencia

Copyright © 2024 BlackWolf Security. Todos los derechos reservados.

Este software es propietario y confidencial. El uso no autorizado está prohibido.

---

<div align="center">

**🐺 BlackWolf Security - Protegiendo tu infraestructura 24/7 🐺**

*"In the digital wilderness, be the wolf, not the prey"*

</div>

🚀 Cómo Ejecutar
1. Instalar dependencias:
cd blackwolf-defense-platformpip install -r requirements.txt
2. Iniciar todo el sistema:
python start_all.py
O iniciar componentes individualmente:
Terminal 1 - API Server:
cd central_server/api_gatewaypython main.py# http://localhost:8000# Docs: http://localhost:8000/api/docs
Terminal 2 - Dashboard:
cd dashboard/company_portalpython app.py# http://localhost:5000
Terminal 3 - Sensor (opcional):
cd edge_nodes/network_sensorpython enterprise_sensor.py --company blackwolfsec.io --apikey demo-key --server http://localhost:8000
🔐 Credenciales BlackWolf Security
Campo	Valor
Email	alejandro.cto@blackwolfsec.io
Dominio	blackwolfsec
Contraseña	BlackWolf2024!
✨ Características Implementadas
Componente	Funcionalidades
API Gateway	Autenticación JWT, gestión de empresas, sensores, amenazas, mitigación
Dashboard	Login empresarial, métricas en tiempo real, gráficos, tabla de amenazas, actividad live (SSE)
Sensor de Red	Captura de tráfico, detección local, upload automático, heartbeat
Motor de Detección	DDoS, Port Scan, Brute Force, C&C, SQL Injection, mapeo MITRE ATT&CK
📧 Contacto
BlackWolf Security
Email: alejandro.cto@blackwolfsec.io
Dashboard: https://blackwolfsec.blackwolfsec.io