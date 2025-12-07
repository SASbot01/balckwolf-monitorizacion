"""
BLACKWOLF SECURITY - Dashboard Portal
Interfaz web para empresas

Desarrollado por BlackWolf Security
Contacto: alejandro.cto@blackwolfsec.io
"""

import os
import json
import random
import time
import threading
from datetime import datetime
from collections import defaultdict
from typing import Dict, List, Generator

from flask import Flask, render_template, jsonify, Response, request, redirect, url_for, session
from flask_cors import CORS

# Configuración
template_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'templates')
static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')

app = Flask(__name__, template_folder=template_dir, static_folder=static_dir)
app.secret_key = 'blackwolf-security-secret-key-change-in-production'
CORS(app)

# API Backend URL
API_URL = os.getenv("API_URL", "http://localhost:8000")


class DashboardDataProvider:
    """Proveedor de datos para el dashboard"""
    
    def __init__(self):
        self.timeline_data: List[Dict] = []
        self.running = True
        
        # Datos simulados
        self._init_demo_data()
        
        # Thread para actualizar datos
        self.update_thread = threading.Thread(target=self._update_data, daemon=True)
        self.update_thread.start()
    
    def _init_demo_data(self):
        """Inicializar datos de demostración"""
        # Timeline inicial
        for i in range(30):
            self.timeline_data.append({
                "timestamp": datetime.now().isoformat(),
                "type": random.choice(["threat", "alert", "blocked", "scan"]),
                "count": random.randint(1, 20)
            })
    
    def _update_data(self):
        """Actualizar datos periódicamente"""
        while self.running:
            time.sleep(random.uniform(2, 5))
            
            self.timeline_data.append({
                "timestamp": datetime.now().isoformat(),
                "type": random.choice(["threat", "alert", "blocked", "scan"]),
                "count": random.randint(1, 15)
            })
            
            # Mantener límite
            if len(self.timeline_data) > 100:
                self.timeline_data = self.timeline_data[-100:]
    
    def get_dashboard_data(self) -> Dict:
        """Obtener datos del dashboard"""
        return {
            "timestamp": datetime.now().isoformat(),
            "company": {
                "name": "BlackWolf Security",
                "domain": "blackwolfsec.io",
                "plan": "enterprise"
            },
            "stats": {
                "total_threats": random.randint(1000, 5000),
                "threats_today": random.randint(10, 100),
                "active_sensors": random.randint(5, 20),
                "blocked_ips": random.randint(50, 200),
                "data_processed": f"{random.randint(100, 999)} GB"
            },
            "attack_distribution": {
                "DDoS": random.randint(20, 40),
                "Port Scan": random.randint(15, 30),
                "Brute Force": random.randint(10, 25),
                "Malware": random.randint(5, 15),
                "C&C": random.randint(3, 10),
                "SQL Injection": random.randint(2, 8)
            },
            "geographic": {
                "China": random.randint(20, 40),
                "Russia": random.randint(15, 30),
                "USA": random.randint(10, 20),
                "Brazil": random.randint(5, 15),
                "India": random.randint(5, 12),
                "Other": random.randint(10, 20)
            },
            "sensors": self._get_sensors(),
            "timeline": self.timeline_data[-20:],
            "recent_threats": self._get_recent_threats()
        }
    
    def _get_sensors(self) -> List[Dict]:
        """Obtener lista de sensores"""
        return [
            {"id": "sensor_001", "name": "Main Office", "status": "online", "threats": random.randint(0, 50)},
            {"id": "sensor_002", "name": "Data Center", "status": "online", "threats": random.randint(0, 30)},
            {"id": "sensor_003", "name": "Cloud Gateway", "status": "online", "threats": random.randint(0, 40)},
            {"id": "sensor_004", "name": "Branch Office", "status": random.choice(["online", "offline"]), "threats": random.randint(0, 20)},
            {"id": "sensor_005", "name": "DMZ Network", "status": "online", "threats": random.randint(0, 60)}
        ]
    
    def _get_recent_threats(self) -> List[Dict]:
        """Obtener amenazas recientes"""
        threat_types = ["DDoS", "Port Scan", "Brute Force", "Malware", "C&C Communication", "SQL Injection"]
        
        threats = []
        for i in range(10):
            threats.append({
                "id": f"threat_{1000 + i}",
                "timestamp": datetime.now().isoformat(),
                "type": random.choice(threat_types),
                "severity": random.randint(1, 5),
                "src_ip": f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}",
                "dst_ip": f"192.168.1.{random.randint(1, 254)}",
                "dst_port": random.choice([22, 80, 443, 3389, 8080]),
                "status": random.choice(["blocked", "mitigated", "investigating"])
            })
        
        return threats
    
    def generate_live_events(self) -> Generator[str, None, None]:
        """Generar eventos en tiempo real"""
        while True:
            event = {
                "timestamp": datetime.now().isoformat(),
                "type": random.choice(["threat", "alert", "blocked", "scan", "login"]),
                "severity": random.randint(1, 5),
                "src_ip": f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}",
                "message": random.choice([
                    "Threat detected from suspicious IP",
                    "Port scan blocked",
                    "Brute force attempt mitigated",
                    "Malware communication blocked",
                    "DDoS attack detected",
                    "SQL injection attempt blocked"
                ])
            }
            
            yield f"data: {json.dumps(event)}\n\n"
            time.sleep(random.uniform(1, 4))
    
    def get_threat_indicators(self) -> List[Dict]:
        """Obtener indicadores de amenaza"""
        severities = ["critical", "high", "medium", "low"]
        types = ["DGA Domain", "C&C Beaconing", "Lateral Movement", "Data Exfil", "Persistence"]
        
        indicators = []
        for _ in range(random.randint(3, 8)):
            indicators.append({
                "id": f"ind_{random.randint(1000, 9999)}",
                "type": random.choice(types),
                "severity": random.choice(severities),
                "description": "Suspicious activity detected",
                "confidence": random.randint(60, 99),
                "source": random.choice(["Network Sensor", "Endpoint", "SIEM", "Threat Intel"])
            })
        
        # Ordenar por severidad
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        indicators.sort(key=lambda x: severity_order.get(x["severity"], 4))
        
        return indicators


# Instancia global
data_provider = DashboardDataProvider()


# ============================================================================
# RUTAS
# ============================================================================

@app.route('/')
def index():
    """Página principal - redirige al login o dashboard"""
    if 'user' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/login')
def login():
    """Página de login"""
    return render_template('login.html')


@app.route('/dashboard')
def dashboard():
    """Dashboard principal"""
    return render_template('dashboard.html')


@app.route('/threats')
def threats():
    """Página de amenazas"""
    return render_template('threats.html')


@app.route('/sensors')
def sensors():
    """Página de sensores"""
    return render_template('sensors.html')


@app.route('/reports')
def reports():
    """Página de reportes"""
    return render_template('reports.html')


@app.route('/settings')
def settings():
    """Página de configuración"""
    return render_template('settings.html')


# ============================================================================
# API ENDPOINTS
# ============================================================================

@app.route('/api/dashboard/data')
def api_dashboard_data():
    """API para datos del dashboard"""
    return jsonify(data_provider.get_dashboard_data())


@app.route('/api/live_activity')
def api_live_activity():
    """Stream de actividad en tiempo real (SSE)"""
    return Response(
        data_provider.generate_live_events(),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'Connection': 'keep-alive',
            'X-Accel-Buffering': 'no'
        }
    )


@app.route('/api/threat_indicators')
def api_threat_indicators():
    """API para indicadores de amenaza"""
    return jsonify({"indicators": data_provider.get_threat_indicators()})


@app.route('/api/block_ip', methods=['POST'])
def api_block_ip():
    """API para bloquear IP"""
    data = request.get_json()
    ip = data.get('ip')
    reason = data.get('reason', 'Manual block')
    
    # En producción, llamar al API backend
    return jsonify({
        "status": "success",
        "message": f"IP {ip} bloqueada",
        "reason": reason
    })


@app.route('/api/health')
def api_health():
    """Health check"""
    return jsonify({
        "status": "healthy",
        "service": "blackwolf-dashboard",
        "timestamp": datetime.now().isoformat()
    })


# ============================================================================
# MAIN
# ============================================================================

def main():
    print("=" * 60)
    print("🐺 BLACKWOLF SECURITY - Dashboard Portal")
    print("=" * 60)
    print("   Desarrollado por BlackWolf Security")
    print("   Contacto: alejandro.cto@blackwolfsec.io")
    print("=" * 60)
    print(f"📊 Dashboard: http://localhost:5000")
    print("=" * 60)
    
    app.run(host='0.0.0.0', port=5000, debug=False, threaded=True)


if __name__ == '__main__':
    main()

