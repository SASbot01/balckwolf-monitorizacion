"""
BLACKWOLF SECURITY - Sensor de Red Empresarial
Se instala en la red del cliente y envía datos al servidor central

Desarrollado por BlackWolf Security
Contacto: alejandro.cto@blackwolfsec.io
"""

import asyncio
import json
import socket
import struct
import time
import random
import hashlib
import platform
import os
from datetime import datetime
from typing import Dict, List, Optional
from dataclasses import dataclass, asdict
from collections import defaultdict
import sys

try:
    import aiohttp
except ImportError:
    print("⚠️  Instalando aiohttp...")
    import subprocess
    subprocess.check_call([sys.executable, "-m", "pip", "install", "aiohttp"])
    import aiohttp

try:
    import psutil
except ImportError:
    print("⚠️  Instalando psutil...")
    import subprocess
    subprocess.check_call([sys.executable, "-m", "pip", "install", "psutil"])
    import psutil


@dataclass
class SensorConfig:
    """Configuración del sensor empresarial BlackWolf"""
    company_id: str
    api_key: str
    central_server: str = "https://api.blackwolfsec.io"
    sensor_id: str = None
    sensor_name: str = None
    capture_interfaces: List[str] = None
    upload_interval: int = 10  # segundos
    max_batch_size: int = 1000
    enable_deep_inspection: bool = True
    alert_threshold: int = 3  # Nivel de amenaza para alertar
    
    def __post_init__(self):
        if not self.sensor_id:
            hostname = socket.gethostname()
            self.sensor_id = f"bw_sensor_{hashlib.md5(f'{self.company_id}:{hostname}'.encode()).hexdigest()[:12]}"
        if not self.sensor_name:
            self.sensor_name = f"BlackWolf Sensor - {socket.gethostname()}"
        if not self.capture_interfaces:
            self.capture_interfaces = self._get_network_interfaces()
    
    def _get_network_interfaces(self) -> List[str]:
        """Obtener interfaces de red disponibles"""
        interfaces = []
        try:
            net_if = psutil.net_if_addrs()
            for iface in net_if.keys():
                if not iface.startswith('lo') and not iface.startswith('Loopback'):
                    interfaces.append(iface)
        except:
            interfaces = ["eth0", "wlan0"]
        return interfaces if interfaces else ["eth0"]


class BlackWolfNetworkSensor:
    """
    Sensor de red empresarial BlackWolf Security
    Captura y analiza tráfico de red en tiempo real
    """
    
    def __init__(self, config: SensorConfig):
        self.config = config
        self.captured_data: List[Dict] = []
        self.threat_events: List[Dict] = []
        self.session: Optional[aiohttp.ClientSession] = None
        self.running = False
        
        # Firmas de ataque para detección local
        self.attack_signatures = self._load_attack_signatures()
        
        # Estadísticas del sensor
        self.stats = {
            "packets_captured": 0,
            "threats_detected": 0,
            "data_uploaded": 0,
            "last_upload": None,
            "start_time": datetime.now().isoformat(),
            "errors": 0
        }
        
        # Tracking para detección
        self.connection_tracker: Dict[str, List[float]] = defaultdict(list)
        self.port_scan_tracker: Dict[str, set] = defaultdict(set)
        
        # Sistema de información
        self.system_info = self._get_system_info()
    
    def _load_attack_signatures(self) -> Dict:
        """Cargar firmas de ataque para detección local"""
        return {
            "port_scan": {
                "description": "Escaneo de puertos detectado",
                "threshold": 50,
                "time_window": 60,
                "severity": 3
            },
            "ddos_attack": {
                "description": "Posible ataque DDoS",
                "threshold": 1000,
                "time_window": 10,
                "severity": 5
            },
            "brute_force": {
                "description": "Ataque de fuerza bruta",
                "threshold": 10,
                "time_window": 300,
                "severity": 4
            },
            "sql_injection": {
                "description": "Intento de inyección SQL",
                "patterns": ["' OR '1'='1", "UNION SELECT", "DROP TABLE", "; --"],
                "severity": 5
            },
            "suspicious_dns": {
                "description": "Consulta DNS sospechosa",
                "patterns": [".tk", ".ml", ".xyz", ".top"],
                "severity": 3
            },
            "c2_communication": {
                "description": "Posible comunicación C&C",
                "ports": [4444, 5555, 6666, 6667, 8080, 31337],
                "severity": 5
            }
        }
    
    def _get_system_info(self) -> Dict:
        """Obtener información del sistema"""
        return {
            "hostname": socket.gethostname(),
            "platform": platform.system(),
            "platform_version": platform.version(),
            "architecture": platform.machine(),
            "processor": platform.processor(),
            "python_version": platform.python_version(),
            "sensor_version": "1.0.0",
            "interfaces": self.config.capture_interfaces
        }
    
    async def start(self):
        """Iniciar el sensor de red"""
        self.running = True
        
        print("=" * 60)
        print("🐺 BLACKWOLF SECURITY - Network Sensor")
        print("=" * 60)
        print(f"📋 Empresa: {self.config.company_id}")
        print(f"🔑 Sensor ID: {self.config.sensor_id}")
        print(f"📡 Interfaces: {', '.join(self.config.capture_interfaces)}")
        print(f"🌐 Servidor: {self.config.central_server}")
        print("=" * 60)
        
        # Crear sesión HTTP
        timeout = aiohttp.ClientTimeout(total=30)
        self.session = aiohttp.ClientSession(timeout=timeout)
        
        # Registrar sensor en el servidor central
        await self._register_sensor()
        
        # Iniciar tareas concurrentes
        tasks = [
            asyncio.create_task(self._capture_loop()),
            asyncio.create_task(self._upload_loop()),
            asyncio.create_task(self._heartbeat_loop()),
            asyncio.create_task(self._stats_loop())
        ]
        
        try:
            await asyncio.gather(*tasks)
        except asyncio.CancelledError:
            print("\n🛑 Sensor detenido")
        finally:
            await self.stop()
    
    async def _register_sensor(self):
        """Registrar sensor en el servidor central"""
        try:
            payload = {
                "company_id": self.config.company_id,
                "sensor_id": self.config.sensor_id,
                "sensor_name": self.config.sensor_name,
                "api_key": self.config.api_key,
                "system_info": self.system_info,
                "timestamp": datetime.now().isoformat()
            }
            
            async with self.session.post(
                f"{self.config.central_server}/api/v1/sensors/register",
                json=payload,
                headers={"X-API-Key": self.config.api_key}
            ) as response:
                if response.status == 200:
                    data = await response.json()
                    print(f"✅ Sensor registrado exitosamente")
                    return True
                else:
                    print(f"⚠️  Error registrando sensor: {response.status}")
                    return False
        except Exception as e:
            print(f"⚠️  Error de conexión: {e}")
            return False
    
    async def _capture_loop(self):
        """Bucle principal de captura de tráfico"""
        print("📡 Iniciando captura de tráfico...")
        
        # En producción, usar scapy o libpcap
        # Aquí simulamos captura para demostración
        
        while self.running:
            try:
                # Simular captura de paquete
                packet = self._simulate_packet_capture()
                
                if packet:
                    self.stats["packets_captured"] += 1
                    
                    # Analizar paquete localmente
                    threat = self._analyze_packet(packet)
                    
                    if threat:
                        self.stats["threats_detected"] += 1
                        self.threat_events.append(threat)
                        
                        # Alerta inmediata si es severo
                        if threat.get("severity", 0) >= self.config.alert_threshold:
                            await self._send_immediate_alert(threat)
                    
                    # Agregar a buffer para upload
                    self.captured_data.append(packet)
                    
                    # Control de buffer
                    if len(self.captured_data) >= self.config.max_batch_size:
                        await self._upload_data()
                
                # Pequeña pausa para no saturar CPU
                await asyncio.sleep(0.01)
                
            except Exception as e:
                self.stats["errors"] += 1
                print(f"⚠️  Error en captura: {e}")
                await asyncio.sleep(1)
    
    def _simulate_packet_capture(self) -> Optional[Dict]:
        """Simular captura de paquete (para testing)"""
        # En producción, usar scapy/libpcap
        
        # Simular diferentes tipos de tráfico
        traffic_types = [
            ("normal", 0.85),      # 85% tráfico normal
            ("port_scan", 0.05),   # 5% escaneo
            ("ddos", 0.03),        # 3% DDoS
            ("brute_force", 0.03), # 3% fuerza bruta
            ("c2", 0.02),          # 2% C&C
            ("malware", 0.02)      # 2% malware
        ]
        
        # Seleccionar tipo basado en probabilidad
        rand = random.random()
        cumulative = 0
        traffic_type = "normal"
        
        for t_type, prob in traffic_types:
            cumulative += prob
            if rand <= cumulative:
                traffic_type = t_type
                break
        
        # Generar datos según tipo
        if traffic_type == "port_scan":
            src_ip = f"10.0.{random.randint(1, 254)}.{random.randint(1, 254)}"
            dst_ip = f"192.168.1.{random.randint(1, 254)}"
            dst_port = random.randint(1, 1000)
        elif traffic_type == "ddos":
            src_ip = f"172.16.{random.randint(0, 255)}.{random.randint(1, 254)}"
            dst_ip = "192.168.1.100"  # Servidor objetivo
            dst_port = 80
        elif traffic_type == "brute_force":
            src_ip = f"198.51.100.{random.randint(1, 254)}"
            dst_ip = f"192.168.1.{random.randint(1, 50)}"
            dst_port = 22  # SSH
        elif traffic_type == "c2":
            src_ip = f"192.168.1.{random.randint(100, 200)}"
            dst_ip = f"103.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 254)}"
            dst_port = random.choice([4444, 6667, 8080])
        elif traffic_type == "malware":
            src_ip = f"192.168.1.{random.randint(1, 254)}"
            dst_ip = f"185.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 254)}"
            dst_port = random.choice([443, 8443])
        else:
            # Tráfico normal
            src_ip = f"192.168.1.{random.randint(2, 254)}"
            dst_ip = f"8.8.8.{random.randint(1, 254)}"
            dst_port = random.choice([80, 443, 53, 22, 25])
        
        return {
            "timestamp": datetime.now().isoformat(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": random.randint(1024, 65535),
            "dst_port": dst_port,
            "protocol": random.choice(["TCP", "UDP"]),
            "size": random.randint(64, 1500),
            "sensor_id": self.config.sensor_id,
            "traffic_type": traffic_type if traffic_type != "normal" else None
        }
    
    def _analyze_packet(self, packet: Dict) -> Optional[Dict]:
        """Analizar paquete en busca de amenazas"""
        src_ip = packet.get("src_ip", "")
        dst_ip = packet.get("dst_ip", "")
        dst_port = packet.get("dst_port", 0)
        traffic_type = packet.get("traffic_type")
        
        # Detección basada en tipo de tráfico simulado
        if traffic_type == "port_scan":
            return self._create_threat_event(
                packet, "port_scan", 3,
                ["port_scanning_detected", f"target:{dst_ip}"]
            )
        
        elif traffic_type == "ddos":
            return self._create_threat_event(
                packet, "ddos_attack", 5,
                ["ddos_detected", f"target:{dst_ip}:{dst_port}"]
            )
        
        elif traffic_type == "brute_force":
            return self._create_threat_event(
                packet, "brute_force", 4,
                ["brute_force_detected", f"service:SSH", f"target:{dst_ip}"]
            )
        
        elif traffic_type == "c2":
            return self._create_threat_event(
                packet, "c2_communication", 5,
                ["c2_communication_detected", f"c2_server:{dst_ip}:{dst_port}"]
            )
        
        elif traffic_type == "malware":
            return self._create_threat_event(
                packet, "malware_traffic", 4,
                ["suspicious_outbound_traffic", f"destination:{dst_ip}"]
            )
        
        # Detección adicional basada en puertos C&C conocidos
        if dst_port in self.attack_signatures["c2_communication"]["ports"]:
            return self._create_threat_event(
                packet, "suspicious_port", 3,
                [f"suspicious_port:{dst_port}"]
            )
        
        return None
    
    def _create_threat_event(self, packet: Dict, threat_type: str, 
                              severity: int, indicators: List[str]) -> Dict:
        """Crear evento de amenaza"""
        return {
            "event_id": hashlib.md5(
                f"{packet['src_ip']}:{packet['dst_ip']}:{datetime.now().timestamp()}".encode()
            ).hexdigest()[:16],
            "timestamp": datetime.now().isoformat(),
            "company_id": self.config.company_id,
            "sensor_id": self.config.sensor_id,
            "threat_type": threat_type,
            "severity": severity,
            "src_ip": packet.get("src_ip"),
            "dst_ip": packet.get("dst_ip"),
            "src_port": packet.get("src_port"),
            "dst_port": packet.get("dst_port"),
            "protocol": packet.get("protocol"),
            "indicators": indicators,
            "raw_packet": packet
        }
    
    async def _send_immediate_alert(self, threat: Dict):
        """Enviar alerta inmediata para amenazas severas"""
        try:
            payload = {
                "type": "immediate_alert",
                "company_id": self.config.company_id,
                "sensor_id": self.config.sensor_id,
                "threat": threat,
                "timestamp": datetime.now().isoformat()
            }
            
            async with self.session.post(
                f"{self.config.central_server}/api/v1/alerts/immediate",
                json=payload,
                headers={"X-API-Key": self.config.api_key}
            ) as response:
                if response.status == 200:
                    print(f"🚨 Alerta enviada: {threat['threat_type']} (Severidad: {threat['severity']})")
                else:
                    print(f"⚠️  Error enviando alerta: {response.status}")
        
        except Exception as e:
            print(f"⚠️  Error enviando alerta: {e}")
    
    async def _upload_loop(self):
        """Bucle para subir datos al servidor central"""
        while self.running:
            try:
                await asyncio.sleep(self.config.upload_interval)
                
                if self.captured_data or self.threat_events:
                    await self._upload_data()
                    
            except Exception as e:
                self.stats["errors"] += 1
                print(f"⚠️  Error en upload loop: {e}")
                await asyncio.sleep(30)
    
    async def _upload_data(self):
        """Subir datos al servidor central"""
        if not self.session:
            return
        
        # Preparar payload
        data_to_upload = self.captured_data[:self.config.max_batch_size]
        threats_to_upload = self.threat_events[:]
        
        payload = {
            "company_id": self.config.company_id,
            "sensor_id": self.config.sensor_id,
            "api_key": self.config.api_key,
            "timestamp": datetime.now().isoformat(),
            "packets": data_to_upload,
            "threats": threats_to_upload,
            "stats": self.stats
        }
        
        try:
            async with self.session.post(
                f"{self.config.central_server}/api/v1/sensors/upload",
                json=payload,
                headers={"X-API-Key": self.config.api_key}
            ) as response:
                if response.status == 200:
                    result = await response.json()
                    
                    # Limpiar datos subidos
                    self.captured_data = self.captured_data[self.config.max_batch_size:]
                    self.threat_events = []
                    
                    self.stats["data_uploaded"] += len(data_to_upload)
                    self.stats["last_upload"] = datetime.now().isoformat()
                    
                    print(f"✅ Datos subidos: {len(data_to_upload)} paquetes, {len(threats_to_upload)} amenazas")
                    
                    # Procesar comandos del servidor
                    if result.get("commands"):
                        await self._process_commands(result["commands"])
                else:
                    print(f"⚠️  Error subiendo datos: {response.status}")
                    
        except Exception as e:
            print(f"⚠️  Error de conexión: {e}")
    
    async def _process_commands(self, commands: List[Dict]):
        """Procesar comandos recibidos del servidor"""
        for cmd in commands:
            cmd_type = cmd.get("type")
            
            if cmd_type == "update_config":
                # Actualizar configuración
                new_config = cmd.get("config", {})
                if "upload_interval" in new_config:
                    self.config.upload_interval = new_config["upload_interval"]
                if "alert_threshold" in new_config:
                    self.config.alert_threshold = new_config["alert_threshold"]
                print(f"⚙️  Configuración actualizada")
            
            elif cmd_type == "block_ip":
                ip = cmd.get("ip")
                # En producción, agregar regla de firewall
                print(f"🛡️  IP bloqueada: {ip}")
            
            elif cmd_type == "restart":
                print("🔄 Reiniciando sensor...")
                # Lógica de reinicio
    
    async def _heartbeat_loop(self):
        """Enviar heartbeat periódico"""
        while self.running:
            try:
                await asyncio.sleep(60)  # Cada minuto
                
                payload = {
                    "company_id": self.config.company_id,
                    "sensor_id": self.config.sensor_id,
                    "status": "online",
                    "stats": self.stats,
                    "system_info": self._get_current_system_stats(),
                    "timestamp": datetime.now().isoformat()
                }
                
                async with self.session.post(
                    f"{self.config.central_server}/api/v1/sensors/heartbeat",
                    json=payload,
                    headers={"X-API-Key": self.config.api_key}
                ) as response:
                    if response.status != 200:
                        print(f"⚠️  Heartbeat failed: {response.status}")
                        
            except Exception as e:
                print(f"⚠️  Error en heartbeat: {e}")
    
    def _get_current_system_stats(self) -> Dict:
        """Obtener estadísticas actuales del sistema"""
        try:
            return {
                "cpu_percent": psutil.cpu_percent(),
                "memory_percent": psutil.virtual_memory().percent,
                "disk_percent": psutil.disk_usage('/').percent if os.name != 'nt' else psutil.disk_usage('C:\\').percent,
                "network_io": dict(psutil.net_io_counters()._asdict()),
                "timestamp": datetime.now().isoformat()
            }
        except:
            return {}
    
    async def _stats_loop(self):
        """Mostrar estadísticas periódicamente"""
        while self.running:
            await asyncio.sleep(60)
            print(f"📊 Stats - Paquetes: {self.stats['packets_captured']}, "
                  f"Amenazas: {self.stats['threats_detected']}, "
                  f"Subidos: {self.stats['data_uploaded']}")
    
    async def stop(self):
        """Detener el sensor"""
        self.running = False
        
        # Subir datos pendientes
        if self.captured_data or self.threat_events:
            await self._upload_data()
        
        if self.session:
            await self.session.close()
        
        print("🛑 Sensor detenido correctamente")
        print(f"📊 Resumen final:")
        print(f"   - Paquetes capturados: {self.stats['packets_captured']}")
        print(f"   - Amenazas detectadas: {self.stats['threats_detected']}")
        print(f"   - Datos subidos: {self.stats['data_uploaded']}")


async def main():
    """Función principal"""
    import argparse
    
    parser = argparse.ArgumentParser(description="BlackWolf Security Network Sensor")
    parser.add_argument("--company", type=str, required=True, help="ID de la empresa")
    parser.add_argument("--apikey", type=str, required=True, help="API Key")
    parser.add_argument("--server", type=str, default="http://localhost:8000", 
                       help="URL del servidor central")
    
    args = parser.parse_args()
    
    config = SensorConfig(
        company_id=args.company,
        api_key=args.apikey,
        central_server=args.server
    )
    
    sensor = BlackWolfNetworkSensor(config)
    
    try:
        await sensor.start()
    except KeyboardInterrupt:
        await sensor.stop()


if __name__ == "__main__":
    print("🐺 BlackWolf Security - Network Sensor")
    print("Contacto: alejandro.cto@blackwolfsec.io")
    print()
    
    asyncio.run(main())

