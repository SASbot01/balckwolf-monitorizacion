"""
BLACKWOLF SECURITY - Motor de Detección de Amenazas
Enterprise Botnet Defense Platform

Desarrollado por BlackWolf Security
Contacto: alejandro.cto@blackwolfsec.io
"""

import re
import hashlib
from datetime import datetime, timedelta
from typing import Dict, List, Set, Optional, Tuple
from dataclasses import dataclass, field
from collections import defaultdict
from enum import Enum
import json
import asyncio


class ThreatLevel(Enum):
    """Niveles de amenaza"""
    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5


class AttackType(Enum):
    """Tipos de ataque detectables"""
    PORT_SCAN = "port_scan"
    DDOS = "ddos"
    BRUTE_FORCE = "brute_force"
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    MALWARE = "malware"
    C2_COMMUNICATION = "c2_communication"
    DATA_EXFILTRATION = "data_exfiltration"
    LATERAL_MOVEMENT = "lateral_movement"
    CREDENTIAL_THEFT = "credential_theft"
    RANSOMWARE = "ransomware"
    BOTNET_ACTIVITY = "botnet_activity"


@dataclass
class ThreatEvent:
    """Evento de amenaza detectado"""
    event_id: str
    timestamp: str
    company_id: str
    sensor_id: str
    threat_level: ThreatLevel
    attack_type: AttackType
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    payload_hash: Optional[str] = None
    indicators: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    confidence: float = 0.0
    raw_data: Optional[Dict] = None
    action_taken: str = "logged"
    
    def to_dict(self) -> Dict:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "company_id": self.company_id,
            "sensor_id": self.sensor_id,
            "threat_level": self.threat_level.value,
            "threat_level_name": self.threat_level.name,
            "attack_type": self.attack_type.value,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "payload_hash": self.payload_hash,
            "indicators": self.indicators,
            "mitre_techniques": self.mitre_techniques,
            "confidence": self.confidence,
            "action_taken": self.action_taken
        }


class BlackWolfThreatDetector:
    """
    Motor principal de detección de amenazas BlackWolf
    Detecta botnets, DDoS, malware y otras amenazas en tiempo real
    """
    
    def __init__(self, company_id: str):
        self.company_id = company_id
        self.detection_rules = self._load_detection_rules()
        self.threat_history: List[ThreatEvent] = []
        self.ip_reputation: Dict[str, float] = {}
        self.connection_tracker: Dict[str, List[float]] = defaultdict(list)
        self.port_scan_tracker: Dict[str, Set[int]] = defaultdict(set)
        self.beaconing_tracker: Dict[str, List[float]] = defaultdict(list)
        
        # Estadísticas
        self.stats = {
            "total_analyzed": 0,
            "threats_detected": 0,
            "blocked_ips": set(),
            "attack_types": defaultdict(int)
        }
        
        # Configuración de umbrales
        self.thresholds = {
            "port_scan_ports": 20,           # Puertos distintos en ventana
            "port_scan_window": 60,          # Segundos
            "ddos_pps": 1000,                # Paquetes por segundo
            "ddos_window": 10,               # Segundos
            "brute_force_attempts": 5,       # Intentos fallidos
            "brute_force_window": 300,       # 5 minutos
            "beaconing_regularity": 0.85,    # Umbral de regularidad
            "beaconing_min_connections": 5,  # Mínimo conexiones para detectar
        }
        
        # Patrones de ataque conocidos
        self.attack_patterns = self._load_attack_patterns()
        
        # DGA patterns para detección de C&C
        self.dga_patterns = [
            r'^[a-z]{12,30}\.(com|net|org|xyz|top|tk|ml)$',
            r'^[0-9a-f]{16,32}\.(com|net|info)$',
            r'^[bcdfghjklmnpqrstvwxz]{8,}\.com$',
            r'^[a-z]{4}\d{4}[a-z]{4}\.(xyz|top|work)$'
        ]
        
        # Lista de TLDs sospechosos
        self.suspicious_tlds = {'.tk', '.ml', '.ga', '.cf', '.xyz', '.top', '.work', '.click', '.loan'}
        
        # Puertos comúnmente usados para C&C
        self.c2_ports = {4444, 5555, 6666, 6667, 8080, 8443, 31337, 12345}
    
    def _load_detection_rules(self) -> Dict:
        """Cargar reglas de detección"""
        return {
            "sql_injection": {
                "patterns": [
                    r"('|\")\s*(OR|AND)\s*('|\")?\s*\d+\s*=\s*\d+",
                    r"UNION\s+(ALL\s+)?SELECT",
                    r"DROP\s+(TABLE|DATABASE)",
                    r"INSERT\s+INTO",
                    r"DELETE\s+FROM",
                    r"UPDATE\s+\w+\s+SET",
                    r";\s*--",
                    r"'\s*;\s*DROP",
                ],
                "severity": ThreatLevel.HIGH
            },
            "xss": {
                "patterns": [
                    r"<script[^>]*>",
                    r"javascript:",
                    r"on(load|error|click|mouseover)\s*=",
                    r"<img[^>]+onerror\s*=",
                    r"<svg[^>]+onload\s*=",
                ],
                "severity": ThreatLevel.MEDIUM
            },
            "command_injection": {
                "patterns": [
                    r";\s*(ls|cat|wget|curl|bash|sh|nc|netcat)",
                    r"\|\s*(ls|cat|wget|curl|bash|sh)",
                    r"\$\((.*)\)",
                    r"`.*`",
                    r"&&\s*(ls|cat|wget|curl)",
                ],
                "severity": ThreatLevel.CRITICAL
            },
            "path_traversal": {
                "patterns": [
                    r"\.\./",
                    r"\.\.\\",
                    r"/etc/passwd",
                    r"/etc/shadow",
                    r"C:\\Windows\\",
                ],
                "severity": ThreatLevel.HIGH
            }
        }
    
    def _load_attack_patterns(self) -> Dict:
        """Cargar patrones de ataque para payload analysis"""
        return {
            "shell_commands": [
                b"/bin/sh", b"/bin/bash", b"cmd.exe", b"powershell",
                b"wget ", b"curl ", b"nc -e", b"ncat"
            ],
            "reconnaissance": [
                b"whoami", b"id", b"uname", b"ifconfig", b"ipconfig",
                b"netstat", b"cat /etc/passwd", b"systeminfo"
            ],
            "persistence": [
                b"crontab", b"schtasks", b"reg add", b"HKEY_",
                b"/etc/rc.local", b"systemctl enable"
            ],
            "exfiltration": [
                b"base64", b"xxd", b"tar czf", b"zip -r",
                b"pastebin", b"transfer.sh"
            ],
            "malware_indicators": [
                b"mimikatz", b"sekurlsa", b"lsadump", b"procdump",
                b"psexec", b"wmic process"
            ]
        }
    
    async def analyze_packet(self, packet_data: Dict) -> Optional[ThreatEvent]:
        """
        Analizar un paquete de red en busca de amenazas
        
        Args:
            packet_data: Diccionario con datos del paquete
            
        Returns:
            ThreatEvent si se detecta amenaza, None si es tráfico normal
        """
        self.stats["total_analyzed"] += 1
        
        src_ip = packet_data.get("src_ip", "")
        dst_ip = packet_data.get("dst_ip", "")
        src_port = packet_data.get("src_port", 0)
        dst_port = packet_data.get("dst_port", 0)
        protocol = packet_data.get("protocol", "TCP")
        payload = packet_data.get("payload", b"")
        timestamp = packet_data.get("timestamp", datetime.now().timestamp())
        sensor_id = packet_data.get("sensor_id", "unknown")
        
        # Lista de detecciones
        detections = []
        
        # 1. Detectar escaneo de puertos
        port_scan = self._detect_port_scan(src_ip, dst_ip, dst_port, timestamp)
        if port_scan:
            detections.append(port_scan)
        
        # 2. Detectar DDoS
        ddos = self._detect_ddos(src_ip, dst_ip, dst_port, timestamp)
        if ddos:
            detections.append(ddos)
        
        # 3. Detectar comunicación C&C
        c2 = self._detect_c2_communication(src_ip, dst_ip, dst_port, timestamp)
        if c2:
            detections.append(c2)
        
        # 4. Detectar beaconing
        beaconing = self._detect_beaconing(src_ip, dst_ip, timestamp)
        if beaconing:
            detections.append(beaconing)
        
        # 5. Analizar payload si existe
        if payload:
            payload_threats = self._analyze_payload(payload, src_ip, dst_ip, dst_port)
            detections.extend(payload_threats)
        
        # 6. Verificar reputación de IP
        ip_threat = self._check_ip_reputation(src_ip)
        if ip_threat:
            detections.append(ip_threat)
        
        # Si hay detecciones, crear evento de amenaza
        if detections:
            # Tomar la detección más severa
            most_severe = max(detections, key=lambda x: x["level"].value)
            
            event = ThreatEvent(
                event_id=hashlib.md5(f"{src_ip}:{dst_ip}:{timestamp}".encode()).hexdigest()[:16],
                timestamp=datetime.now().isoformat(),
                company_id=self.company_id,
                sensor_id=sensor_id,
                threat_level=most_severe["level"],
                attack_type=most_severe["type"],
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                payload_hash=hashlib.md5(payload).hexdigest() if payload else None,
                indicators=most_severe.get("indicators", []),
                mitre_techniques=most_severe.get("mitre", []),
                confidence=most_severe.get("confidence", 0.8),
                raw_data=packet_data
            )
            
            self.threat_history.append(event)
            self.stats["threats_detected"] += 1
            self.stats["attack_types"][event.attack_type.value] += 1
            
            return event
        
        return None
    
    def _detect_port_scan(self, src_ip: str, dst_ip: str, dst_port: int, 
                          timestamp: float) -> Optional[Dict]:
        """Detectar escaneo de puertos"""
        key = f"{src_ip}->{dst_ip}"
        
        # Registrar puerto
        self.port_scan_tracker[key].add(dst_port)
        
        # Limpiar puertos antiguos (más de 60 segundos)
        # En producción esto debería usar ventana temporal real
        
        if len(self.port_scan_tracker[key]) >= self.thresholds["port_scan_ports"]:
            ports_scanned = len(self.port_scan_tracker[key])
            
            # Limpiar después de detectar
            self.port_scan_tracker[key] = set()
            
            return {
                "level": ThreatLevel.MEDIUM,
                "type": AttackType.PORT_SCAN,
                "indicators": [
                    f"port_scan_detected",
                    f"ports_scanned:{ports_scanned}",
                    f"source:{src_ip}"
                ],
                "mitre": ["T1046 - Network Service Scanning"],
                "confidence": 0.85
            }
        
        return None
    
    def _detect_ddos(self, src_ip: str, dst_ip: str, dst_port: int,
                     timestamp: float) -> Optional[Dict]:
        """Detectar ataque DDoS"""
        key = f"ddos:{dst_ip}:{dst_port}"
        current_time = timestamp
        
        # Registrar conexión
        self.connection_tracker[key].append(current_time)
        
        # Limpiar conexiones antiguas (fuera de ventana)
        window_start = current_time - self.thresholds["ddos_window"]
        self.connection_tracker[key] = [
            t for t in self.connection_tracker[key] if t > window_start
        ]
        
        connections_in_window = len(self.connection_tracker[key])
        pps = connections_in_window / self.thresholds["ddos_window"]
        
        if pps >= self.thresholds["ddos_pps"]:
            return {
                "level": ThreatLevel.CRITICAL,
                "type": AttackType.DDOS,
                "indicators": [
                    f"ddos_attack_detected",
                    f"packets_per_second:{pps:.0f}",
                    f"target:{dst_ip}:{dst_port}"
                ],
                "mitre": ["T1498 - Network Denial of Service"],
                "confidence": 0.95
            }
        
        return None
    
    def _detect_c2_communication(self, src_ip: str, dst_ip: str, 
                                  dst_port: int, timestamp: float) -> Optional[Dict]:
        """Detectar comunicación con servidor C&C"""
        indicators = []
        confidence = 0.0
        
        # Verificar puerto C&C conocido
        if dst_port in self.c2_ports:
            indicators.append(f"suspicious_port:{dst_port}")
            confidence += 0.3
        
        # Verificar si el destino parece un dominio DGA
        # En producción, dst_ip sería resuelto a dominio
        
        # Verificar patrones de comunicación
        key = f"{src_ip}->{dst_ip}"
        self.beaconing_tracker[key].append(timestamp)
        
        if len(self.beaconing_tracker[key]) >= self.thresholds["beaconing_min_connections"]:
            regularity = self._calculate_beaconing_regularity(self.beaconing_tracker[key])
            if regularity > self.thresholds["beaconing_regularity"]:
                indicators.append(f"beaconing_pattern:regularity_{regularity:.2f}")
                confidence += 0.5
        
        if confidence >= 0.6:
            return {
                "level": ThreatLevel.HIGH,
                "type": AttackType.C2_COMMUNICATION,
                "indicators": indicators,
                "mitre": ["T1071 - Application Layer Protocol", "T1573 - Encrypted Channel"],
                "confidence": min(confidence, 1.0)
            }
        
        return None
    
    def _detect_beaconing(self, src_ip: str, dst_ip: str, 
                          timestamp: float) -> Optional[Dict]:
        """Detectar patrón de beaconing (comunicación periódica)"""
        key = f"{src_ip}->{dst_ip}"
        
        # Ya registrado en c2 detection
        if len(self.beaconing_tracker[key]) < self.thresholds["beaconing_min_connections"]:
            return None
        
        regularity = self._calculate_beaconing_regularity(self.beaconing_tracker[key])
        
        if regularity > self.thresholds["beaconing_regularity"]:
            # Calcular intervalo promedio
            timestamps = sorted(self.beaconing_tracker[key])
            intervals = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
            avg_interval = sum(intervals) / len(intervals) if intervals else 0
            
            return {
                "level": ThreatLevel.HIGH,
                "type": AttackType.BOTNET_ACTIVITY,
                "indicators": [
                    f"beaconing_detected",
                    f"regularity:{regularity:.2f}",
                    f"avg_interval:{avg_interval:.1f}s",
                    f"connections:{len(timestamps)}"
                ],
                "mitre": ["T1571 - Non-Standard Port", "T1095 - Non-Application Layer Protocol"],
                "confidence": regularity
            }
        
        return None
    
    def _calculate_beaconing_regularity(self, timestamps: List[float]) -> float:
        """Calcular regularidad de intervalos (para detectar beaconing)"""
        if len(timestamps) < 3:
            return 0.0
        
        sorted_ts = sorted(timestamps)
        intervals = [sorted_ts[i+1] - sorted_ts[i] for i in range(len(sorted_ts)-1)]
        
        if not intervals:
            return 0.0
        
        avg_interval = sum(intervals) / len(intervals)
        if avg_interval == 0:
            return 0.0
        
        # Calcular coeficiente de variación
        variance = sum((i - avg_interval) ** 2 for i in intervals) / len(intervals)
        std_dev = variance ** 0.5
        cv = std_dev / avg_interval
        
        # Regularidad = 1 - CV (normalizado)
        regularity = max(0, 1 - cv)
        return regularity
    
    def _analyze_payload(self, payload: bytes, src_ip: str, dst_ip: str,
                         dst_port: int) -> List[Dict]:
        """Analizar payload en busca de patrones maliciosos"""
        threats = []
        
        # Convertir a string para análisis de patrones
        try:
            payload_str = payload.decode('utf-8', errors='ignore')
        except:
            payload_str = ""
        
        # Verificar reglas de detección (SQL injection, XSS, etc.)
        for rule_name, rule_data in self.detection_rules.items():
            for pattern in rule_data["patterns"]:
                if re.search(pattern, payload_str, re.IGNORECASE):
                    attack_type_map = {
                        "sql_injection": AttackType.SQL_INJECTION,
                        "xss": AttackType.XSS,
                        "command_injection": AttackType.MALWARE,
                        "path_traversal": AttackType.DATA_EXFILTRATION
                    }
                    
                    threats.append({
                        "level": rule_data["severity"],
                        "type": attack_type_map.get(rule_name, AttackType.MALWARE),
                        "indicators": [f"{rule_name}_detected", f"pattern_matched"],
                        "mitre": self._get_mitre_for_attack(rule_name),
                        "confidence": 0.9
                    })
                    break  # Una detección por regla es suficiente
        
        # Verificar patrones de ataque en binario
        for category, patterns in self.attack_patterns.items():
            for pattern in patterns:
                if pattern in payload:
                    attack_type_map = {
                        "shell_commands": AttackType.MALWARE,
                        "reconnaissance": AttackType.LATERAL_MOVEMENT,
                        "persistence": AttackType.MALWARE,
                        "exfiltration": AttackType.DATA_EXFILTRATION,
                        "malware_indicators": AttackType.CREDENTIAL_THEFT
                    }
                    
                    threats.append({
                        "level": ThreatLevel.HIGH,
                        "type": attack_type_map.get(category, AttackType.MALWARE),
                        "indicators": [f"{category}_pattern", pattern.decode('utf-8', errors='ignore')],
                        "mitre": self._get_mitre_for_category(category),
                        "confidence": 0.85
                    })
                    break
        
        return threats
    
    def _check_ip_reputation(self, ip: str) -> Optional[Dict]:
        """Verificar reputación de IP"""
        # En producción, consultar bases de datos de reputación
        # AbuseIPDB, VirusTotal, AlienVault OTX, etc.
        
        if ip in self.stats["blocked_ips"]:
            return {
                "level": ThreatLevel.HIGH,
                "type": AttackType.BOTNET_ACTIVITY,
                "indicators": ["blocked_ip", "previous_malicious_activity"],
                "mitre": ["T1090 - Proxy"],
                "confidence": 0.95
            }
        
        # Verificar reputación almacenada
        if ip in self.ip_reputation and self.ip_reputation[ip] < 0.3:
            return {
                "level": ThreatLevel.MEDIUM,
                "type": AttackType.BOTNET_ACTIVITY,
                "indicators": ["low_reputation_ip", f"score:{self.ip_reputation[ip]:.2f}"],
                "mitre": ["T1090 - Proxy"],
                "confidence": 0.7
            }
        
        return None
    
    def _get_mitre_for_attack(self, attack_type: str) -> List[str]:
        """Obtener técnicas MITRE ATT&CK para tipo de ataque"""
        mitre_mapping = {
            "sql_injection": ["T1190 - Exploit Public-Facing Application"],
            "xss": ["T1059.007 - JavaScript"],
            "command_injection": ["T1059 - Command and Scripting Interpreter"],
            "path_traversal": ["T1083 - File and Directory Discovery"]
        }
        return mitre_mapping.get(attack_type, [])
    
    def _get_mitre_for_category(self, category: str) -> List[str]:
        """Obtener técnicas MITRE para categoría de patrón"""
        mitre_mapping = {
            "shell_commands": ["T1059 - Command and Scripting Interpreter"],
            "reconnaissance": ["T1082 - System Information Discovery"],
            "persistence": ["T1547 - Boot or Logon Autostart Execution"],
            "exfiltration": ["T1048 - Exfiltration Over Alternative Protocol"],
            "malware_indicators": ["T1003 - OS Credential Dumping"]
        }
        return mitre_mapping.get(category, [])
    
    def block_ip(self, ip: str, reason: str = "manual") -> bool:
        """Bloquear una IP"""
        self.stats["blocked_ips"].add(ip)
        self.ip_reputation[ip] = 0.0
        return True
    
    def unblock_ip(self, ip: str) -> bool:
        """Desbloquear una IP"""
        self.stats["blocked_ips"].discard(ip)
        self.ip_reputation[ip] = 0.5
        return True
    
    def get_statistics(self) -> Dict:
        """Obtener estadísticas del detector"""
        return {
            "company_id": self.company_id,
            "total_analyzed": self.stats["total_analyzed"],
            "threats_detected": self.stats["threats_detected"],
            "blocked_ips_count": len(self.stats["blocked_ips"]),
            "attack_types": dict(self.stats["attack_types"]),
            "detection_rate": self.stats["threats_detected"] / max(self.stats["total_analyzed"], 1),
            "timestamp": datetime.now().isoformat()
        }
    
    def get_recent_threats(self, limit: int = 100) -> List[Dict]:
        """Obtener amenazas recientes"""
        return [t.to_dict() for t in self.threat_history[-limit:]]
    
    def export_threats(self, format: str = "json") -> str:
        """Exportar amenazas en formato especificado"""
        threats = [t.to_dict() for t in self.threat_history]
        
        if format == "json":
            return json.dumps(threats, indent=2)
        elif format == "csv":
            if not threats:
                return ""
            headers = threats[0].keys()
            lines = [",".join(headers)]
            for t in threats:
                lines.append(",".join(str(t.get(h, "")) for h in headers))
            return "\n".join(lines)
        
        return json.dumps(threats)

