"""
BLACKWOLF SECURITY - API Gateway Central
Servidor central para la plataforma de defensa contra botnets

Desarrollado por BlackWolf Security
Contacto: alejandro.cto@blackwolfsec.io
"""

from fastapi import FastAPI, HTTPException, Depends, BackgroundTasks, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm, APIKeyHeader
from fastapi.responses import StreamingResponse, JSONResponse
from pydantic import BaseModel, EmailStr, Field
from typing import List, Dict, Optional, Any
from datetime import datetime, timedelta
from collections import defaultdict
from contextlib import asynccontextmanager
import secrets
import hashlib
import json
import asyncio
import jwt
from passlib.context import CryptContext
import uuid

# Configuración
SECRET_KEY = secrets.token_hex(32)
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24  # 24 horas

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


# ============================================================================
# MODELOS PYDANTIC
# ============================================================================

class CompanyCreate(BaseModel):
    """Registro de nueva empresa"""
    company_name: str = Field(..., min_length=2, max_length=100)
    domain: str = Field(..., min_length=4)
    contact_email: EmailStr
    contact_phone: str = Field(..., min_length=8)
    plan: str = Field(default="starter", regex="^(starter|pro|enterprise)$")


class UserCreate(BaseModel):
    """Crear nuevo usuario"""
    email: EmailStr
    password: str = Field(..., min_length=8)
    full_name: str = Field(..., min_length=2)
    role: str = Field(default="user", regex="^(admin|user|viewer)$")


class UserLogin(BaseModel):
    """Login de usuario"""
    email: EmailStr
    password: str
    company_domain: str


class Token(BaseModel):
    """Token de acceso"""
    access_token: str
    token_type: str
    expires_in: int
    user: Dict


class SensorRegister(BaseModel):
    """Registro de sensor"""
    company_id: str
    sensor_id: str
    sensor_name: str
    system_info: Dict


class SensorDataUpload(BaseModel):
    """Datos del sensor"""
    company_id: str
    sensor_id: str
    api_key: str
    timestamp: str
    packets: List[Dict] = []
    threats: List[Dict] = []
    stats: Dict = {}


class ThreatAlert(BaseModel):
    """Alerta de amenaza"""
    type: str
    company_id: str
    sensor_id: str
    threat: Dict
    timestamp: str


class BlockIPRequest(BaseModel):
    """Solicitud de bloqueo de IP"""
    ip_address: str
    reason: str
    duration_hours: int = 24


# ============================================================================
# BASE DE DATOS EN MEMORIA (En producción usar MongoDB/PostgreSQL)
# ============================================================================

class Database:
    """Base de datos simulada"""
    
    def __init__(self):
        self.companies: Dict[str, Dict] = {}
        self.users: Dict[str, Dict] = {}
        self.sensors: Dict[str, Dict] = {}
        self.threats: List[Dict] = []
        self.blocked_ips: Dict[str, Dict] = {}
        self.audit_logs: List[Dict] = []
        self.sessions: Dict[str, Dict] = {}
        self.api_keys: Dict[str, str] = {}  # api_key -> company_id
        
        # Inicializar con datos de BlackWolf
        self._init_blackwolf_data()
    
    def _init_blackwolf_data(self):
        """Inicializar datos de BlackWolf Security"""
        # Empresa BlackWolf
        blackwolf_api_key = hashlib.sha256(
            f"blackwolfsec.io:{datetime.now().isoformat()}".encode()
        ).hexdigest()
        
        self.companies["blackwolfsec.io"] = {
            "id": "blackwolfsec.io",
            "company_name": "BlackWolf Security",
            "domain": "blackwolfsec.io",
            "contact_email": "alejandro.cto@blackwolfsec.io",
            "contact_phone": "+1234567890",
            "plan": "enterprise",
            "api_key": blackwolf_api_key,
            "status": "active",
            "registered_at": datetime.now().isoformat(),
            "sensors": [],
            "total_threats": 0,
            "settings": {
                "theme": "dark",
                "notifications": True,
                "auto_block": True,
                "alert_threshold": 4
            }
        }
        
        self.api_keys[blackwolf_api_key] = "blackwolfsec.io"
        
        # Usuario admin de BlackWolf
        admin_password = pwd_context.hash("BlackWolf2024!")
        
        self.users["blackwolfsec.io:alejandro.cto@blackwolfsec.io"] = {
            "id": "blackwolfsec.io:alejandro.cto@blackwolfsec.io",
            "email": "alejandro.cto@blackwolfsec.io",
            "full_name": "Alejandro - CTO",
            "company_id": "blackwolfsec.io",
            "role": "admin",
            "hashed_password": admin_password,
            "is_active": True,
            "created_at": datetime.now().isoformat(),
            "last_login": None,
            "permissions": ["all"]
        }
        
        print(f"🐺 BlackWolf Security inicializado")
        print(f"   API Key: {blackwolf_api_key[:20]}...")
        print(f"   Admin: alejandro.cto@blackwolfsec.io")

db = Database()


# ============================================================================
# FUNCIONES DE AUTENTICACIÓN
# ============================================================================

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta = None) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=15))
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def verify_token(token: str) -> Dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expirado")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token inválido")


async def get_current_user(token: str = Depends(oauth2_scheme)) -> Dict:
    """Obtener usuario actual desde token"""
    payload = verify_token(token)
    user_id = payload.get("user_id")
    
    if user_id not in db.users:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    
    user = db.users[user_id]
    if not user.get("is_active"):
        raise HTTPException(status_code=403, detail="Usuario desactivado")
    
    return user


async def verify_api_key(api_key: str = Depends(api_key_header)) -> Dict:
    """Verificar API key de empresa/sensor"""
    if not api_key:
        raise HTTPException(status_code=401, detail="API key requerida")
    
    company_id = db.api_keys.get(api_key)
    if not company_id or company_id not in db.companies:
        raise HTTPException(status_code=403, detail="API key inválida")
    
    return db.companies[company_id]


def require_role(allowed_roles: List[str]):
    """Decorador para requerir roles específicos"""
    async def role_checker(current_user: Dict = Depends(get_current_user)):
        if current_user.get("role") not in allowed_roles:
            raise HTTPException(status_code=403, detail="Permisos insuficientes")
        return current_user
    return role_checker


# ============================================================================
# LIFESPAN Y APP
# ============================================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    print("=" * 60)
    print("🐺 BLACKWOLF SECURITY - API Gateway")
    print("   Enterprise Botnet Defense Platform")
    print("   Contacto: alejandro.cto@blackwolfsec.io")
    print("=" * 60)
    
    # Startup
    asyncio.create_task(background_threat_processor())
    
    yield
    
    # Shutdown
    print("🛑 Servidor detenido")


app = FastAPI(
    title="BlackWolf Security API",
    description="API Central para la Plataforma de Defensa contra Botnets",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    lifespan=lifespan
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================================
# PROCESAMIENTO EN BACKGROUND
# ============================================================================

async def background_threat_processor():
    """Procesador de amenazas en segundo plano"""
    while True:
        try:
            # Procesar amenazas pendientes
            await process_pending_threats()
            
            # Actualizar inteligencia de amenazas
            await update_threat_intelligence()
            
            # Limpiar datos antiguos
            await cleanup_old_data()
            
            await asyncio.sleep(60)  # Cada minuto
        except Exception as e:
            print(f"⚠️  Error en background processor: {e}")
            await asyncio.sleep(30)


async def process_pending_threats():
    """Procesar amenazas pendientes"""
    # Correlacionar amenazas entre empresas
    # Detectar campañas coordinadas
    pass


async def update_threat_intelligence():
    """Actualizar inteligencia de amenazas"""
    # Integrar con feeds externos
    pass


async def cleanup_old_data():
    """Limpiar datos antiguos"""
    # Eliminar logs antiguos según retención
    pass


# ============================================================================
# ENDPOINTS - RAÍZ
# ============================================================================

@app.get("/")
async def root():
    return {
        "name": "BlackWolf Security API",
        "version": "1.0.0",
        "status": "online",
        "company": "BlackWolf Security",
        "contact": "alejandro.cto@blackwolfsec.io",
        "docs": "/api/docs"
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "companies": len(db.companies),
        "sensors": len(db.sensors),
        "threats_today": len([t for t in db.threats 
                             if t.get("timestamp", "")[:10] == datetime.now().isoformat()[:10]])
    }


# ============================================================================
# ENDPOINTS - AUTENTICACIÓN
# ============================================================================

@app.post("/api/v1/auth/login", response_model=Token)
async def login(login_data: UserLogin):
    """
    Login de usuario empresarial
    
    - **email**: Email del usuario
    - **password**: Contraseña
    - **company_domain**: Dominio de la empresa (ej: blackwolfsec.io)
    """
    # Buscar usuario
    user_id = f"{login_data.company_domain}:{login_data.email}"
    user = db.users.get(user_id)
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales incorrectas"
        )
    
    if not verify_password(login_data.password, user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales incorrectas"
        )
    
    if not user.get("is_active"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Usuario desactivado"
        )
    
    # Actualizar último login
    user["last_login"] = datetime.now().isoformat()
    
    # Crear token
    access_token = create_access_token(
        data={
            "sub": user["email"],
            "user_id": user_id,
            "company_id": user["company_id"],
            "role": user["role"]
        },
        expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    
    # Registrar sesión
    session_id = secrets.token_hex(16)
    db.sessions[session_id] = {
        "user_id": user_id,
        "login_time": datetime.now().isoformat(),
        "ip_address": "127.0.0.1"
    }
    
    # Audit log
    db.audit_logs.append({
        "action": "login",
        "user_id": user_id,
        "company_id": user["company_id"],
        "timestamp": datetime.now().isoformat(),
        "success": True
    })
    
    # Preparar respuesta del usuario (sin password)
    user_response = {k: v for k, v in user.items() if k != "hashed_password"}
    
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "user": user_response
    }


@app.post("/api/v1/auth/register")
async def register_company(registration: CompanyCreate):
    """
    Registrar nueva empresa en la plataforma
    """
    # Verificar dominio único
    if registration.domain in db.companies:
        raise HTTPException(status_code=400, detail="Empresa ya registrada")
    
    # Generar API key
    api_key = hashlib.sha256(
        f"{registration.domain}:{datetime.now().isoformat()}:{secrets.token_hex(8)}".encode()
    ).hexdigest()
    
    # Crear empresa
    company = {
        "id": registration.domain,
        "company_name": registration.company_name,
        "domain": registration.domain,
        "contact_email": registration.contact_email,
        "contact_phone": registration.contact_phone,
        "plan": registration.plan,
        "api_key": api_key,
        "status": "active",
        "registered_at": datetime.now().isoformat(),
        "sensors": [],
        "total_threats": 0,
        "settings": {
            "theme": "dark",
            "notifications": True,
            "auto_block": True,
            "alert_threshold": 4
        }
    }
    
    db.companies[registration.domain] = company
    db.api_keys[api_key] = registration.domain
    
    # Crear usuario admin por defecto
    admin_password = secrets.token_urlsafe(12)
    admin_user = {
        "id": f"{registration.domain}:{registration.contact_email}",
        "email": registration.contact_email,
        "full_name": "Administrador",
        "company_id": registration.domain,
        "role": "admin",
        "hashed_password": get_password_hash(admin_password),
        "is_active": True,
        "created_at": datetime.now().isoformat(),
        "last_login": None
    }
    
    db.users[admin_user["id"]] = admin_user
    
    return {
        "status": "success",
        "message": "Empresa registrada exitosamente",
        "company_id": registration.domain,
        "api_key": api_key,
        "admin_email": registration.contact_email,
        "admin_password": admin_password,  # Solo se muestra una vez
        "dashboard_url": f"https://{registration.domain}.blackwolfsec.io",
        "note": "Guarda estas credenciales de forma segura"
    }


@app.post("/api/v1/auth/forgot-password")
async def forgot_password(email: str, company_domain: str):
    """Solicitar restablecimiento de contraseña"""
    user_id = f"{company_domain}:{email}"
    
    if user_id not in db.users:
        # Por seguridad, no revelar si existe
        return {"message": "Si el email existe, recibirás instrucciones"}
    
    # En producción, enviar email
    reset_token = secrets.token_urlsafe(32)
    
    return {
        "message": "Email enviado con instrucciones",
        "reset_token": reset_token  # Solo para testing
    }


@app.get("/api/v1/auth/me")
async def get_current_user_info(current_user: Dict = Depends(get_current_user)):
    """Obtener información del usuario actual"""
    return {k: v for k, v in current_user.items() if k != "hashed_password"}


@app.post("/api/v1/auth/users", dependencies=[Depends(require_role(["admin"]))])
async def create_user(
    user_data: UserCreate,
    current_user: Dict = Depends(get_current_user)
):
    """Crear nuevo usuario (solo admin)"""
    company_id = current_user["company_id"]
    user_id = f"{company_id}:{user_data.email}"
    
    if user_id in db.users:
        raise HTTPException(status_code=400, detail="Usuario ya existe")
    
    new_user = {
        "id": user_id,
        "email": user_data.email,
        "full_name": user_data.full_name,
        "company_id": company_id,
        "role": user_data.role,
        "hashed_password": get_password_hash(user_data.password),
        "is_active": True,
        "created_at": datetime.now().isoformat(),
        "last_login": None
    }
    
    db.users[user_id] = new_user
    
    return {
        "status": "success",
        "user": {k: v for k, v in new_user.items() if k != "hashed_password"}
    }


# ============================================================================
# ENDPOINTS - SENSORES
# ============================================================================

@app.post("/api/v1/sensors/register")
async def register_sensor(
    sensor_data: SensorRegister,
    company: Dict = Depends(verify_api_key)
):
    """Registrar nuevo sensor"""
    if sensor_data.company_id != company["id"]:
        raise HTTPException(status_code=403, detail="Company ID no coincide")
    
    sensor = {
        "id": sensor_data.sensor_id,
        "name": sensor_data.sensor_name,
        "company_id": sensor_data.company_id,
        "system_info": sensor_data.system_info,
        "status": "online",
        "registered_at": datetime.now().isoformat(),
        "last_seen": datetime.now().isoformat(),
        "packets_processed": 0,
        "threats_detected": 0
    }
    
    db.sensors[sensor_data.sensor_id] = sensor
    
    # Agregar a lista de sensores de la empresa
    if sensor_data.sensor_id not in company.get("sensors", []):
        company.setdefault("sensors", []).append(sensor_data.sensor_id)
    
    return {
        "status": "success",
        "message": "Sensor registrado",
        "sensor_id": sensor_data.sensor_id
    }


@app.post("/api/v1/sensors/upload")
async def upload_sensor_data(
    upload: SensorDataUpload,
    background_tasks: BackgroundTasks,
    company: Dict = Depends(verify_api_key)
):
    """Recibir datos de sensores"""
    if upload.company_id != company["id"]:
        raise HTTPException(status_code=403, detail="Company ID no coincide")
    
    # Actualizar sensor
    if upload.sensor_id in db.sensors:
        sensor = db.sensors[upload.sensor_id]
        sensor["last_seen"] = datetime.now().isoformat()
        sensor["status"] = "online"
        sensor["packets_processed"] += len(upload.packets)
        sensor["threats_detected"] += len(upload.threats)
    
    # Procesar amenazas
    for threat in upload.threats:
        threat["processed_at"] = datetime.now().isoformat()
        db.threats.append(threat)
        company["total_threats"] = company.get("total_threats", 0) + 1
        
        # Auto-bloqueo si está configurado
        if company.get("settings", {}).get("auto_block") and threat.get("severity", 0) >= 5:
            src_ip = threat.get("src_ip")
            if src_ip and src_ip not in db.blocked_ips:
                db.blocked_ips[src_ip] = {
                    "ip": src_ip,
                    "company_id": company["id"],
                    "reason": f"Auto-block: {threat.get('threat_type')}",
                    "blocked_at": datetime.now().isoformat(),
                    "expires_at": (datetime.now() + timedelta(hours=24)).isoformat()
                }
    
    # Comandos para el sensor
    commands = []
    
    # Enviar IPs bloqueadas
    for ip, block_data in db.blocked_ips.items():
        if block_data.get("company_id") == company["id"]:
            commands.append({
                "type": "block_ip",
                "ip": ip,
                "reason": block_data.get("reason")
            })
    
    return {
        "status": "success",
        "processed_packets": len(upload.packets),
        "processed_threats": len(upload.threats),
        "commands": commands
    }


@app.post("/api/v1/sensors/heartbeat")
async def sensor_heartbeat(
    request: Request,
    company: Dict = Depends(verify_api_key)
):
    """Heartbeat de sensor"""
    data = await request.json()
    sensor_id = data.get("sensor_id")
    
    if sensor_id in db.sensors:
        sensor = db.sensors[sensor_id]
        sensor["last_seen"] = datetime.now().isoformat()
        sensor["status"] = "online"
        sensor["last_stats"] = data.get("stats")
        sensor["system_stats"] = data.get("system_info")
    
    return {"status": "ok", "timestamp": datetime.now().isoformat()}


@app.get("/api/v1/sensors")
async def list_sensors(current_user: Dict = Depends(get_current_user)):
    """Listar sensores de la empresa"""
    company_id = current_user["company_id"]
    
    sensors = [
        s for s in db.sensors.values() 
        if s.get("company_id") == company_id
    ]
    
    return {
        "sensors": sensors,
        "count": len(sensors)
    }


# ============================================================================
# ENDPOINTS - ALERTAS
# ============================================================================

@app.post("/api/v1/alerts/immediate")
async def receive_immediate_alert(
    alert: ThreatAlert,
    company: Dict = Depends(verify_api_key)
):
    """Recibir alerta inmediata de amenaza crítica"""
    if alert.company_id != company["id"]:
        raise HTTPException(status_code=403, detail="Company ID no coincide")
    
    # Procesar alerta
    alert_data = {
        "id": str(uuid.uuid4()),
        "type": alert.type,
        "company_id": alert.company_id,
        "sensor_id": alert.sensor_id,
        "threat": alert.threat,
        "timestamp": alert.timestamp,
        "status": "new",
        "acknowledged": False
    }
    
    # En producción: enviar notificación
    print(f"🚨 ALERTA: {alert.threat.get('threat_type')} desde {alert.threat.get('src_ip')}")
    
    return {"status": "received", "alert_id": alert_data["id"]}


# ============================================================================
# ENDPOINTS - DASHBOARD
# ============================================================================

@app.get("/api/v1/dashboard/overview")
async def get_dashboard_overview(current_user: Dict = Depends(get_current_user)):
    """Obtener resumen del dashboard"""
    company_id = current_user["company_id"]
    company = db.companies.get(company_id, {})
    
    # Contar sensores online
    company_sensors = [s for s in db.sensors.values() if s.get("company_id") == company_id]
    online_sensors = len([s for s in company_sensors if s.get("status") == "online"])
    
    # Contar amenazas de hoy
    today = datetime.now().isoformat()[:10]
    company_threats = [t for t in db.threats if t.get("company_id") == company_id]
    threats_today = len([t for t in company_threats if t.get("timestamp", "")[:10] == today])
    
    # IPs bloqueadas
    blocked_count = len([b for b in db.blocked_ips.values() if b.get("company_id") == company_id])
    
    # Distribución de ataques
    attack_distribution = defaultdict(int)
    for threat in company_threats[-1000:]:  # Últimas 1000
        attack_distribution[threat.get("threat_type", "unknown")] += 1
    
    # Actividad por hora (últimas 24h)
    hourly_activity = defaultdict(int)
    for threat in company_threats:
        try:
            hour = datetime.fromisoformat(threat.get("timestamp", "")).hour
            hourly_activity[hour] += 1
        except:
            pass
    
    return {
        "company": {
            "name": company.get("company_name"),
            "plan": company.get("plan"),
            "domain": company.get("domain")
        },
        "stats": {
            "total_threats": company.get("total_threats", 0),
            "threats_today": threats_today,
            "active_sensors": online_sensors,
            "total_sensors": len(company_sensors),
            "blocked_ips": blocked_count
        },
        "attack_distribution": dict(attack_distribution),
        "hourly_activity": [
            {"hour": h, "count": hourly_activity.get(h, 0)}
            for h in range(24)
        ],
        "recent_threats": company_threats[-10:][::-1],  # Últimas 10
        "timestamp": datetime.now().isoformat()
    }


@app.get("/api/v1/dashboard/threats")
async def get_threats(
    current_user: Dict = Depends(get_current_user),
    limit: int = Query(default=100, le=1000),
    severity: int = Query(default=None, ge=1, le=5),
    attack_type: str = Query(default=None)
):
    """Obtener lista de amenazas"""
    company_id = current_user["company_id"]
    
    threats = [t for t in db.threats if t.get("company_id") == company_id]
    
    # Filtrar por severidad
    if severity:
        threats = [t for t in threats if t.get("severity") == severity]
    
    # Filtrar por tipo
    if attack_type:
        threats = [t for t in threats if t.get("threat_type") == attack_type]
    
    # Limitar y ordenar
    threats = sorted(threats, key=lambda x: x.get("timestamp", ""), reverse=True)[:limit]
    
    return {
        "threats": threats,
        "count": len(threats),
        "filters": {
            "severity": severity,
            "attack_type": attack_type
        }
    }


@app.get("/api/v1/threats/realtime")
async def realtime_threats(
    current_user: Dict = Depends(get_current_user)
):
    """Stream de amenazas en tiempo real (SSE)"""
    company_id = current_user["company_id"]
    
    async def event_generator():
        last_index = len(db.threats)
        
        while True:
            # Verificar nuevas amenazas
            current_threats = [t for t in db.threats[last_index:] 
                             if t.get("company_id") == company_id]
            
            for threat in current_threats:
                yield f"data: {json.dumps(threat)}\n\n"
            
            last_index = len(db.threats)
            await asyncio.sleep(1)
    
    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"
        }
    )


# ============================================================================
# ENDPOINTS - MITIGACIÓN
# ============================================================================

@app.post("/api/v1/mitigation/block-ip")
async def block_ip(
    request: BlockIPRequest,
    current_user: Dict = Depends(get_current_user)
):
    """Bloquear una IP"""
    company_id = current_user["company_id"]
    
    db.blocked_ips[request.ip_address] = {
        "ip": request.ip_address,
        "company_id": company_id,
        "reason": request.reason,
        "blocked_by": current_user["email"],
        "blocked_at": datetime.now().isoformat(),
        "expires_at": (datetime.now() + timedelta(hours=request.duration_hours)).isoformat()
    }
    
    return {
        "status": "success",
        "message": f"IP {request.ip_address} bloqueada",
        "expires_at": db.blocked_ips[request.ip_address]["expires_at"]
    }


@app.delete("/api/v1/mitigation/block-ip/{ip_address}")
async def unblock_ip(
    ip_address: str,
    current_user: Dict = Depends(get_current_user)
):
    """Desbloquear una IP"""
    company_id = current_user["company_id"]
    
    if ip_address in db.blocked_ips:
        if db.blocked_ips[ip_address].get("company_id") == company_id:
            del db.blocked_ips[ip_address]
            return {"status": "success", "message": f"IP {ip_address} desbloqueada"}
    
    raise HTTPException(status_code=404, detail="IP no encontrada")


@app.get("/api/v1/mitigation/blocked-ips")
async def get_blocked_ips(current_user: Dict = Depends(get_current_user)):
    """Obtener lista de IPs bloqueadas"""
    company_id = current_user["company_id"]
    
    blocked = [
        b for b in db.blocked_ips.values()
        if b.get("company_id") == company_id
    ]
    
    return {"blocked_ips": blocked, "count": len(blocked)}


# ============================================================================
# ENDPOINTS - REPORTES
# ============================================================================

@app.get("/api/v1/reports/summary")
async def get_report_summary(
    current_user: Dict = Depends(get_current_user),
    period: str = Query(default="7d", regex="^(1d|7d|30d|90d)$")
):
    """Obtener resumen para reportes"""
    company_id = current_user["company_id"]
    
    # Calcular período
    days_map = {"1d": 1, "7d": 7, "30d": 30, "90d": 90}
    days = days_map.get(period, 7)
    start_date = datetime.now() - timedelta(days=days)
    
    # Filtrar amenazas del período
    company_threats = [
        t for t in db.threats 
        if t.get("company_id") == company_id and
        datetime.fromisoformat(t.get("timestamp", datetime.now().isoformat())) > start_date
    ]
    
    # Estadísticas
    total_threats = len(company_threats)
    severity_distribution = defaultdict(int)
    attack_types = defaultdict(int)
    top_attackers = defaultdict(int)
    
    for threat in company_threats:
        severity_distribution[threat.get("severity", 0)] += 1
        attack_types[threat.get("threat_type", "unknown")] += 1
        top_attackers[threat.get("src_ip", "unknown")] += 1
    
    # Top 10 atacantes
    top_attackers_list = sorted(
        top_attackers.items(), key=lambda x: x[1], reverse=True
    )[:10]
    
    return {
        "period": period,
        "start_date": start_date.isoformat(),
        "end_date": datetime.now().isoformat(),
        "total_threats": total_threats,
        "severity_distribution": dict(severity_distribution),
        "attack_types": dict(attack_types),
        "top_attackers": [{"ip": ip, "count": count} for ip, count in top_attackers_list],
        "threats_per_day": total_threats / days if days > 0 else 0
    }


# ============================================================================
# ENDPOINTS - CONFIGURACIÓN
# ============================================================================

@app.get("/api/v1/settings")
async def get_settings(current_user: Dict = Depends(get_current_user)):
    """Obtener configuración de la empresa"""
    company_id = current_user["company_id"]
    company = db.companies.get(company_id, {})
    
    return company.get("settings", {})


@app.put("/api/v1/settings", dependencies=[Depends(require_role(["admin"]))])
async def update_settings(
    settings: Dict,
    current_user: Dict = Depends(get_current_user)
):
    """Actualizar configuración (solo admin)"""
    company_id = current_user["company_id"]
    
    if company_id in db.companies:
        db.companies[company_id]["settings"].update(settings)
        return {"status": "success", "settings": db.companies[company_id]["settings"]}
    
    raise HTTPException(status_code=404, detail="Empresa no encontrada")


# ============================================================================
# MAIN
# ============================================================================

def main():
    import uvicorn
    
    print("🐺 BlackWolf Security - Iniciando servidor...")
    uvicorn.run(app, host="0.0.0.0", port=8000)


if __name__ == "__main__":
    main()

