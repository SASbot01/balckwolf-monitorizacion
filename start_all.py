#!/usr/bin/env python3
"""
BLACKWOLF SECURITY - Script de Inicio Completo
Inicia todos los componentes del sistema

Desarrollado por BlackWolf Security
Contacto: alejandro.cto@blackwolfsec.io
"""

import subprocess
import sys
import os
import time
import platform
from pathlib import Path


# Colores ANSI
class Colors:
    PURPLE = '\033[95m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    END = '\033[0m'


def print_banner():
    """Mostrar banner de BlackWolf"""
    banner = f"""
{Colors.PURPLE}
    ██████╗ ██╗      █████╗  ██████╗██╗  ██╗██╗    ██╗ ██████╗ ██╗     ███████╗
    ██╔══██╗██║     ██╔══██╗██╔════╝██║ ██╔╝██║    ██║██╔═══██╗██║     ██╔════╝
    ██████╔╝██║     ███████║██║     █████╔╝ ██║ █╗ ██║██║   ██║██║     █████╗  
    ██╔══██╗██║     ██╔══██║██║     ██╔═██╗ ██║███╗██║██║   ██║██║     ██╔══╝  
    ██████╔╝███████╗██║  ██║╚██████╗██║  ██╗╚███╔███╔╝╚██████╔╝███████╗██║     
    ╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝ ╚══╝╚══╝  ╚═════╝ ╚══════╝╚═╝     
{Colors.END}
{Colors.CYAN}    ╔══════════════════════════════════════════════════════════════════════╗
    ║         🐺 ENTERPRISE BOTNET DEFENSE PLATFORM 🐺                     ║
    ║                                                                      ║
    ║         Desarrollado por BlackWolf Security                          ║
    ║         Contacto: alejandro.cto@blackwolfsec.io                      ║
    ╚══════════════════════════════════════════════════════════════════════╝{Colors.END}
"""
    print(banner)


def check_python():
    """Verificar versión de Python"""
    version = sys.version_info
    if version.major < 3 or (version.major == 3 and version.minor < 9):
        print(f"{Colors.RED}❌ Se requiere Python 3.9 o superior{Colors.END}")
        sys.exit(1)
    print(f"{Colors.GREEN}✓ Python {version.major}.{version.minor}.{version.micro}{Colors.END}")


def install_dependencies():
    """Instalar dependencias"""
    print(f"\n{Colors.YELLOW}📦 Verificando dependencias...{Colors.END}")
    
    requirements_file = Path(__file__).parent / "requirements.txt"
    if requirements_file.exists():
        subprocess.run([sys.executable, "-m", "pip", "install", "-r", str(requirements_file), "-q"])
        print(f"{Colors.GREEN}✓ Dependencias instaladas{Colors.END}")
    else:
        print(f"{Colors.YELLOW}⚠ Archivo requirements.txt no encontrado{Colors.END}")


def start_component(name: str, path: str, port: int = None):
    """Iniciar un componente del sistema"""
    print(f"\n{Colors.CYAN}🚀 Iniciando {name}...{Colors.END}")
    
    script_path = Path(__file__).parent / path
    script_dir = script_path.parent
    script_name = script_path.name
    
    if not script_path.exists():
        print(f"{Colors.RED}❌ No se encontró: {script_path}{Colors.END}")
        return None
    
    if port:
        print(f"   URL: http://localhost:{port}")
    
    # Iniciar proceso
    if platform.system() == 'Windows':
        process = subprocess.Popen(
            [sys.executable, script_name],
            cwd=str(script_dir),
            creationflags=subprocess.CREATE_NEW_CONSOLE
        )
    else:
        process = subprocess.Popen(
            [sys.executable, script_name],
            cwd=str(script_dir),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True
        )
    
    return process


def main():
    """Función principal"""
    print_banner()
    
    check_python()
    install_dependencies()
    
    processes = []
    
    print(f"\n{Colors.PURPLE}{'='*60}{Colors.END}")
    print(f"{Colors.BOLD}Iniciando componentes del sistema BlackWolf...{Colors.END}")
    print(f"{Colors.PURPLE}{'='*60}{Colors.END}")
    
    try:
        # 1. API Server
        p = start_component(
            "API Server",
            "central_server/api_gateway/main.py",
            8000
        )
        if p:
            processes.append(("API Server", p))
            time.sleep(3)
        
        # 2. Dashboard
        p = start_component(
            "Dashboard",
            "dashboard/company_portal/app.py",
            5000
        )
        if p:
            processes.append(("Dashboard", p))
            time.sleep(2)
        
        # Mostrar resumen
        print(f"\n{Colors.PURPLE}{'='*60}{Colors.END}")
        print(f"{Colors.GREEN}{Colors.BOLD}✅ Sistema BlackWolf iniciado correctamente{Colors.END}")
        print(f"{Colors.PURPLE}{'='*60}{Colors.END}")
        
        print(f"""
{Colors.CYAN}📊 URLs del Sistema:{Colors.END}
   • API Server:     http://localhost:8000
   • API Docs:       http://localhost:8000/api/docs
   • Dashboard:      http://localhost:5000

{Colors.YELLOW}🔐 Credenciales por defecto:{Colors.END}
   • Email:     alejandro.cto@blackwolfsec.io
   • Dominio:   blackwolfsec
   • Password:  BlackWolf2024!

{Colors.RED}⚠️  Cambiar credenciales en producción{Colors.END}

{Colors.CYAN}⌨️  Presiona Ctrl+C para detener todos los servicios{Colors.END}
""")
        
        # Mantener corriendo
        while True:
            time.sleep(1)
            
    except KeyboardInterrupt:
        print(f"\n\n{Colors.YELLOW}🛑 Deteniendo sistema BlackWolf...{Colors.END}")
        
        for name, process in processes:
            try:
                process.terminate()
                print(f"   {Colors.RED}✗{Colors.END} {name} detenido")
            except Exception:
                pass
        
        print(f"\n{Colors.GREEN}✅ Sistema detenido correctamente{Colors.END}")
        print(f"{Colors.PURPLE}🐺 BlackWolf Security - Hasta pronto{Colors.END}\n")


if __name__ == "__main__":
    main()

