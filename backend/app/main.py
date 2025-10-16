from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
from enum import Enum
import uuid
from datetime import datetime
import asyncio
from app.services.security_scanner import SecurityScanner

# Models
class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"

class SeverityLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class ScanRequest(BaseModel):
    url: str
    scan_type: str = "full"

class Vulnerability(BaseModel):
    type: str
    severity: SeverityLevel
    description: str
    recommendation: str
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None

class SecurityHeader(BaseModel):
    name: str
    value: Optional[str] = None
    status: str
    description: str
    recommendation: str
    importance: str

class ScanResponse(BaseModel):
    scan_id: str
    url: str
    status: ScanStatus
    created_at: datetime
    completed_at: Optional[datetime] = None
    score: Optional[int] = None
    vulnerabilities: Optional[Dict[str, int]] = None
    vulnerabilities_list: Optional[List[Vulnerability]] = None
    security_headers: Optional[List[SecurityHeader]] = None

# In-memory storage (para desenvolvimento)
scans_db = {}

app = FastAPI(
    title="VulnScan API",
    description="API para análise de vulnerabilidades web",
    version="1.0.0"
)

# CORS middleware - CONFIGURAÇÃO CORRIGIDA
app.add_middleware(
    CORSMiddleware,
      allow_origins=[
        "http://localhost:3000",
        "http://localhost:3001", 
        "http://127.0.0.1:3000",
        "http://127.0.0.1:3001",
        "https://vulnscanapi-front.web.app",
        "https://vulnscan-api-728949216343.us-central1.run.app"
    ],
    allow_credentials=True,
    allow_methods=["*"],  # Permitir todos os métodos
    allow_headers=["*"],  # Permitir todos os headers
)

@app.get("/")
async def root():
    return {"message": "VulnScan API - Security Scanner", "status": "active"}

@app.get("/health")
async def health_check():
    return {"status": "healthy", "service": "vulnscan-api"}

@app.get("/api/v1/info")
async def api_info():
    return {
        "version": "1.0.0",
        "features": [
            "Security headers analysis",
            "SSL certificate checking", 
            "Vulnerability scanning",
            "Technology detection"
        ]
    }

# Endpoints OPTIONS para CORS
@app.options("/api/v1/scan")
async def options_scan():
    return {"message": "OK"}

@app.options("/api/v1/scan/{scan_id}")
async def options_scan_id():
    return {"message": "OK"}

@app.options("/api/v1/scans")
async def options_scans():
    return {"message": "OK"}

async def perform_security_scan(scan_id: str, url: str):
    """Executa a análise de segurança em background"""
    print(f"🚀 Starting security scan for: {url}")
    
    try:
        async with SecurityScanner() as scanner:
            print(f"🔍 Scanning headers for: {url}")
            scan_results = await scanner.scan_website(url)
            print(f"✅ Scan completed for: {url}")
            print(f"📊 Results: {scan_results}")
            
            # Converter resultados para o formato da resposta
            completed_scan = {
                "scan_id": scan_id,
                "url": url,
                "status": ScanStatus.COMPLETED,
                "created_at": scans_db[scan_id]["created_at"],
                "completed_at": datetime.now(),
                "score": scan_results["score"],
                "vulnerabilities": scan_results["vulnerabilities"],
                "vulnerabilities_list": scan_results["vulnerabilities_list"],
                "security_headers": scan_results["security_headers"]
            }
            
            scans_db[scan_id] = completed_scan
            print(f"💾 Results saved for scan_id: {scan_id}")
            
    except Exception as e:
        # Marcar scan como falhou
        print(f"❌ Scan failed for {url}: {e}")
        scans_db[scan_id]["status"] = ScanStatus.FAILED
        scans_db[scan_id]["error"] = str(e)

@app.post("/api/v1/scan", response_model=ScanResponse)
async def scan_url(request: ScanRequest, background_tasks: BackgroundTasks):
    """Inicia uma nova análise de segurança"""
    
    # Validar URL básica
    if not request.url.startswith(('http://', 'https://')):
        raise HTTPException(status_code=400, detail="URL must start with http:// or https://")
    
    # Criar scan ID
    scan_id = str(uuid.uuid4())
    
    # Registrar scan como pendente
    scan_data = {
        "scan_id": scan_id,
        "url": request.url,
        "status": ScanStatus.RUNNING,
        "created_at": datetime.now(),
        "completed_at": None,
        "score": None,
        "vulnerabilities": None,
        "vulnerabilities_list": None,
        "security_headers": None
    }
    scans_db[scan_id] = scan_data
    
    # Iniciar análise em background
    background_tasks.add_task(perform_security_scan, scan_id, request.url)
    print(f"📋 Background task started for scan_id: {scan_id}")
    
    return scan_data

@app.get("/api/v1/scan/{scan_id}", response_model=ScanResponse)
async def get_scan_results(scan_id: str):
    """Recupera resultados de um scan específico"""
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    return scans_db[scan_id]

@app.get("/api/v1/scans")
async def list_scans():
    """Lista todos os scans realizados"""
    return {
        "total_scans": len(scans_db),
        "scans": list(scans_db.values())
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)