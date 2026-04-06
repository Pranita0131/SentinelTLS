"""
SentinelTLS Production Backend - Main Application
Security Operations Center (SOC) Backend System
"""

from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import JSONResponse
import uvicorn
import logging
from datetime import datetime
from contextlib import asynccontextmanager

# Import modules
from database import Database
from models.threat import Threat
from models.prevention import PreventionAction
from models.ip_reputation import IPReputation
from services.detection_service import DetectionService
from services.prevention_service import PreventionService
from services.analytics_service import AnalyticsService
from services.enforcement_service import EnforcementService
from routes.detection_routes import detection_router
from routes.prevention_routes import prevention_router
from routes.status_routes import status_router
from routes.compatibility_routes import compatibility_router
from utils.logger import setup_logger
from utils.config import Config

# Global instances
db = Database()
detection_service = DetectionService(db)
prevention_service = PreventionService(db)
analytics_service = AnalyticsService(db)
enforcement_service = EnforcementService(db)
security = HTTPBearer()
logger = setup_logger(__name__)

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager"""
    # Startup
    logger.info("🛡️ SentinelTLS Backend Starting...")
    
    # Initialize database
    await db.initialize()
    logger.info("✅ Database initialized")
    
    # Initialize services
    await detection_service.initialize()
    await prevention_service.initialize()
    await analytics_service.initialize()
    await enforcement_service.initialize()
    logger.info("✅ Services initialized")
    
    yield
    
    # Shutdown
    logger.info("🛑 SentinelTLS Backend Shutting Down...")
    await db.close()

# Create FastAPI app
app = FastAPI(
    title="SentinelTLS SOC Backend",
    description="Security Operations Center Backend System",
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(detection_router, prefix="/api/v1/detection", tags=["Detection"])
app.include_router(prevention_router, prefix="/api/v1/prevention", tags=["Prevention"])
app.include_router(status_router, prefix="/api/v1/status", tags=["Status"])
app.include_router(compatibility_router, tags=["Compatibility"])

# Authentication dependency
async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """Simple JWT authentication"""
    try:
        # For demo, accept any token. In production, validate JWT
        if not credentials or not credentials.credentials:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authentication credentials"
            )
        return {"user": "admin", "role": "security_admin"}
    except Exception as e:
        logger.error(f"Authentication error: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication failed"
        )

# Health check
@app.get("/health")
async def health_check():
    """System health check"""
    try:
        db_status = await db.health_check()
        services_status = {
            "detection": await detection_service.health_check(),
            "prevention": await prevention_service.health_check(),
            "analytics": await analytics_service.health_check(),
            "enforcement": await enforcement_service.health_check()
        }
        
        overall_healthy = all([
            db_status["healthy"],
            all(service["healthy"] for service in services_status.values())
        ])
        
        return {
            "status": "healthy" if overall_healthy else "degraded",
            "timestamp": datetime.now().isoformat(),
            "database": db_status,
            "services": services_status
        }
    except Exception as e:
        logger.error(f"Health check failed: {str(e)}")
        return {
            "status": "unhealthy",
            "timestamp": datetime.now().isoformat(),
            "error": str(e)
        }

# Global error handler
@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    """Global exception handler"""
    logger.error(f"Unhandled exception: {str(exc)}")
    return JSONResponse(
        status_code=500,
        content={
            "status": "error",
            "message": "Internal server error",
            "error_id": f"ERR_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        }
    )

# Root endpoint
@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "status": "success",
        "message": "SentinelTLS SOC Backend",
        "version": "2.0.0",
        "timestamp": datetime.now().isoformat()
    }

if __name__ == "__main__":
    config = Config()
    uvicorn.run(
        "main:app",
        host=config.api_host,
        port=config.api_port,
        reload=config.debug,
        log_level="info"
    )
