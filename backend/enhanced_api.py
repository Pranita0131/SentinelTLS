"""
Enhanced API for SentinelTLS - Professional TLS Threat Intelligence Platform
Integrates advanced TLS analysis, file validation, and comprehensive error handling
"""

from fastapi import FastAPI, File, UploadFile, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import Dict, List, Optional, Any
import asyncio
import uuid
from datetime import datetime
import logging
import os
from pathlib import Path

# Import enhanced components
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.file_validator import FileValidator
from utils.error_handler import ErrorHandler, FileValidationError, ProcessingError
from backend.tls_analyzer import TLSAnalyzer
from backend.traffic_parser import TrafficParser
from backend.feature_extractor import FeatureExtractor
from backend.ml_detector import MLDetector
from backend.threat_classifier import ThreatClassifier
from utils.database import AlertDatabase
from backend.prevention_engine import PreventionEngine

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('sentinel_tls.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Initialize FastAPI
app = FastAPI(
    title="SentinelTLS API",
    description="Advanced TLS Threat Intelligence Platform",
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global components
file_validator = FileValidator()
error_handler = ErrorHandler(log_file="sentinel_tls.log")
tls_analyzer = TLSAnalyzer()
traffic_parser = TrafficParser()
feature_extractor = FeatureExtractor()
ml_detector = MLDetector()
threat_classifier = ThreatClassifier()
alert_db = AlertDatabase()
prevention_engine = PreventionEngine()

# Active analysis tasks
active_analysis = {}

# Pydantic models
class AnalysisRequest(BaseModel):
    file_path: str
    analysis_type: str = "full"

class AnalysisResponse(BaseModel):
    analysis_id: str
    status: str
    message: str

class TLSAnalysisRequest(BaseModel):
    flow_id: str

class PreventionActionRequest(BaseModel):
    action_type: str
    target_ip: str
    reason: str

# Health check with detailed component status
@app.get("/health")
async def health_check():
    """Comprehensive health check"""
    try:
        components = {
            "file_validator": True,
            "tls_analyzer": True,
            "traffic_parser": True,
            "ml_detector": ml_detector.is_trained,
            "database": True,
            "prevention_engine": True
        }
        
        overall_status = "healthy" if all(components.values()) else "degraded"
        
        return {
            "status": overall_status,
            "timestamp": datetime.now().isoformat(),
            "components": components,
            "version": "2.0.0",
            "active_analysis": len(active_analysis)
        }
    except Exception as e:
        error_handler.log_error(f"Health check failed: {str(e)}")
        return error_handler.handle_exception(e)

# Enhanced PCAP analysis with validation and progress tracking
@app.post("/analyze/pcap", response_model=AnalysisResponse)
async def analyze_pcap(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...)
):
    """Enhanced PCAP analysis with validation and progress tracking"""
    try:
        # Validate file
        validation_result = await validate_uploaded_file(file)
        if not validation_result['is_valid']:
            raise FileValidationError(
                f"File validation failed: {validation_result['errors'][0]}",
                validation_result
            )
        
        # Generate analysis ID
        analysis_id = str(uuid.uuid4())
        
        # Save file temporarily
        temp_file_path = await save_uploaded_file(file, analysis_id)
        
        # Initialize analysis status
        active_analysis[analysis_id] = {
            "status": "queued",
            "progress": 0,
            "message": "Analysis queued",
            "start_time": datetime.now(),
            "file_path": temp_file_path
        }
        
        # Start background analysis
        background_tasks.add_task(
            perform_enhanced_analysis,
            analysis_id,
            temp_file_path,
            validation_result['metadata']
        )
        
        return AnalysisResponse(
            analysis_id=analysis_id,
            status="queued",
            message="Analysis started successfully"
        )
        
    except FileValidationError as e:
        return error_handler.handle_exception(e, {"file_name": file.filename})
    except Exception as e:
        return error_handler.handle_exception(e, {"file_name": file.filename})

async def validate_uploaded_file(file: UploadFile) -> Dict:
    """Validate uploaded file"""
    try:
        # Save file temporarily for validation
        temp_path = f"temp_{file.filename}"
        with open(temp_path, "wb") as temp_file:
            content = await file.read()
            temp_file.write(content)
        
        # Validate file
        is_valid, validation_details = file_validator.validate_pcap_file(temp_path)
        
        # Clean up temp file
        os.remove(temp_path)
        
        return {
            "is_valid": is_valid,
            "errors": validation_details.get('errors', []),
            "metadata": validation_details.get('metadata', {})
        }
        
    except Exception as e:
        logger.error(f"File validation error: {str(e)}")
        return {"is_valid": False, "errors": [str(e)], "metadata": {}}

async def save_uploaded_file(file: UploadFile, analysis_id: str) -> str:
    """Save uploaded file with proper naming"""
    uploads_dir = Path("uploads")
    uploads_dir.mkdir(exist_ok=True)
    
    file_path = uploads_dir / f"{analysis_id}_{file.filename}"
    
    with open(file_path, "wb") as f:
        content = await file.read()
        f.write(content)
    
    return str(file_path)

async def perform_enhanced_analysis(analysis_id: str, file_path: str, metadata: Dict):
    """Perform enhanced TLS analysis"""
    try:
        # Update status
        active_analysis[analysis_id]["status"] = "analyzing"
        active_analysis[analysis_id]["message"] = "Parsing traffic..."
        active_analysis[analysis_id]["progress"] = 10
        
        # Parse traffic
        flows = traffic_parser.parse_pcap(file_path)
        active_analysis[analysis_id]["progress"] = 30
        active_analysis[analysis_id]["message"] = f"Analyzing {len(flows)} flows..."
        
        # Analyze each flow
        results = []
        for i, flow in enumerate(flows):
            try:
                # Update progress
                progress = 30 + (60 * (i + 1) / len(flows))
                active_analysis[analysis_id]["progress"] = int(progress)
                active_analysis[analysis_id]["message"] = f"Analyzing flow {i+1}/{len(flows)}..."
                
                # Extract features
                features = feature_extractor.extract_features(flow)
                
                # ML analysis
                ml_result = ml_detector.analyze_flow(features)
                
                # Threat classification
                threat_type = threat_classifier.classify_threat_type(flow, ml_result)
                
                # TLS analysis (if applicable)
                tls_result = tls_analyzer.analyze_tls_flow(flow)
                
                # Create comprehensive result
                result = {
                    "flow_id": flow.get('flow_id', f'flow_{i}'),
                    "src_ip": flow.get('src_ip', 'unknown'),
                    "dst_ip": flow.get('dst_ip', 'unknown'),
                    "src_port": flow.get('src_port', 0),
                    "dst_port": flow.get('dst_port', 0),
                    "threat_type": threat_type,
                    "confidence": ml_result.get('confidence', 0),
                    "anomaly_score": ml_result.get('anomaly_score', 0),
                    "risk_level": ml_result.get('risk_level', 'unknown'),
                    "ml_analysis": ml_result,
                    "tls_analysis": tls_result,
                    "timestamp": datetime.now().isoformat()
                }
                
                results.append(result)
                
                # Generate alert if threat detected
                if threat_type != "Normal":
                    alert = threat_classifier.generate_alert(flow, ml_result)
                    alert_db.add_alert(alert)
                
            except Exception as e:
                logger.error(f"Error analyzing flow {i}: {str(e)}")
                continue
        
        # Complete analysis
        active_analysis[analysis_id]["status"] = "completed"
        active_analysis[analysis_id]["progress"] = 100
        active_analysis[analysis_id]["message"] = f"Analysis complete: {len(results)} flows analyzed"
        active_analysis[analysis_id]["results"] = results
        active_analysis[analysis_id]["end_time"] = datetime.now()
        
        logger.info(f"Analysis {analysis_id} completed successfully")
        
    except Exception as e:
        logger.error(f"Analysis {analysis_id} failed: {str(e)}")
        active_analysis[analysis_id]["status"] = "failed"
        active_analysis[analysis_id]["message"] = f"Analysis failed: {str(e)}"
        active_analysis[analysis_id]["error"] = str(e)
    
    finally:
        # Clean up temporary file
        try:
            os.remove(file_path)
        except:
            pass

@app.get("/analysis/{analysis_id}/progress")
async def get_analysis_progress(analysis_id: str):
    """Get analysis progress"""
    if analysis_id not in active_analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    
    return active_analysis[analysis_id]

@app.get("/analysis/{analysis_id}/results")
async def get_analysis_results(analysis_id: str):
    """Get analysis results"""
    if analysis_id not in active_analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    
    analysis = active_analysis[analysis_id]
    
    if analysis["status"] != "completed":
        raise HTTPException(status_code=400, detail="Analysis not completed")
    
    return {
        "analysis_id": analysis_id,
        "status": analysis["status"],
        "results": analysis["results"],
        "metadata": {
            "total_flows": len(analysis["results"]),
            "threats_detected": len([r for r in analysis["results"] if r["threat_type"] != "Normal"]),
            "start_time": analysis["start_time"],
            "end_time": analysis["end_time"],
            "duration": (analysis["end_time"] - analysis["start_time"]).total_seconds()
        }
    }

# Enhanced TLS analysis endpoint
@app.post("/tls/analyze/{flow_id}")
async def analyze_tls_flow(flow_id: str, request: TLSAnalysisRequest):
    """Analyze specific TLS flow"""
    try:
        # Get flow data (this would come from the traffic parser)
        flow_data = {}  # Implement flow retrieval
        
        # Perform TLS analysis
        tls_result = tls_analyzer.analyze_tls_flow(flow_data)
        
        return {
            "flow_id": flow_id,
            "tls_analysis": tls_result,
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        return error_handler.handle_exception(e, {"flow_id": flow_id})

# Enhanced alerts endpoint with TLS information
@app.get("/alerts")
async def get_alerts(limit: int = 100, include_tls: bool = False):
    """Get recent alerts with optional TLS information"""
    try:
        alerts = alert_db.get_recent_alerts(limit=limit)
        
        if include_tls:
            # Enhance alerts with TLS information
            for alert in alerts:
                flow_id = alert.get('flow_id')
                if flow_id:
                    tls_result = tls_analyzer.analyze_tls_flow({"flow_id": flow_id})
                    alert['tls_analysis'] = tls_result
        
        return {
            "total_alerts": len(alerts),
            "alerts": alerts,
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        return error_handler.handle_exception(e)

# Enhanced statistics with TLS metrics
@app.get("/statistics")
async def get_statistics():
    """Get comprehensive system statistics"""
    try:
        # Basic stats
        basic_stats = alert_db.get_statistics()
        
        # TLS-specific stats
        tls_stats = {
            "total_tls_sessions": len(tls_analyzer.handshakes),
            "unique_ja3_hashes": len(set(h.ja3_hash for h in tls_analyzer.handshakes)),
            "suspicious_fingerprints": len([
                h for h in tls_analyzer.handshakes 
                if h.ja3_hash in tls_analyzer.ja3_database['malicious']
            ])
        }
        
        # Analysis stats
        analysis_stats = {
            "total_analyses": len(active_analysis),
            "completed_analyses": len([a for a in active_analysis.values() if a["status"] == "completed"]),
            "failed_analyses": len([a for a in active_analysis.values() if a["status"] == "failed"]),
            "active_analyses": len([a for a in active_analysis.values() if a["status"] == "analyzing"])
        }
        
        return {
            **basic_stats,
            "tls_metrics": tls_stats,
            "analysis_metrics": analysis_stats,
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        return error_handler.handle_exception(e)

# Error statistics endpoint
@app.get("/errors/statistics")
async def get_error_statistics():
    """Get error statistics"""
    return error_handler.get_error_statistics()

# File validation endpoint
@app.post("/validate/file")
async def validate_file(file: UploadFile = File(...)):
    """Validate uploaded file"""
    try:
        validation_result = await validate_uploaded_file(file)
        return validation_result
    except Exception as e:
        return error_handler.handle_exception(e, {"file_name": file.filename})

# Enhanced prevention with TLS context
@app.post("/prevention/action")
async def execute_prevention_action(request: PreventionActionRequest):
    """Execute prevention action with TLS context"""
    try:
        if request.action_type == "block_ip":
            action = prevention_engine.block_ip(
                ip=request.target_ip,
                reason=request.reason
            )
        elif request.action_type == "throttle":
            action = prevention_engine.throttle_ip(
                ip=request.target_ip,
                reason=request.reason
            )
        else:
            raise HTTPException(status_code=400, detail="Invalid action type")
        
        # Check for TLS sessions associated with this IP
        related_sessions = [
            h for h in tls_analyzer.handshakes 
            if h.client_ip == request.target_ip or h.server_ip == request.target_ip
        ]
        
        return {
            "action": action,
            "related_tls_sessions": len(related_sessions),
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        return error_handler.handle_exception(e, request.dict())

# Global exception handler
@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    """Global exception handler"""
    return error_handler.handle_exception(exc)

# Startup event
@app.on_event("startup")
async def startup_event():
    """Initialize application"""
    logger.info("Starting SentinelTLS API v2.0")
    
    # Create necessary directories
    os.makedirs("uploads", exist_ok=True)
    os.makedirs("logs", exist_ok=True)
    
    # Initialize components
    logger.info("Components initialized successfully")

# Shutdown event
@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on shutdown"""
    logger.info("Shutting down SentinelTLS API")
    
    # Clean up active analyses
    for analysis_id in list(active_analysis.keys()):
        try:
            file_path = active_analysis[analysis_id].get("file_path")
            if file_path and os.path.exists(file_path):
                os.remove(file_path)
        except:
            pass

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
