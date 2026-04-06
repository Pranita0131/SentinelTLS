"""
Detection Routes - Production-grade detection API endpoints
"""

from fastapi import APIRouter, HTTPException, Depends, status
from typing import List, Dict, Optional
from datetime import datetime
import logging

from models.threat import Threat, ThreatCreateRequest, ThreatUpdateRequest, ThreatResponse
from services.detection_service import DetectionService
from database import Database

logger = logging.getLogger(__name__)

# Create router
detection_router = APIRouter()

# Dependencies
async def get_detection_service() -> DetectionService:
    """Get detection service instance"""
    # In production, this would be injected via dependency injection
    from main import detection_service
    return detection_service

async def get_database() -> Database:
    """Get database instance"""
    from main import db
    return db

@detection_router.post("/detect", response_model=ThreatResponse)
async def detect_threat(
    flow_data: Dict,
    detection_service: DetectionService = Depends(get_detection_service)
):
    """
    Detect threats from flow data
    
    Args:
        flow_data: Network flow data
        
    Returns:
        Threat detection result
    """
    try:
        logger.info(f"Processing threat detection for flow: {flow_data.get('src_ip', 'unknown')}")
        
        # Detect threat
        threat = await detection_service.detect_threat(flow_data)
        
        if threat:
            logger.info(f"Threat detected: {threat['threat_id']} - {threat['threat_type']}")
            return ThreatResponse(
                status="success",
                message="Threat detected successfully",
                data=Threat(**threat)
            )
        else:
            logger.info("No threat detected")
            return ThreatResponse(
                status="success",
                message="No threat detected",
                data=None
            )
            
    except Exception as e:
        logger.error(f"Threat detection failed: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Detection failed: {str(e)}"
        )

@detection_router.post("/detect/batch", response_model=ThreatResponse)
async def detect_threats_batch(
    flow_data_list: List[Dict],
    detection_service: DetectionService = Depends(get_detection_service)
):
    """
    Detect threats from multiple flow data entries
    
    Args:
        flow_data_list: List of network flow data
        
    Returns:
        Batch threat detection results
    """
    try:
        logger.info(f"Processing batch threat detection for {len(flow_data_list)} flows")
        
        detected_threats = []
        
        for flow_data in flow_data_list:
            threat = await detection_service.detect_threat(flow_data)
            if threat:
                detected_threats.append(Threat(**threat))
        
        logger.info(f"Batch detection complete: {len(detected_threats)} threats detected")
        
        return ThreatResponse(
            status="success",
            message=f"Processed {len(flow_data_list)} flows, detected {len(detected_threats)} threats",
            threats=detected_threats,
            total=len(detected_threats)
        )
        
    except Exception as e:
        logger.error(f"Batch threat detection failed: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Batch detection failed: {str(e)}"
        )

@detection_router.get("/threats", response_model=ThreatResponse)
async def get_threats(
    limit: int = 100,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    detection_service: DetectionService = Depends(get_detection_service)
):
    """
    Get threats with optional filtering
    
    Args:
        limit: Maximum number of threats to return
        status: Filter by threat status
        severity: Filter by threat severity
        
    Returns:
        List of threats
    """
    try:
        logger.info(f"Getting threats with filters: limit={limit}, status={status}, severity={severity}")
        
        threats = await detection_service.get_threats(limit, status, severity)
        
        # Convert to Threat models
        threat_models = [Threat(**threat) for threat in threats]
        
        return ThreatResponse(
            status="success",
            message=f"Retrieved {len(threat_models)} threats",
            threats=threat_models,
            total=len(threat_models)
        )
        
    except Exception as e:
        logger.error(f"Failed to get threats: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve threats: {str(e)}"
        )

@detection_router.get("/threats/{threat_id}", response_model=ThreatResponse)
async def get_threat(
    threat_id: str,
    detection_service: DetectionService = Depends(get_detection_service)
):
    """
    Get specific threat by ID
    
    Args:
        threat_id: Threat ID
        
    Returns:
        Threat details
    """
    try:
        logger.info(f"Getting threat details for: {threat_id}")
        
        threat = await detection_service.db.get_threat(threat_id)
        
        if not threat:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Threat {threat_id} not found"
            )
        
        return ThreatResponse(
            status="success",
            message="Threat retrieved successfully",
            data=Threat(**threat)
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get threat {threat_id}: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve threat: {str(e)}"
        )

@detection_router.put("/threats/{threat_id}", response_model=ThreatResponse)
async def update_threat(
    threat_id: str,
    update_data: ThreatUpdateRequest,
    detection_service: DetectionService = Depends(get_detection_service)
):
    """
    Update threat status
    
    Args:
        threat_id: Threat ID
        update_data: Update data
        
    Returns:
        Updated threat
    """
    try:
        logger.info(f"Updating threat {threat_id} with data: {update_data}")
        
        success = await detection_service.update_threat(threat_id, update_data)
        
        if not success:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Threat {threat_id} not found or update failed"
            )
        
        # Get updated threat
        updated_threat = await detection_service.db.get_threat(threat_id)
        
        return ThreatResponse(
            status="success",
            message="Threat updated successfully",
            data=Threat(**updated_threat)
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update threat {threat_id}: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to update threat: {str(e)}"
        )

@detection_router.get("/threats/{threat_id}/analyze", response_model=Dict)
async def analyze_threat(
    threat_id: str,
    detection_service: DetectionService = Depends(get_detection_service)
):
    """
    Perform detailed threat analysis
    
    Args:
        threat_id: Threat ID
        
    Returns:
        Detailed threat analysis
    """
    try:
        logger.info(f"Analyzing threat: {threat_id}")
        
        analysis = await detection_service.analyze_threat(threat_id)
        
        if not analysis:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Threat {threat_id} not found or analysis failed"
            )
        
        return {
            "status": "success",
            "message": "Threat analysis completed",
            "analysis": analysis
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to analyze threat {threat_id}: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to analyze threat: {str(e)}"
        )

@detection_router.get("/statistics", response_model=Dict)
async def get_detection_statistics(
    detection_service: DetectionService = Depends(get_detection_service)
):
    """
    Get detection statistics
    
    Returns:
        Detection statistics
    """
    try:
        logger.info("Getting detection statistics")
        
        stats = await detection_service.get_detection_statistics()
        
        return {
            "status": "success",
            "message": "Detection statistics retrieved",
            "statistics": stats
        }
        
    except Exception as e:
        logger.error(f"Failed to get detection statistics: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve statistics: {str(e)}"
        )

@detection_router.post("/simulate", response_model=ThreatResponse)
async def simulate_threat(
    threat_type: str,
    source_ip: str,
    confidence: float = 0.8,
    detection_service: DetectionService = Depends(get_detection_service)
):
    """
    Simulate a threat for testing purposes
    
    Args:
        threat_type: Type of threat to simulate
        source_ip: Source IP address
        confidence: Confidence level
        
    Returns:
        Simulated threat
    """
    try:
        logger.info(f"Simulating {threat_type} threat from {source_ip}")
        
        # Create simulated flow data
        flow_data = {
            "src_ip": source_ip,
            "dst_ip": "203.0.113.45",
            "src_port": 12345,
            "dst_port": 443,
            "protocol": "tcp",
            "packet_count": 100,
            "bytes_sent": 1000000,
            "bytes_received": 50000,
            "duration": 300,
            "avg_packet_size": 10500,
            "timing_variance": 0.15
        }
        
        # Detect threat
        threat = await detection_service.detect_threat(flow_data)
        
        if threat:
            return ThreatResponse(
                status="success",
                message="Threat simulation completed",
                data=Threat(**threat)
            )
        else:
            return ThreatResponse(
                status="success",
                message="Threat simulation completed (no threat detected)",
                data=None
            )
            
    except Exception as e:
        logger.error(f"Failed to simulate threat: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Threat simulation failed: {str(e)}"
        )

@detection_router.post("/simulate/batch", response_model=ThreatResponse)
async def simulate_threat_batch(
    count: int = 10,
    threat_types: Optional[List[str]] = None,
    detection_service: DetectionService = Depends(get_detection_service)
):
    """
    Simulate multiple threats for testing purposes
    
    Args:
        count: Number of threats to simulate
        threat_types: List of threat types to simulate
        
    Returns:
        Simulated threats
    """
    try:
        logger.info(f"Simulating {count} threats")
        
        if not threat_types:
            threat_types = ["Malware C2", "Data Exfiltration", "Ransomware", "DDoS"]
        
        simulated_threats = []
        
        for i in range(count):
            import random
            
            threat_type = random.choice(threat_types)
            source_ip = f"192.168.1.{100 + i}"
            confidence = random.uniform(0.6, 0.95)
            
            # Create simulated flow data
            flow_data = {
                "src_ip": source_ip,
                "dst_ip": f"203.0.113.{random.randint(1, 255)}",
                "src_port": random.randint(1024, 65535),
                "dst_port": random.choice([80, 443, 22, 21, 25]),
                "protocol": random.choice(["tcp", "udp"]),
                "packet_count": random.randint(50, 1000),
                "bytes_sent": random.randint(10000, 10000000),
                "bytes_received": random.randint(1000, 1000000),
                "duration": random.randint(60, 3600),
                "avg_packet_size": random.randint(100, 15000),
                "timing_variance": random.uniform(0.1, 0.5)
            }
            
            # Detect threat
            threat = await detection_service.detect_threat(flow_data)
            if threat:
                simulated_threats.append(Threat(**threat))
        
        logger.info(f"Batch simulation complete: {len(simulated_threats)} threats created")
        
        return ThreatResponse(
            status="success",
            message=f"Simulated {count} threats, {len(simulated_threats)} detected",
            threats=simulated_threats,
            total=len(simulated_threats)
        )
        
    except Exception as e:
        logger.error(f"Failed to simulate batch threats: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Batch threat simulation failed: {str(e)}"
        )
