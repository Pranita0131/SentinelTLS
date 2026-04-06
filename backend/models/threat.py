"""
Threat Model - Production-grade threat data structure
"""

from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime
from enum import Enum

class ThreatType(str, Enum):
    """Threat type enumeration"""
    MALWARE_C2 = "Malware C2"
    DATA_EXFILTRATION = "Data Exfiltration"
    RANSOMWARE = "Ransomware"
    DDOS = "DDoS"
    PHISHING = "Phishing"
    UNKNOWN = "Unknown"

class ThreatStatus(str, Enum):
    """Threat status enumeration"""
    ACTIVE = "active"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"

class ThreatSeverity(str, Enum):
    """Threat severity enumeration"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class ThreatIndicator(BaseModel):
    """Threat indicator model"""
    type: str = Field(..., description="Indicator type")
    value: str = Field(..., description="Indicator value")
    confidence: float = Field(..., ge=0, le=1, description="Confidence score")
    description: Optional[str] = Field(None, description="Indicator description")

class Threat(BaseModel):
    """Threat model"""
    threat_id: Optional[str] = Field(None, description="Unique threat identifier")
    threat_type: ThreatType = Field(..., description="Type of threat")
    source_ip: str = Field(..., description="Source IP address")
    dest_ip: str = Field(..., description="Destination IP address")
    source_port: Optional[int] = Field(None, description="Source port")
    dest_port: Optional[int] = Field(None, description="Destination port")
    confidence: float = Field(..., ge=0, le=1, description="Detection confidence")
    anomaly_score: float = Field(..., ge=0, le=1, description="Anomaly score")
    risk_score: float = Field(..., ge=0, le=100, description="Risk score (0-100)")
    status: ThreatStatus = Field(ThreatStatus.ACTIVE, description="Threat status")
    severity: ThreatSeverity = Field(..., description="Threat severity")
    description: Optional[str] = Field(None, description="Threat description")
    indicators: List[ThreatIndicator] = Field(default_factory=list, description="Threat indicators")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional metadata")
    detected_at: Optional[datetime] = Field(None, description="Detection timestamp")
    resolved_at: Optional[datetime] = Field(None, description="Resolution timestamp")
    created_at: Optional[datetime] = Field(None, description="Creation timestamp")

class ThreatCreateRequest(BaseModel):
    """Request model for creating threats"""
    threat_type: ThreatType
    source_ip: str
    dest_ip: str
    source_port: Optional[int] = None
    dest_port: Optional[int] = None
    confidence: float
    anomaly_score: float
    description: Optional[str] = None
    indicators: List[Dict[str, Any]] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)

class ThreatUpdateRequest(BaseModel):
    """Request model for updating threats"""
    status: Optional[ThreatStatus] = None
    severity: Optional[ThreatSeverity] = None
    description: Optional[str] = None
    resolved_at: Optional[datetime] = None

class ThreatResponse(BaseModel):
    """Response model for threat data"""
    status: str = Field(..., description="Response status")
    message: str = Field(..., description="Response message")
    data: Optional[Threat] = Field(None, description="Threat data")
    threats: Optional[List[Threat]] = Field(None, description="List of threats")
    total: Optional[int] = Field(None, description="Total count")

# Helper functions
def calculate_risk_score(confidence: float, anomaly_score: float, threat_type: ThreatType) -> float:
    """Calculate risk score based on confidence, anomaly, and threat type"""
    base_score = (confidence + anomaly_score) / 2 * 100
    
    # Adjust based on threat type
    threat_multipliers = {
        ThreatType.RANSOMWARE: 1.5,
        ThreatType.MALWARE_C2: 1.3,
        ThreatType.DATA_EXFILTRATION: 1.2,
        ThreatType.DDOS: 1.1,
        ThreatType.PHISHING: 1.0,
        ThreatType.UNKNOWN: 0.8
    }
    
    multiplier = threat_multipliers.get(threat_type, 1.0)
    risk_score = min(base_score * multiplier, 100)
    
    return round(risk_score, 2)

def determine_severity(risk_score: float) -> ThreatSeverity:
    """Determine threat severity based on risk score"""
    if risk_score >= 80:
        return ThreatSeverity.CRITICAL
    elif risk_score >= 60:
        return ThreatSeverity.HIGH
    elif risk_score >= 40:
        return ThreatSeverity.MEDIUM
    else:
        return ThreatSeverity.LOW
