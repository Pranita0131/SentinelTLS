"""
IP Reputation Model - Production-grade IP reputation data structure
"""

from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
from datetime import datetime
from enum import Enum

class ReputationLevel(str, Enum):
    """Reputation level enumeration"""
    TRUSTED = "trusted"
    NEUTRAL = "neutral"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"

# Export for backward compatibility
ReputationLevel = ReputationLevel

class ThreatCategory(str, Enum):
    """Threat category enumeration"""
    MALWARE = "malware"
    PHISHING = "phishing"
    BOTNET = "botnet"
    SCANNING = "scanning"
    DDOS = "ddos"
    SPAM = "spam"
    UNKNOWN = "unknown"

# Export for backward compatibility
ThreatCategory = ThreatCategory

class IPReputation(BaseModel):
    """IP reputation model"""
    ip_address: str = Field(..., description="IP address")
    reputation_score: float = Field(..., ge=-1.0, le=1.0, description="Reputation score (-1 to 1)")
    reputation_level: ReputationLevel = Field(..., description="Reputation level")
    threat_count: int = Field(0, description="Number of associated threats")
    categories: List[ThreatCategory] = Field(default_factory=list, description="Threat categories")
    first_seen: Optional[datetime] = Field(None, description="First seen timestamp")
    last_seen: Optional[datetime] = Field(None, description="Last seen timestamp")
    details: Dict[str, Any] = Field(default_factory=dict, description="Additional details")
    updated_at: Optional[datetime] = Field(None, description="Last update timestamp")

class ReputationUpdate(BaseModel):
    """Reputation update model"""
    ip_address: str
    reputation_score: float = Field(..., ge=-1.0, le=1.0)
    threat_category: Optional[ThreatCategory] = None
    details: Dict[str, Any] = Field(default_factory=dict)

class ReputationQuery(BaseModel):
    """Reputation query model"""
    ip_addresses: List[str] = Field(..., description="List of IP addresses to query")
    include_details: bool = Field(False, description="Include detailed information")

class ReputationResponse(BaseModel):
    """Response model for reputation data"""
    status: str = Field(..., description="Response status")
    message: str = Field(..., description="Response message")
    data: Optional[IPReputation] = Field(None, description="IP reputation data")
    reputations: Optional[List[IPReputation]] = Field(None, description="List of reputations")
    total: Optional[int] = Field(None, description="Total count")

class ReputationAnalytics(BaseModel):
    """Reputation analytics model"""
    total_ips: int = Field(..., description="Total IP count")
    malicious_count: int = Field(..., description="Malicious IP count")
    suspicious_count: int = Field(..., description="Suspicious IP count")
    neutral_count: int = Field(..., description="Neutral IP count")
    trusted_count: int = Field(..., description="Trusted IP count")
    average_score: float = Field(..., description="Average reputation score")
    top_categories: List[Dict[str, Any]] = Field(..., description="Top threat categories")

# Helper functions
def calculate_reputation_level(score: float) -> ReputationLevel:
    """Calculate reputation level from score"""
    if score >= 0.7:
        return ReputationLevel.TRUSTED
    elif score >= 0.3:
        return ReputationLevel.NEUTRAL
    elif score >= -0.3:
        return ReputationLevel.SUSPICIOUS
    else:
        return ReputationLevel.MALICIOUS

def update_reputation_score(current_score: float, new_threat_score: float, threat_count: int) -> float:
    """Update reputation score based on new threat"""
    if threat_count == 0:
        return new_threat_score
    
    # Weighted average with more weight to recent threats
    weight_recent = 0.7
    weight_historical = 0.3
    
    updated_score = (new_threat_score * weight_recent) + (current_score * weight_historical)
    
    # Ensure score stays within bounds
    return max(-1.0, min(1.0, updated_score))

def categorize_threat(threat_type: str) -> ThreatCategory:
    """Categorize threat type"""
    threat_mapping = {
        "Malware C2": ThreatCategory.MALWARE,
        "Ransomware": ThreatCategory.MALWARE,
        "Data Exfiltration": ThreatCategory.MALWARE,
        "Phishing": ThreatCategory.PHISHING,
        "DDoS": ThreatCategory.DDOS,
        "Scanning": ThreatCategory.SCANNING,
        "Botnet": ThreatCategory.BOTNET,
        "Spam": ThreatCategory.SPAM
    }
    
    return threat_mapping.get(threat_type, ThreatCategory.UNKNOWN)

def is_private_ip(ip: str) -> bool:
    """Check if IP is private"""
    try:
        parts = list(map(int, ip.split('.')))
        
        # 10.0.0.0/8
        if parts[0] == 10:
            return True
        
        # 172.16.0.0/12
        if parts[0] == 172 and 16 <= parts[1] <= 31:
            return True
        
        # 192.168.0.0/16
        if parts[0] == 192 and parts[1] == 168:
            return True
        
        return False
    except (ValueError, IndexError):
        return False

def generate_reputation_details(**kwargs) -> Dict[str, Any]:
    """Generate reputation details"""
    return {
        "source": kwargs.get("source", "sentinel_tls"),
        "confidence": kwargs.get("confidence", 0.0),
        "last_updated": datetime.now().isoformat(),
        "indicators": kwargs.get("indicators", []),
        "geolocation": kwargs.get("geolocation", {}),
        "asn": kwargs.get("asn", ""),
        "organization": kwargs.get("organization", "")
    }
