"""
Prevention Model - Production-grade prevention action data structure
"""

from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
from datetime import datetime
from enum import Enum

class ActionType(str, Enum):
    """Prevention action type enumeration"""
    BLOCK_IP = "block_ip"
    THROTTLE_IP = "throttle_ip"
    ISOLATE_HOST = "isolate_host"
    BLOCK_PORT = "block_port"
    RATE_LIMIT = "rate_limit"
    ALERT_SOC = "alert_soc"

# Export for backward compatibility
ActionType = ActionType

class ActionStatus(str, Enum):
    """Action status enumeration"""
    PENDING = "pending"
    EXECUTED = "executed"
    FAILED = "failed"
    EXPIRED = "expired"
    CANCELLED = "cancelled"

# Export for backward compatibility
ActionStatus = ActionStatus

class EnforcementLevel(str, Enum):
    """Enforcement level enumeration"""
    SIMULATED = "simulated"
    ENFORCED = "enforced"
    RECOMMENDED = "recommended"

# Export for backward compatibility
EnforcementLevel = EnforcementLevel

class PreventionAction(BaseModel):
    """Prevention action model"""
    action_id: Optional[str] = Field(None, description="Unique action identifier")
    threat_id: Optional[str] = Field(None, description="Associated threat ID")
    action_type: ActionType = Field(..., description="Type of prevention action")
    target_ip: str = Field(..., description="Target IP address")
    target_port: Optional[int] = Field(None, description="Target port")
    status: ActionStatus = Field(ActionStatus.PENDING, description="Action status")
    reason: str = Field(..., description="Reason for action")
    details: Dict[str, Any] = Field(default_factory=dict, description="Action details")
    enforcement_level: EnforcementLevel = Field(EnforcementLevel.SIMULATED, description="Enforcement level")
    executed_at: Optional[datetime] = Field(None, description="Execution timestamp")
    expires_at: Optional[datetime] = Field(None, description="Expiration timestamp")
    created_by: Optional[str] = Field(None, description="Creator identifier")
    created_at: Optional[datetime] = Field(None, description="Creation timestamp")

class PreventionCreateRequest(BaseModel):
    """Request model for creating prevention actions"""
    action_type: ActionType
    target_ip: str
    target_port: Optional[int] = None
    reason: str
    details: Dict[str, Any] = Field(default_factory=dict)
    enforcement_level: EnforcementLevel = EnforcementLevel.SIMULATED
    expires_at: Optional[datetime] = None
    threat_id: Optional[str] = None

class PreventionUpdateRequest(BaseModel):
    """Request model for updating prevention actions"""
    status: Optional[ActionStatus] = None
    details: Optional[Dict[str, Any]] = None
    expires_at: Optional[datetime] = None

class IPStatus(BaseModel):
    """IP status model"""
    ip: str = Field(..., description="IP address")
    status: str = Field(..., description="Overall status")
    is_blocked: bool = Field(False, description="Is IP blocked")
    is_throttled: bool = Field(False, description="Is IP throttled")
    is_isolated: bool = Field(False, description="Is IP isolated")
    details: Dict[str, Any] = Field(default_factory=dict, description="Status details")
    reputation_score: Optional[float] = Field(None, description="IP reputation score")
    threat_count: Optional[int] = Field(None, description="Associated threat count")
    last_seen: Optional[datetime] = Field(None, description="Last seen timestamp")

class PreventionResponse(BaseModel):
    """Response model for prevention data"""
    status: str = Field(..., description="Response status")
    message: str = Field(..., description="Response message")
    data: Optional[PreventionAction] = Field(None, description="Prevention action data")
    actions: Optional[List[PreventionAction]] = Field(None, description="List of actions")
    ip_status: Optional[IPStatus] = Field(None, description="IP status")
    total: Optional[int] = Field(None, description="Total count")

class EnforcementRule(BaseModel):
    """Enforcement rule model"""
    rule_id: str = Field(..., description="Rule identifier")
    name: str = Field(..., description="Rule name")
    condition: Dict[str, Any] = Field(..., description="Rule condition")
    action: ActionType = Field(..., description="Action to take")
    enabled: bool = Field(True, description="Rule enabled status")
    priority: int = Field(1, description="Rule priority")
    created_at: Optional[datetime] = Field(None, description="Creation timestamp")

# Helper functions
def determine_action_type(risk_score: float, threat_type: str) -> ActionType:
    """Determine action type based on risk score and threat type"""
    if risk_score >= 70:
        return ActionType.BLOCK_IP
    elif risk_score >= 40:
        return ActionType.THROTTLE_IP
    else:
        return ActionType.ALERT_SOC

def calculate_expiration_time(action_type: ActionType, base_duration: int = 3600) -> datetime:
    """Calculate expiration time based on action type"""
    multipliers = {
        ActionType.BLOCK_IP: 1.0,
        ActionType.THROTTLE_IP: 0.5,
        ActionType.ISOLATE_HOST: 2.0,
        ActionType.BLOCK_PORT: 0.25,
        ActionType.RATE_LIMIT: 0.75
    }
    
    multiplier = multipliers.get(action_type, 1.0)
    duration = int(base_duration * multiplier)
    
    return datetime.now() + datetime.timedelta(seconds=duration)

def validate_ip_address(ip: str) -> bool:
    """Validate IP address format"""
    try:
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        for part in parts:
            num = int(part)
            if num < 0 or num > 255:
                return False
        return True
    except ValueError:
        return False

def create_action_details(action_type: ActionType, **kwargs) -> Dict[str, Any]:
    """Create action-specific details"""
    base_details = {
        "action_type": action_type,
        "created_at": datetime.now().isoformat()
    }
    
    if action_type == ActionType.THROTTLE_IP:
        base_details.update({
            "rate_limit": kwargs.get("rate_limit", 100),
            "burst_limit": kwargs.get("burst_limit", 200),
            "protocol": kwargs.get("protocol", "tcp")
        })
    elif action_type == ActionType.BLOCK_IP:
        base_details.update({
            "block_type": kwargs.get("block_type", "ingress"),
            "protocol": kwargs.get("protocol", "all"),
            "permanent": kwargs.get("permanent", False)
        })
    elif action_type == ActionType.ISOLATE_HOST:
        base_details.update({
            "isolation_type": kwargs.get("isolation_type", "network"),
            "allow_dns": kwargs.get("allow_dns", False),
            "allow_dhcp": kwargs.get("allow_dhcp", True)
        })
    
    return base_details
