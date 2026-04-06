"""
Prevention Routes - Production-grade prevention API endpoints
"""

from fastapi import APIRouter, HTTPException, Depends, status
from typing import List, Dict, Optional
from datetime import datetime
import logging

from models.prevention import (
    PreventionAction, PreventionCreateRequest, PreventionUpdateRequest,
    PreventionResponse, IPStatus, ActionType, ActionStatus, EnforcementLevel
)
from models.threat import ThreatType
from services.prevention_service import PreventionService
from services.enforcement_service import EnforcementService
from database import Database

logger = logging.getLogger(__name__)

# Create router
prevention_router = APIRouter()

# Helper function for authentication dependency
async def get_current_user():
    """Get current authenticated user"""
    # This would be implemented with real JWT validation
    # For now, return a mock user
    return {"user": "admin", "role": "security_admin"}

# Dependencies
async def get_prevention_service() -> PreventionService:
    """Get prevention service instance"""
    from main import prevention_service
    return prevention_service

async def get_enforcement_service() -> EnforcementService:
    """Get enforcement service instance"""
    from main import enforcement_service
    return enforcement_service

async def get_database() -> Database:
    """Get database instance"""
    from main import db
    return db

@prevention_router.post("/action", response_model=PreventionResponse)
async def execute_prevention_action(
    request: PreventionCreateRequest,
    prevention_service: PreventionService = Depends(get_prevention_service),
    current_user: Dict = Depends(get_current_user)
):
    """
    Execute prevention action
    
    Args:
        request: Prevention action request
        current_user: Current authenticated user
        
    Returns:
        Prevention action result
    """
    try:
        logger.info(f"User {current_user['user']} executing {request.action_type} on {request.target_ip}")
        
        # Execute prevention action
        result = await prevention_service.execute_prevention_action(request, current_user['user'])
        
        if result["status"] == "success":
            logger.info(f"Prevention action executed successfully: {result.get('action_id')}")
            return PreventionResponse(
                status="success",
                message=result["message"],
                data=PreventionAction(
                    action_id=result["action_id"],
                    action_type=request.action_type,
                    target_ip=request.target_ip,
                    target_port=request.target_port,
                    status=ActionStatus.EXECUTED,
                    reason=request.reason,
                    details=request.details,
                    enforcement_level=request.enforcement_level,
                    created_by=current_user['user']
                )
            )
        else:
            logger.error(f"Prevention action failed: {result['message']}")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=result["message"]
            )
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to execute prevention action: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to execute prevention action: {str(e)}"
        )

@prevention_router.post("/status/check", response_model=PreventionResponse)
async def check_ip_status(
    ip_address: str,
    prevention_service: PreventionService = Depends(get_prevention_service)
):
    """
    Check IP status
    
    Args:
        ip_address: IP address to check
        
    Returns:
        IP status information
    """
    try:
        logger.info(f"Checking status for IP: {ip_address}")
        
        ip_status = await prevention_service.get_ip_status(ip_address)
        
        return PreventionResponse(
            status="success",
            message="IP status retrieved successfully",
            ip_status=ip_status
        )
        
    except Exception as e:
        logger.error(f"Failed to check IP status: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to check IP status: {str(e)}"
        )

@prevention_router.get("/actions", response_model=PreventionResponse)
async def get_prevention_actions(
    limit: int = 100,
    status: Optional[str] = None,
    prevention_service: PreventionService = Depends(get_prevention_service)
):
    """
    Get prevention actions
    
    Args:
        limit: Maximum number of actions to return
        status: Filter by action status
        
    Returns:
        List of prevention actions
    """
    try:
        logger.info(f"Getting prevention actions with filters: limit={limit}, status={status}")
        
        actions = await prevention_service.get_prevention_actions(limit, status)
        
        # Convert to PreventionAction models
        action_models = []
        for action in actions:
            action_models.append(PreventionAction(
                action_id=action['action_id'],
                threat_id=action.get('threat_id'),
                action_type=ActionType(action['action_type']),
                target_ip=action['target_ip'],
                target_port=action.get('target_port'),
                status=ActionStatus(action['status']),
                reason=action['reason'],
                details=action.get('details', {}),
                enforcement_level=EnforcementLevel(action.get('enforcement_level', 'simulated')),
                executed_at=datetime.fromisoformat(action['executed_at']) if action.get('executed_at') else None,
                expires_at=datetime.fromisoformat(action['expires_at']) if action.get('expires_at') else None,
                created_by=action.get('created_by'),
                created_at=datetime.fromisoformat(action['created_at']) if action.get('created_at') else None
            ))
        
        return PreventionResponse(
            status="success",
            message=f"Retrieved {len(action_models)} prevention actions",
            actions=action_models,
            total=len(action_models)
        )
        
    except Exception as e:
        logger.error(f"Failed to get prevention actions: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve prevention actions: {str(e)}"
        )

@prevention_router.delete("/actions/{action_id}", response_model=PreventionResponse)
async def cancel_prevention_action(
    action_id: str,
    prevention_service: PreventionService = Depends(get_prevention_service),
    current_user: Dict = Depends(get_current_user)
):
    """
    Cancel prevention action
    
    Args:
        action_id: Action ID to cancel
        current_user: Current authenticated user
        
    Returns:
        Cancellation result
    """
    try:
        logger.info(f"User {current_user['user']} cancelling action: {action_id}")
        
        result = await prevention_service.cancel_prevention_action(action_id, current_user['user'])
        
        if result["status"] == "success":
            return PreventionResponse(
                status="success",
                message=result["message"]
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=result["message"]
            )
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to cancel prevention action: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to cancel prevention action: {str(e)}"
        )

@prevention_router.post("/auto-prevent", response_model=PreventionResponse)
async def auto_prevent_threat(
    threat_data: Dict,
    prevention_service: PreventionService = Depends(get_prevention_service)
):
    """
    Automatically prevent based on threat data
    
    Args:
        threat_data: Threat data to analyze
        
    Returns:
        Auto-prevention results
    """
    try:
        logger.info(f"Auto-prevention for threat: {threat_data.get('threat_id', 'unknown')}")
        
        actions_taken = await prevention_service.auto_prevent_threat(threat_data)
        
        return PreventionResponse(
            status="success",
            message=f"Auto-prevention completed: {len(actions_taken)} actions taken",
            actions=[PreventionAction(**action) for action in actions_taken if action.get("status") == "success"]
        )
        
    except Exception as e:
        logger.error(f"Failed to auto-prevent threat: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to auto-prevent threat: {str(e)}"
        )

@prevention_router.get("/statistics", response_model=Dict)
async def get_prevention_statistics(
    prevention_service: PreventionService = Depends(get_prevention_service)
):
    """
    Get prevention statistics
    
    Returns:
        Prevention statistics
    """
    try:
        logger.info("Getting prevention statistics")
        
        stats = await prevention_service.get_prevention_statistics()
        
        return {
            "status": "success",
            "message": "Prevention statistics retrieved",
            "statistics": stats
        }
        
    except Exception as e:
        logger.error(f"Failed to get prevention statistics: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve statistics: {str(e)}"
        )

@prevention_router.post("/enforce/test", response_model=Dict)
async def test_enforcement_capability(
    action_type: str,
    target: str,
    enforcement_service: EnforcementService = Depends(get_enforcement_service)
):
    """
    Test enforcement capability
    
    Args:
        action_type: Type of action to test
        target: Target IP address
        
    Returns:
        Enforcement capability test result
    """
    try:
        logger.info(f"Testing enforcement capability: {action_type} on {target}")
        
        test_result = await enforcement_service.test_enforcement_capability(action_type, target)
        
        return {
            "status": "success",
            "message": "Enforcement capability test completed",
            "test_result": test_result
        }
        
    except Exception as e:
        logger.error(f"Failed to test enforcement capability: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to test enforcement capability: {str(e)}"
        )

@prevention_router.get("/enforcement/active", response_model=Dict)
async def get_active_enforcements(
    enforcement_service: EnforcementService = Depends(get_enforcement_service)
):
    """
    Get active enforcement rules
    
    Returns:
        Active enforcement rules
    """
    try:
        logger.info("Getting active enforcement rules")
        
        active_enforcements = await enforcement_service.get_active_enforcements()
        
        return {
            "status": "success",
            "message": "Active enforcement rules retrieved",
            "active_enforcements": active_enforcements
        }
        
    except Exception as e:
        logger.error(f"Failed to get active enforcements: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve active enforcements: {str(e)}"
        )

@prevention_router.delete("/enforcement/{ip_address}/{action_type}", response_model=PreventionResponse)
async def remove_enforcement(
    ip_address: str,
    action_type: str,
    enforcement_service: EnforcementService = Depends(get_enforcement_service),
    current_user: Dict = Depends(get_current_user)
):
    """
    Remove enforcement rule
    
    Args:
        ip_address: IP address
        action_type: Action type to remove
        current_user: Current authenticated user
        
    Returns:
        Enforcement removal result
    """
    try:
        logger.info(f"User {current_user['user']} removing enforcement: {action_type} on {ip_address}")
        
        result = await enforcement_service.remove_enforcement(ip_address, action_type)
        
        if result["success"]:
            return PreventionResponse(
                status="success",
                message=result["message"]
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=result["message"]
            )
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to remove enforcement: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to remove enforcement: {str(e)}"
        )

@prevention_router.post("/simulate", response_model=PreventionResponse)
async def simulate_prevention_action(
    action_type: ActionType,
    target_ip: str,
    reason: str = "Simulated prevention action",
    prevention_service: PreventionService = Depends(get_prevention_service)
):
    """
    Simulate prevention action for testing
    
    Args:
        action_type: Type of action to simulate
        target_ip: Target IP address
        reason: Reason for action
        
    Returns:
        Simulated prevention action result
    """
    try:
        logger.info(f"Simulating {action_type} on {target_ip}")
        
        # Create simulated request
        request = PreventionCreateRequest(
            action_type=action_type,
            target_ip=target_ip,
            reason=reason,
            enforcement_level=EnforcementLevel.SIMULATED
        )
        
        # Execute simulated action
        result = await prevention_service.execute_prevention_action(request, "simulator")
        
        if result["status"] == "success":
            return PreventionResponse(
                status="success",
                message=result["message"],
                data=PreventionAction(
                    action_id=result["action_id"],
                    action_type=action_type,
                    target_ip=target_ip,
                    status=ActionStatus.EXECUTED,
                    reason=reason,
                    enforcement_level=EnforcementLevel.SIMULATED,
                    created_by="simulator"
                )
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=result["message"]
            )
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to simulate prevention action: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to simulate prevention action: {str(e)}"
        )
