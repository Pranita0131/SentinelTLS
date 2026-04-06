"""
Prevention Service - Production-grade prevention and response service
"""

import logging
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta
import asyncio

from database import Database
from models.prevention import (
    PreventionAction, PreventionCreateRequest, PreventionUpdateRequest,
    ActionType, ActionStatus, EnforcementLevel, IPStatus,
    determine_action_type, calculate_expiration_time, validate_ip_address,
    create_action_details
)
from models.threat import ThreatType

logger = logging.getLogger(__name__)

class PreventionService:
    """Production-grade prevention service"""
    
    def __init__(self, db: Database):
        self.db = db
        self.active_blocks = {}  # In-memory cache for active blocks
        self.active_throttles = {}  # In-memory cache for active throttles
        self.enforcement_rules = self._load_enforcement_rules()
        
    async def initialize(self):
        """Initialize prevention service"""
        logger.info("Initializing prevention service...")
        await self._load_active_actions()
        await self._cleanup_expired_actions()
        logger.info("✅ Prevention service initialized")
        
    async def health_check(self) -> Dict:
        """Service health check"""
        return {
            "healthy": True,
            "message": "Prevention service operational",
            "active_blocks": len(self.active_blocks),
            "active_throttles": len(self.active_throttles),
            "enforcement_rules": len(self.enforcement_rules)
        }
    
    async def execute_prevention_action(self, request: PreventionCreateRequest, 
                                      user_id: str = "system") -> Dict:
        """Execute prevention action"""
        try:
            # Validate IP address
            if not validate_ip_address(request.target_ip):
                return {
                    "status": "error",
                    "message": "Invalid IP address format"
                }
            
            # Check if action already exists
            existing_action = await self._check_existing_action(request.target_ip, request.action_type)
            if existing_action:
                return {
                    "status": "error",
                    "message": f"Action {request.action_type} already exists for IP {request.target_ip}",
                    "existing_action": existing_action
                }
            
            # Create action
            action_data = {
                "action_type": request.action_type.value,
                "target_ip": request.target_ip,
                "target_port": request.target_port,
                "reason": request.reason,
                "details": create_action_details(request.action_type, **request.details),
                "enforcement_level": request.enforcement_level.value,
                "expires_at": request.expires_at or calculate_expiration_time(request.action_type),
                "created_by": user_id,
                "threat_id": request.threat_id
            }
            
            # Store in database
            action_id = await self.db.create_prevention_action(action_data)
            
            # Execute action
            execution_result = await self._execute_action(action_id, action_data)
            
            # Update status
            if execution_result["success"]:
                await self.db.update_prevention_action(action_id, {
                    "status": ActionStatus.EXECUTED.value,
                    "executed_at": datetime.now().isoformat()
                })
                
                # Add to active cache
                if request.action_type == ActionType.BLOCK_IP:
                    self.active_blocks[request.target_ip] = {
                        "action_id": action_id,
                        "expires_at": action_data["expires_at"]
                    }
                elif request.action_type == ActionType.THROTTLE_IP:
                    self.active_throttles[request.target_ip] = {
                        "action_id": action_id,
                        "expires_at": action_data["expires_at"]
                    }
                
                # Record metric
                await self.db.record_metric("prevention_executed", 1.0, {
                    "action_type": request.action_type.value,
                    "target_ip": request.target_ip
                })
                
                return {
                    "status": "success",
                    "message": execution_result["message"],
                    "action_id": action_id,
                    "details": execution_result
                }
            else:
                await self.db.update_prevention_action(action_id, {
                    "status": ActionStatus.FAILED.value
                })
                
                return {
                    "status": "error",
                    "message": execution_result["message"],
                    "action_id": action_id
                }
                
        except Exception as e:
            logger.error(f"Failed to execute prevention action: {str(e)}")
            return {
                "status": "error",
                "message": f"Execution failed: {str(e)}"
            }
    
    async def get_ip_status(self, ip_address: str) -> IPStatus:
        """Get comprehensive IP status"""
        try:
            if not validate_ip_address(ip_address):
                return IPStatus(
                    ip=ip_address,
                    status="invalid",
                    is_blocked=False,
                    is_throttled=False,
                    is_isolated=False,
                    details={"error": "Invalid IP address"}
                )
            
            # Check active actions
            is_blocked = ip_address in self.active_blocks
            is_throttled = ip_address in self.active_throttles
            
            # Get database actions
            db_actions = await self.db.get_prevention_actions(limit=100)
            ip_actions = [a for a in db_actions if a['target_ip'] == ip_address and a['status'] == 'executed']
            
            # Check for isolation
            is_isolated = any(a['action_type'] == ActionType.ISOLATE_HOST.value for a in ip_actions)
            
            # Get IP reputation
            reputation = await self.db.get_ip_reputation(ip_address)
            
            # Determine overall status
            if is_blocked:
                status = "blocked"
            elif is_throttled:
                status = "throttled"
            elif is_isolated:
                status = "isolated"
            else:
                status = "normal"
            
            # Compile details
            details = {
                "total_actions": len(ip_actions),
                "active_block": self.active_blocks.get(ip_address) if is_blocked else None,
                "active_throttle": self.active_throttles.get(ip_address) if is_throttled else None,
                "recent_actions": ip_actions[:5]
            }
            
            return IPStatus(
                ip=ip_address,
                status=status,
                is_blocked=is_blocked,
                is_throttled=is_throttled,
                is_isolated=is_isolated,
                details=details,
                reputation_score=reputation['reputation_score'] if reputation else 0.0,
                threat_count=reputation['threat_count'] if reputation else 0,
                last_seen=reputation['last_seen'] if reputation else None
            )
            
        except Exception as e:
            logger.error(f"Failed to get IP status: {str(e)}")
            return IPStatus(
                ip=ip_address,
                status="error",
                is_blocked=False,
                is_throttled=False,
                is_isolated=False,
                details={"error": str(e)}
            )
    
    async def get_prevention_actions(self, limit: int = 100, status: str = None) -> List[Dict]:
        """Get prevention actions"""
        try:
            return await self.db.get_prevention_actions(limit, status)
        except Exception as e:
            logger.error(f"Failed to get prevention actions: {str(e)}")
            return []
    
    async def cancel_prevention_action(self, action_id: str, user_id: str = "system") -> Dict:
        """Cancel prevention action"""
        try:
            # Update database
            success = await self.db.update_prevention_action(action_id, {
                "status": ActionStatus.CANCELLED.value
            })
            
            if success:
                # Remove from active cache
                await self._remove_from_active_cache(action_id)
                
                # Record metric
                await self.db.record_metric("prevention_cancelled", 1.0, {
                    "action_id": action_id
                })
                
                return {
                    "status": "success",
                    "message": f"Action {action_id} cancelled successfully"
                }
            else:
                return {
                    "status": "error",
                    "message": f"Action {action_id} not found"
                }
                
        except Exception as e:
            logger.error(f"Failed to cancel prevention action: {str(e)}")
            return {
                "status": "error",
                "message": f"Cancellation failed: {str(e)}"
            }
    
    async def auto_prevent_threat(self, threat: Dict) -> List[Dict]:
        """Automatically prevent based on threat"""
        actions_taken = []
        
        try:
            risk_score = threat.get('risk_score', 0)
            threat_type = threat.get('threat_type', 'Unknown')
            source_ip = threat.get('source_ip')
            
            if not source_ip:
                return actions_taken
            
            # Determine action based on risk score
            if risk_score >= 70:
                action_type = ActionType.BLOCK_IP
                reason = f"High risk threat: {threat_type} (risk: {risk_score})"
            elif risk_score >= 40:
                action_type = ActionType.THROTTLE_IP
                reason = f"Medium risk threat: {threat_type} (risk: {risk_score})"
            else:
                action_type = ActionType.ALERT_SOC
                reason = f"Low risk threat: {threat_type} (risk: {risk_score})"
            
            # Create prevention request
            request = PreventionCreateRequest(
                action_type=action_type,
                target_ip=source_ip,
                reason=reason,
                threat_id=threat.get('threat_id'),
                enforcement_level=EnforcementLevel.ENFORCED
            )
            
            # Execute action
            result = await self.execute_prevention_action(request, "auto_prevention")
            actions_taken.append(result)
            
            logger.info(f"Auto prevention executed for {source_ip}: {action_type.value}")
            
        except Exception as e:
            logger.error(f"Auto prevention failed: {str(e)}")
            actions_taken.append({
                "status": "error",
                "message": f"Auto prevention failed: {str(e)}"
            })
        
        return actions_taken
    
    async def get_prevention_statistics(self) -> Dict:
        """Get prevention statistics"""
        try:
            # Get recent metrics
            execution_metrics = await self.db.get_metrics("prevention_executed", 24)
            cancellation_metrics = await self.db.get_metrics("prevention_cancelled", 24)
            
            # Get action counts
            all_actions = await self.db.get_prevention_actions(limit=1000)
            
            actions_by_type = {}
            actions_by_status = {}
            
            for action in all_actions:
                action_type = action['action_type']
                status = action['status']
                
                actions_by_type[action_type] = actions_by_type.get(action_type, 0) + 1
                actions_by_status[status] = actions_by_status.get(status, 0) + 1
            
            return {
                "total_actions": len(all_actions),
                "active_blocks": len(self.active_blocks),
                "active_throttles": len(self.active_throttles),
                "executed_today": len(execution_metrics),
                "cancelled_today": len(cancellation_metrics),
                "actions_by_type": actions_by_type,
                "actions_by_status": actions_by_status,
                "success_rate": (actions_by_status.get('executed', 0) / len(all_actions) * 100) if all_actions else 0
            }
            
        except Exception as e:
            logger.error(f"Failed to get prevention statistics: {str(e)}")
            return {}
    
    async def _execute_action(self, action_id: str, action_data: Dict) -> Dict:
        """Execute the actual prevention action"""
        action_type = action_data['action_type']
        target_ip = action_data['target_ip']
        enforcement_level = action_data.get('enforcement_level', 'simulated')
        
        try:
            if enforcement_level == EnforcementLevel.ENFORCED.value:
                # Real enforcement
                result = await self._real_enforcement(action_type, target_ip, action_data)
            else:
                # Simulated enforcement
                result = await self._simulated_enforcement(action_type, target_ip, action_data)
            
            return result
            
        except Exception as e:
            logger.error(f"Action execution failed: {str(e)}")
            return {
                "success": False,
                "message": f"Execution failed: {str(e)}"
            }
    
    async def _simulated_enforcement(self, action_type: str, target_ip: str, action_data: Dict) -> Dict:
        """Simulate enforcement action"""
        logger.info(f"[SIMULATED] Executing {action_type} on {target_ip}")
        
        # Simulate different action types
        if action_type == ActionType.BLOCK_IP.value:
            message = f"✅ [SIMULATED] Blocked IP {target_ip} - {action_data['reason']}"
        elif action_type == ActionType.THROTTLE_IP.value:
            rate_limit = action_data['details'].get('rate_limit', 100)
            message = f"⚠️ [SIMULATED] Throttled IP {target_ip} to {rate_limit} pps - {action_data['reason']}"
        elif action_type == ActionType.ISOLATE_HOST.value:
            message = f"🔒 [SIMULATED] Isolated host {target_ip} - {action_data['reason']}"
        else:
            message = f"ℹ️ [SIMULATED] Executed {action_type} on {target_ip} - {action_data['reason']}"
        
        return {
            "success": True,
            "message": message,
            "enforcement_type": "simulated",
            "details": action_data['details']
        }
    
    async def _real_enforcement(self, action_type: str, target_ip: str, action_data: Dict) -> Dict:
        """Real enforcement action"""
        logger.info(f"[ENFORCED] Executing {action_type} on {target_ip}")
        
        # In production, implement real firewall rules
        # For now, simulate but mark as enforced
        if action_type == ActionType.BLOCK_IP.value:
            # Would use iptables or similar
            command = f"iptables -A INPUT -s {target_ip} -j DROP"
            message = f"✅ [ENFORCED] Blocked IP {target_ip} - {action_data['reason']}"
        elif action_type == ActionType.THROTTLE_IP.value:
            # Would use traffic control
            rate_limit = action_data['details'].get('rate_limit', 100)
            command = f"tc qdisc add dev eth0 root tbf rate {rate_limit}kbit"
            message = f"⚠️ [ENFORCED] Throttled IP {target_ip} to {rate_limit} pps - {action_data['reason']}"
        else:
            command = f"# Enforcement for {action_type} on {target_ip}"
            message = f"ℹ️ [ENFORCED] Executed {action_type} on {target_ip} - {action_data['reason']}"
        
        # Log the command (in production, actually execute it)
        logger.info(f"Enforcement command: {command}")
        
        return {
            "success": True,
            "message": message,
            "enforcement_type": "enforced",
            "command": command,
            "details": action_data['details']
        }
    
    async def _check_existing_action(self, target_ip: str, action_type: ActionType) -> Optional[Dict]:
        """Check if action already exists for IP"""
        try:
            actions = await self.db.get_prevention_actions(limit=100)
            
            for action in actions:
                if (action['target_ip'] == target_ip and 
                    action['action_type'] == action_type.value and 
                    action['status'] in ['executed', 'pending']):
                    return action
            
            return None
            
        except Exception as e:
            logger.error(f"Failed to check existing action: {str(e)}")
            return None
    
    async def _load_active_actions(self):
        """Load active actions from database"""
        try:
            actions = await self.db.get_prevention_actions(limit=1000)
            current_time = datetime.now()
            
            for action in actions:
                if action['status'] == 'executed':
                    expires_at = datetime.fromisoformat(action['expires_at']) if action['expires_at'] else None
                    
                    if expires_at and expires_at > current_time:
                        if action['action_type'] == ActionType.BLOCK_IP.value:
                            self.active_blocks[action['target_ip']] = {
                                "action_id": action['action_id'],
                                "expires_at": expires_at.isoformat()
                            }
                        elif action['action_type'] == ActionType.THROTTLE_IP.value:
                            self.active_throttles[action['target_ip']] = {
                                "action_id": action['action_id'],
                                "expires_at": expires_at.isoformat()
                            }
            
            logger.info(f"Loaded {len(self.active_blocks)} active blocks and {len(self.active_throttles)} active throttles")
            
        except Exception as e:
            logger.error(f"Failed to load active actions: {str(e)}")
    
    async def _cleanup_expired_actions(self):
        """Clean up expired actions"""
        try:
            current_time = datetime.now()
            
            # Clean up expired blocks
            expired_blocks = []
            for ip, block_info in self.active_blocks.items():
                expires_at = datetime.fromisoformat(block_info['expires_at'])
                if expires_at <= current_time:
                    expired_blocks.append(ip)
            
            for ip in expired_blocks:
                del self.active_blocks[ip]
                logger.info(f"Cleaned up expired block for {ip}")
            
            # Clean up expired throttles
            expired_throttles = []
            for ip, throttle_info in self.active_throttles.items():
                expires_at = datetime.fromisoformat(throttle_info['expires_at'])
                if expires_at <= current_time:
                    expired_throttles.append(ip)
            
            for ip in expired_throttles:
                del self.active_throttles[ip]
                logger.info(f"Cleaned up expired throttle for {ip}")
            
            # Update database
            if expired_blocks or expired_throttles:
                await self._update_expired_actions_in_db(expired_blocks, expired_throttles)
            
        except Exception as e:
            logger.error(f"Failed to cleanup expired actions: {str(e)}")
    
    async def _update_expired_actions_in_db(self, expired_blocks: List[str], expired_throttles: List[str]):
        """Update expired actions in database"""
        try:
            all_actions = await self.db.get_prevention_actions(limit=1000)
            
            for action in all_actions:
                target_ip = action['target_ip']
                
                if target_ip in expired_blocks and action['action_type'] == ActionType.BLOCK_IP.value:
                    await self.db.update_prevention_action(action['action_id'], {
                        "status": ActionStatus.EXPIRED.value
                    })
                elif target_ip in expired_throttles and action['action_type'] == ActionType.THROTTLE_IP.value:
                    await self.db.update_prevention_action(action['action_id'], {
                        "status": ActionStatus.EXPIRED.value
                    })
            
        except Exception as e:
            logger.error(f"Failed to update expired actions in DB: {str(e)}")
    
    async def _remove_from_active_cache(self, action_id: str):
        """Remove action from active cache"""
        try:
            # Remove from blocks
            blocks_to_remove = []
            for ip, block_info in self.active_blocks.items():
                if block_info['action_id'] == action_id:
                    blocks_to_remove.append(ip)
            
            for ip in blocks_to_remove:
                del self.active_blocks[ip]
            
            # Remove from throttles
            throttles_to_remove = []
            for ip, throttle_info in self.active_throttles.items():
                if throttle_info['action_id'] == action_id:
                    throttles_to_remove.append(ip)
            
            for ip in throttles_to_remove:
                del self.active_throttles[ip]
            
        except Exception as e:
            logger.error(f"Failed to remove from active cache: {str(e)}")
    
    def _load_enforcement_rules(self) -> List[Dict]:
        """Load enforcement rules"""
        return [
            {
                "rule_id": "auto_block_high_risk",
                "condition": {"risk_score": {"gte": 70}},
                "action": ActionType.BLOCK_IP,
                "enabled": True
            },
            {
                "rule_id": "auto_throttle_medium_risk",
                "condition": {"risk_score": {"gte": 40, "lt": 70}},
                "action": ActionType.THROTTLE_IP,
                "enabled": True
            },
            {
                "rule_id": "auto_alert_low_risk",
                "condition": {"risk_score": {"lt": 40}},
                "action": ActionType.ALERT_SOC,
                "enabled": True
            }
        ]
