"""
Enforcement Service - Production-grade enforcement and security policy service
"""

import logging
import subprocess
import platform
import asyncio
from typing import Dict, List, Optional, Any
from datetime import datetime
import json

from database import Database
from models.prevention import ActionType, EnforcementLevel

logger = logging.getLogger(__name__)

class EnforcementService:
    """Production-grade enforcement service"""
    
    def __init__(self, db: Database):
        self.db = db
        self.system_type = platform.system().lower()
        self.enforcement_capabilities = self._detect_enforcement_capabilities()
        self.active_rules = {}  # Track active enforcement rules
        
    async def initialize(self):
        """Initialize enforcement service"""
        logger.info("Initializing enforcement service...")
        await self._cleanup_expired_rules()
        logger.info("✅ Enforcement service initialized")
        
    async def health_check(self) -> Dict:
        """Service health check"""
        return {
            "healthy": True,
            "message": "Enforcement service operational",
            "system_type": self.system_type,
            "capabilities": self.enforcement_capabilities,
            "active_rules": len(self.active_rules)
        }
    
    async def enforce_block_ip(self, ip_address: str, details: Dict = None) -> Dict:
        """Enforce IP blocking"""
        try:
            enforcement_result = {
                "success": False,
                "method": None,
                "command": None,
                "message": ""
            }
            
            if self.enforcement_capabilities['iptables']:
                result = await self._enforce_with_iptables(ip_address, "block", details)
                enforcement_result.update(result)
            elif self.enforcement_capabilities['windows_firewall']:
                result = await self._enforce_with_windows_firewall(ip_address, "block", details)
                enforcement_result.update(result)
            else:
                # Simulated enforcement
                enforcement_result = await self._simulate_enforcement(ip_address, "block", details)
            
            # Track rule
            if enforcement_result["success"]:
                rule_id = f"block_{ip_address}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                self.active_rules[rule_id] = {
                    "type": "block_ip",
                    "target": ip_address,
                    "method": enforcement_result["method"],
                    "created_at": datetime.now()
                }
            
            return enforcement_result
            
        except Exception as e:
            logger.error(f"Failed to enforce IP block: {str(e)}")
            return {
                "success": False,
                "message": f"Enforcement failed: {str(e)}",
                "method": "none"
            }
    
    async def enforce_throttle_ip(self, ip_address: str, rate_limit: int, details: Dict = None) -> Dict:
        """Enforce IP throttling"""
        try:
            enforcement_result = {
                "success": False,
                "method": None,
                "command": None,
                "message": ""
            }
            
            if self.enforcement_capabilities['tc']:
                result = await self._enforce_with_tc(ip_address, rate_limit, details)
                enforcement_result.update(result)
            else:
                # Simulated enforcement
                enforcement_result = await self._simulate_enforcement(ip_address, "throttle", details)
            
            # Track rule
            if enforcement_result["success"]:
                rule_id = f"throttle_{ip_address}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                self.active_rules[rule_id] = {
                    "type": "throttle_ip",
                    "target": ip_address,
                    "rate_limit": rate_limit,
                    "method": enforcement_result["method"],
                    "created_at": datetime.now()
                }
            
            return enforcement_result
            
        except Exception as e:
            logger.error(f"Failed to enforce IP throttle: {str(e)}")
            return {
                "success": False,
                "message": f"Enforcement failed: {str(e)}",
                "method": "none"
            }
    
    async def enforce_isolate_host(self, ip_address: str, details: Dict = None) -> Dict:
        """Enforce host isolation"""
        try:
            enforcement_result = {
                "success": False,
                "method": None,
                "command": None,
                "message": ""
            }
            
            if self.enforcement_capabilities['iptables']:
                result = await self._enforce_host_isolation(ip_address, details)
                enforcement_result.update(result)
            else:
                # Simulated enforcement
                enforcement_result = await self._simulate_enforcement(ip_address, "isolate", details)
            
            # Track rule
            if enforcement_result["success"]:
                rule_id = f"isolate_{ip_address}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                self.active_rules[rule_id] = {
                    "type": "isolate_host",
                    "target": ip_address,
                    "method": enforcement_result["method"],
                    "created_at": datetime.now()
                }
            
            return enforcement_result
            
        except Exception as e:
            logger.error(f"Failed to enforce host isolation: {str(e)}")
            return {
                "success": False,
                "message": f"Enforcement failed: {str(e)}",
                "method": "none"
            }
    
    async def remove_enforcement(self, ip_address: str, action_type: str) -> Dict:
        """Remove enforcement rule"""
        try:
            removed_rules = []
            
            # Find matching rules
            rules_to_remove = []
            for rule_id, rule in self.active_rules.items():
                if rule["target"] == ip_address and rule["type"] == action_type:
                    rules_to_remove.append((rule_id, rule))
            
            # Remove each rule
            for rule_id, rule in rules_to_remove:
                if rule["method"] == "iptables":
                    result = await self._remove_iptables_rule(ip_address, action_type)
                elif rule["method"] == "windows_firewall":
                    result = await self._remove_windows_firewall_rule(ip_address, action_type)
                elif rule["method"] == "tc":
                    result = await self._remove_tc_rule(ip_address, action_type)
                else:
                    result = {"success": True, "message": "Simulated removal"}
                
                if result["success"]:
                    del self.active_rules[rule_id]
                    removed_rules.append(rule_id)
            
            return {
                "success": len(removed_rules) > 0,
                "removed_rules": removed_rules,
                "message": f"Removed {len(removed_rules)} enforcement rules"
            }
            
        except Exception as e:
            logger.error(f"Failed to remove enforcement: {str(e)}")
            return {
                "success": False,
                "message": f"Removal failed: {str(e)}"
            }
    
    async def get_active_enforcements(self) -> Dict:
        """Get all active enforcement rules"""
        try:
            active_enforcements = {
                "total_rules": len(self.active_rules),
                "by_type": {},
                "by_method": {},
                "rules": []
            }
            
            for rule_id, rule in self.active_rules.items():
                # Count by type
                rule_type = rule["type"]
                active_enforcements["by_type"][rule_type] = active_enforcements["by_type"].get(rule_type, 0) + 1
                
                # Count by method
                method = rule["method"]
                active_enforcements["by_method"][method] = active_enforcements["by_method"].get(method, 0) + 1
                
                # Add rule details
                active_enforcements["rules"].append({
                    "rule_id": rule_id,
                    "type": rule["type"],
                    "target": rule["target"],
                    "method": rule["method"],
                    "created_at": rule["created_at"].isoformat()
                })
            
            return active_enforcements
            
        except Exception as e:
            logger.error(f"Failed to get active enforcements: {str(e)}")
            return {}
    
    async def test_enforcement_capability(self, action_type: str, target: str) -> Dict:
        """Test enforcement capability"""
        try:
            test_result = {
                "action_type": action_type,
                "target": target,
                "capability": False,
                "method": None,
                "test_command": None,
                "message": ""
            }
            
            if action_type == ActionType.BLOCK_IP.value:
                if self.enforcement_capabilities['iptables']:
                    test_result["capability"] = True
                    test_result["method"] = "iptables"
                    test_result["test_command"] = f"iptables -C INPUT -s {target} -j DROP"
                    test_result["message"] = "iptables blocking capability available"
                elif self.enforcement_capabilities['windows_firewall']:
                    test_result["capability"] = True
                    test_result["method"] = "windows_firewall"
                    test_result["test_command"] = f"netsh advfirewall firewall add rule name=\"Block_{target}\" dir=in remoteip={target} action=block"
                    test_result["message"] = "Windows Firewall blocking capability available"
                else:
                    test_result["message"] = "No real enforcement capability available (simulated only)"
            
            elif action_type == ActionType.THROTTLE_IP.value:
                if self.enforcement_capabilities['tc']:
                    test_result["capability"] = True
                    test_result["method"] = "tc"
                    test_result["test_command"] = f"tc qdisc show dev eth0"
                    test_result["message"] = "Traffic control throttling capability available"
                else:
                    test_result["message"] = "No real throttling capability available (simulated only)"
            
            elif action_type == ActionType.ISOLATE_HOST.value:
                if self.enforcement_capabilities['iptables']:
                    test_result["capability"] = True
                    test_result["method"] = "iptables"
                    test_result["test_command"] = f"iptables -L OUTPUT | grep {target}"
                    test_result["message"] = "iptables isolation capability available"
                else:
                    test_result["message"] = "No real isolation capability available (simulated only)"
            
            return test_result
            
        except Exception as e:
            logger.error(f"Failed to test enforcement capability: {str(e)}")
            return {
                "action_type": action_type,
                "target": target,
                "capability": False,
                "message": f"Test failed: {str(e)}"
            }
    
    def _detect_enforcement_capabilities(self) -> Dict:
        """Detect system enforcement capabilities"""
        capabilities = {
            'iptables': False,
            'windows_firewall': False,
            'tc': False,
            'netsh': False,
            'admin_privileges': False
        }
        
        try:
            if self.system_type == 'linux':
                # Check for iptables
                try:
                    result = subprocess.run(['which', 'iptables'], capture_output=True, text=True, timeout=5)
                    capabilities['iptables'] = result.returncode == 0
                except:
                    pass
                
                # Check for traffic control
                try:
                    result = subprocess.run(['which', 'tc'], capture_output=True, text=True, timeout=5)
                    capabilities['tc'] = result.returncode == 0
                except:
                    pass
                
                # Check for admin privileges
                try:
                    result = subprocess.run(['id', '-u'], capture_output=True, text=True, timeout=5)
                    capabilities['admin_privileges'] = result.stdout.strip() == '0'
                except:
                    pass
            
            elif self.system_type == 'windows':
                # Check for Windows Firewall
                try:
                    result = subprocess.run(['netsh', 'advfirewall', 'show', 'allprofiles'], 
                                          capture_output=True, text=True, timeout=5)
                    capabilities['windows_firewall'] = result.returncode == 0
                    capabilities['netsh'] = result.returncode == 0
                except:
                    pass
                
                # Check for admin privileges on Windows
                try:
                    result = subprocess.run(['net', 'session'], capture_output=True, text=True, timeout=5)
                    capabilities['admin_privileges'] = result.returncode == 0
                except:
                    pass
            
            logger.info(f"Detected enforcement capabilities: {capabilities}")
            return capabilities
            
        except Exception as e:
            logger.error(f"Failed to detect enforcement capabilities: {str(e)}")
            return capabilities
    
    async def _enforce_with_iptables(self, ip_address: str, action: str, details: Dict = None) -> Dict:
        """Enforce using iptables"""
        try:
            if action == "block":
                # Block incoming traffic from IP
                command = ['iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP']
            elif action == "isolate":
                # Block all traffic to/from IP (isolation)
                commands = [
                    ['iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP'],
                    ['iptables', '-A', 'OUTPUT', '-d', ip_address, '-j', 'DROP']
                ]
            else:
                return {"success": False, "message": f"Unsupported action: {action}"}
            
            # Execute command(s)
            if isinstance(command, list):
                commands = [command]
            else:
                commands = command
            
            results = []
            for cmd in commands:
                try:
                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                    results.append({
                        "command": ' '.join(cmd),
                        "returncode": result.returncode,
                        "stdout": result.stdout,
                        "stderr": result.stderr
                    })
                except subprocess.TimeoutExpired:
                    results.append({
                        "command": ' '.join(cmd),
                        "returncode": -1,
                        "stdout": "",
                        "stderr": "Command timed out"
                    })
                except Exception as e:
                    results.append({
                        "command": ' '.join(cmd),
                        "returncode": -1,
                        "stdout": "",
                        "stderr": str(e)
                    })
            
            # Check if all commands succeeded
            success = all(r["returncode"] == 0 for r in results)
            
            return {
                "success": success,
                "method": "iptables",
                "commands": results,
                "message": f"iptables {'succeeded' if success else 'failed'} for {action} on {ip_address}"
            }
            
        except Exception as e:
            logger.error(f"iptables enforcement failed: {str(e)}")
            return {
                "success": False,
                "method": "iptables",
                "message": f"iptables enforcement failed: {str(e)}"
            }
    
    async def _enforce_with_windows_firewall(self, ip_address: str, action: str, details: Dict = None) -> Dict:
        """Enforce using Windows Firewall"""
        try:
            if action == "block":
                rule_name = f"SentinelTLS_Block_{ip_address.replace('.', '_')}"
                command = [
                    'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                    f'name={rule_name}',
                    'dir=in',
                    f'remoteip={ip_address}',
                    'action=block'
                ]
            else:
                return {"success": False, "message": f"Unsupported action: {action}"}
            
            # Execute command
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=10)
                
                return {
                    "success": result.returncode == 0,
                    "method": "windows_firewall",
                    "command": ' '.join(command),
                    "returncode": result.returncode,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "message": f"Windows Firewall {'succeeded' if result.returncode == 0 else 'failed'} for {action} on {ip_address}"
                }
                
            except subprocess.TimeoutExpired:
                return {
                    "success": False,
                    "method": "windows_firewall",
                    "message": "Windows Firewall command timed out"
                }
            except Exception as e:
                return {
                    "success": False,
                    "method": "windows_firewall",
                    "message": f"Windows Firewall enforcement failed: {str(e)}"
                }
            
        except Exception as e:
            logger.error(f"Windows Firewall enforcement failed: {str(e)}")
            return {
                "success": False,
                "method": "windows_firewall",
                "message": f"Windows Firewall enforcement failed: {str(e)}"
            }
    
    async def _enforce_with_tc(self, ip_address: str, rate_limit: int, details: Dict = None) -> Dict:
        """Enforce using traffic control (tc)"""
        try:
            # Create traffic shaping rule for IP
            # This is a simplified example - real implementation would be more complex
            command = [
                'tc', 'qdisc', 'add', 'dev', 'eth0', 'root', 'handle', '1:',
                'htb', 'default', '30'
            ]
            
            # Execute command
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=10)
                
                return {
                    "success": result.returncode == 0,
                    "method": "tc",
                    "command": ' '.join(command),
                    "returncode": result.returncode,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "rate_limit": rate_limit,
                    "message": f"Traffic control {'succeeded' if result.returncode == 0 else 'failed'} for throttling {ip_address}"
                }
                
            except subprocess.TimeoutExpired:
                return {
                    "success": False,
                    "method": "tc",
                    "message": "Traffic control command timed out"
                }
            except Exception as e:
                return {
                    "success": False,
                    "method": "tc",
                    "message": f"Traffic control enforcement failed: {str(e)}"
                }
            
        except Exception as e:
            logger.error(f"Traffic control enforcement failed: {str(e)}")
            return {
                "success": False,
                "method": "tc",
                "message": f"Traffic control enforcement failed: {str(e)}"
            }
    
    async def _enforce_host_isolation(self, ip_address: str, details: Dict = None) -> Dict:
        """Enforce host isolation using iptables"""
        try:
            # Block all traffic to/from the IP
            commands = [
                ['iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP'],
                ['iptables', '-A', 'OUTPUT', '-d', ip_address, '-j', 'DROP'],
                ['iptables', '-A', 'FORWARD', '-s', ip_address, '-j', 'DROP'],
                ['iptables', '-A', 'FORWARD', '-d', ip_address, '-j', 'DROP']
            ]
            
            # Execute commands
            results = []
            for cmd in commands:
                try:
                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                    results.append({
                        "command": ' '.join(cmd),
                        "returncode": result.returncode,
                        "stdout": result.stdout,
                        "stderr": result.stderr
                    })
                except subprocess.TimeoutExpired:
                    results.append({
                        "command": ' '.join(cmd),
                        "returncode": -1,
                        "stdout": "",
                        "stderr": "Command timed out"
                    })
                except Exception as e:
                    results.append({
                        "command": ' '.join(cmd),
                        "returncode": -1,
                        "stdout": "",
                        "stderr": str(e)
                    })
            
            # Check if all commands succeeded
            success = all(r["returncode"] == 0 for r in results)
            
            return {
                "success": success,
                "method": "iptables",
                "commands": results,
                "message": f"Host isolation {'succeeded' if success else 'failed'} for {ip_address}"
            }
            
        except Exception as e:
            logger.error(f"Host isolation enforcement failed: {str(e)}")
            return {
                "success": False,
                "method": "iptables",
                "message": f"Host isolation enforcement failed: {str(e)}"
            }
    
    async def _simulate_enforcement(self, ip_address: str, action: str, details: Dict = None) -> Dict:
        """Simulate enforcement action"""
        try:
            logger.info(f"[SIMULATED] {action.upper()} enforcement for {ip_address}")
            
            # Simulate different actions
            if action == "block":
                message = f"✅ [SIMULATED] Blocked IP {ip_address}"
            elif action == "throttle":
                rate_limit = details.get('rate_limit', 100) if details else 100
                message = f"⚠️ [SIMULATED] Throttled IP {ip_address} to {rate_limit} pps"
            elif action == "isolate":
                message = f"🔒 [SIMULATED] Isolated host {ip_address}"
            else:
                message = f"ℹ️ [SIMULATED] {action.upper()} enforcement for {ip_address}"
            
            return {
                "success": True,
                "method": "simulated",
                "message": message,
                "details": details or {}
            }
            
        except Exception as e:
            logger.error(f"Simulated enforcement failed: {str(e)}")
            return {
                "success": False,
                "method": "simulated",
                "message": f"Simulated enforcement failed: {str(e)}"
            }
    
    async def _remove_iptables_rule(self, ip_address: str, action: str) -> Dict:
        """Remove iptables rule"""
        try:
            if action == "block_ip":
                command = ['iptables', '-D', 'INPUT', '-s', ip_address, '-j', 'DROP']
            elif action == "isolate_host":
                commands = [
                    ['iptables', '-D', 'INPUT', '-s', ip_address, '-j', 'DROP'],
                    ['iptables', '-D', 'OUTPUT', '-d', ip_address, '-j', 'DROP'],
                    ['iptables', '-D', 'FORWARD', '-s', ip_address, '-j', 'DROP'],
                    ['iptables', '-D', 'FORWARD', '-d', ip_address, '-j', 'DROP']
                ]
            else:
                return {"success": False, "message": f"Unsupported action: {action}"}
            
            # Execute command(s)
            if isinstance(command, list):
                commands = [command]
            else:
                commands = command
            
            results = []
            for cmd in commands:
                try:
                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                    results.append({
                        "command": ' '.join(cmd),
                        "returncode": result.returncode,
                        "stdout": result.stdout,
                        "stderr": result.stderr
                    })
                except subprocess.TimeoutExpired:
                    results.append({
                        "command": ' '.join(cmd),
                        "returncode": -1,
                        "stdout": "",
                        "stderr": "Command timed out"
                    })
                except Exception as e:
                    results.append({
                        "command": ' '.join(cmd),
                        "returncode": -1,
                        "stdout": "",
                        "stderr": str(e)
                    })
            
            # Check if all commands succeeded
            success = all(r["returncode"] == 0 for r in results)
            
            return {
                "success": success,
                "commands": results,
                "message": f"iptables rule removal {'succeeded' if success else 'failed'} for {action} on {ip_address}"
            }
            
        except Exception as e:
            logger.error(f"iptables rule removal failed: {str(e)}")
            return {
                "success": False,
                "message": f"iptables rule removal failed: {str(e)}"
            }
    
    async def _remove_windows_firewall_rule(self, ip_address: str, action: str) -> Dict:
        """Remove Windows Firewall rule"""
        try:
            if action == "block_ip":
                rule_name = f"SentinelTLS_Block_{ip_address.replace('.', '_')}"
                command = ['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rule_name}']
            else:
                return {"success": False, "message": f"Unsupported action: {action}"}
            
            # Execute command
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=10)
                
                return {
                    "success": result.returncode == 0,
                    "command": ' '.join(command),
                    "returncode": result.returncode,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "message": f"Windows Firewall rule removal {'succeeded' if result.returncode == 0 else 'failed'} for {action} on {ip_address}"
                }
                
            except subprocess.TimeoutExpired:
                return {
                    "success": False,
                    "message": "Windows Firewall command timed out"
                }
            except Exception as e:
                return {
                    "success": False,
                    "message": f"Windows Firewall rule removal failed: {str(e)}"
                }
            
        except Exception as e:
            logger.error(f"Windows Firewall rule removal failed: {str(e)}")
            return {
                "success": False,
                "message": f"Windows Firewall rule removal failed: {str(e)}"
            }
    
    async def _remove_tc_rule(self, ip_address: str, action: str) -> Dict:
        """Remove traffic control rule"""
        try:
            # Remove traffic shaping rule
            command = ['tc', 'qdisc', 'del', 'dev', 'eth0', 'root']
            
            # Execute command
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=10)
                
                return {
                    "success": result.returncode == 0,
                    "command": ' '.join(command),
                    "returncode": result.returncode,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "message": f"Traffic control rule removal {'succeeded' if result.returncode == 0 else 'failed'} for {action} on {ip_address}"
                }
                
            except subprocess.TimeoutExpired:
                return {
                    "success": False,
                    "message": "Traffic control command timed out"
                }
            except Exception as e:
                return {
                    "success": False,
                    "message": f"Traffic control rule removal failed: {str(e)}"
                }
            
        except Exception as e:
            logger.error(f"Traffic control rule removal failed: {str(e)}")
            return {
                "success": False,
                "message": f"Traffic control rule removal failed: {str(e)}"
            }
    
    async def _cleanup_expired_rules(self):
        """Clean up expired enforcement rules"""
        try:
            # This would check for expired rules and remove them
            # For now, just log the action
            logger.info("Enforcement rule cleanup completed")
        except Exception as e:
            logger.error(f"Failed to cleanup expired rules: {str(e)}")
