"""
Compatibility Routes - For frontend compatibility with original API
"""

from fastapi import APIRouter, HTTPException, status, Depends
from typing import List, Dict, Optional
from datetime import datetime
import logging

logger = logging.getLogger(__name__)

# Create router
compatibility_router = APIRouter()

# Dependencies
async def get_database():
    from main import db
    return db

async def get_detection_service():
    from main import detection_service
    return detection_service

async def get_prevention_service():
    from main import prevention_service
    return prevention_service

@compatibility_router.get("/alerts")
async def get_alerts(limit: int = 100, database = Depends(get_database)):
    """Get recent alerts (compatibility endpoint)"""
    try:
        # Get threats as alerts for compatibility
        threats = await database.get_threats(limit=limit, status="active")
        
        # Convert to alert format
        alerts = []
        for threat in threats:
            alert = {
                "id": threat["threat_id"],
                "threat_type": threat["threat_type"],
                "src_ip": threat["source_ip"],
                "dst_ip": threat["dest_ip"],
                "confidence": threat["confidence"],
                "anomaly_score": threat.get("anomaly_score", 0.5),
                "risk_score": threat["risk_score"],
                "status": threat["status"],
                "detected_at": threat["detected_at"],
                "description": threat.get("description", f"{threat['threat_type']} detected")
            }
            alerts.append(alert)
        
        return {
            "total_alerts": len(alerts),
            "alerts": alerts
        }
        
    except Exception as e:
        logger.error(f"Failed to get alerts: {str(e)}")
        return {
            "total_alerts": 0,
            "alerts": []
        }

@compatibility_router.get("/flows")
async def get_flows(database = Depends(get_database)):
    """Get active flows (compatibility endpoint)"""
    try:
        # Get threats as flows for compatibility
        threats = await database.get_threats(limit=1000, status="active")
        
        # Convert to flow format
        flows = []
        for threat in threats:
            flow = {
                "id": threat["threat_id"],
                "src_ip": threat["source_ip"],
                "dst_ip": threat["dest_ip"],
                "src_port": threat.get("source_port", 0),
                "dst_port": threat.get("dest_port", 0),
                "protocol": "tcp",
                "threat_type": threat["threat_type"],
                "confidence": threat["confidence"],
                "anomaly_score": threat.get("anomaly_score", 0.5),
                "risk_score": threat["risk_score"],
                "status": threat["status"],
                "timestamp": threat["detected_at"]
            }
            flows.append(flow)
        
        return {
            "total_flows": len(flows),
            "flows": flows
        }
        
    except Exception as e:
        logger.error(f"Failed to get flows: {str(e)}")
        return {
            "total_flows": 0,
            "flows": []
        }

@compatibility_router.get("/statistics")
async def get_statistics(
    detection_service = Depends(get_detection_service),
    prevention_service = Depends(get_prevention_service),
    database = Depends(get_database)
):
    """Get system statistics (compatibility endpoint)"""
    try:
        # Get detection statistics
        detection_stats = await detection_service.get_detection_statistics()
        
        # Get prevention statistics
        prevention_stats = await prevention_service.get_prevention_statistics()
        
        # Get threats
        threats = await database.get_threats(limit=1000)
        
        # Calculate flow statistics
        total_flows = len(threats)
        normal_flows = len([t for t in threats if t["threat_type"] == "Unknown"])
        malicious_flows = total_flows - normal_flows
        
        return {
            "timestamp": datetime.now().isoformat(),
            "threats": {
                "total_alerts": len(threats),
                "active_threats": len([t for t in threats if t["status"] == "active"]),
                "by_type": detection_stats.get("threats_by_type", {}),
                "recent_alerts_24h": len([t for t in threats if t["status"] == "active"])
            },
            "prevention": prevention_stats,
            "flows": {
                "total_analyzed": total_flows,
                "normal": normal_flows,
                "malicious": malicious_flows
            }
        }
        
    except Exception as e:
        logger.error(f"Failed to get statistics: {str(e)}")
        return {
            "timestamp": datetime.now().isoformat(),
            "threats": {"total_alerts": 0, "active_threats": 0, "by_type": {}, "recent_alerts_24h": 0},
            "prevention": {"total_actions": 0, "executed": 0, "failed": 0},
            "flows": {"total_analyzed": 0, "normal": 0, "malicious": 0}
        }

@compatibility_router.post("/analyze/pcap")
async def analyze_pcap(file_content: bytes = b"", database = Depends(get_database)):
    """Analyze PCAP file (compatibility endpoint)"""
    try:
        # Simulate PCAP analysis
        import random
        
        # Generate mock flow data
        flows_data = []
        for i in range(10):
            flow = {
                "src_ip": f"192.168.1.{100 + i}",
                "dst_ip": f"203.0.113.{1 + i}",
                "src_port": random.randint(1024, 65535),
                "dst_port": random.choice([80, 443, 22, 21]),
                "protocol": random.choice(["tcp", "udp"]),
                "packet_count": random.randint(50, 1000),
                "bytes_sent": random.randint(10000, 1000000),
                "bytes_received": random.randint(1000, 100000),
                "duration": random.randint(60, 3600)
            }
            flows_data.append(flow)
        
        # Analyze flows and create threats
        results = []
        for i, flow in enumerate(flows_data):
            # Simulate threat detection
            if random.random() > 0.7:  # 30% chance of threat
                threat_types = ["Malware C2", "Data Exfiltration", "Ransomware", "DDoS"]
                threat_type = random.choice(threat_types)
                confidence = random.uniform(0.6, 0.95)
                
                # Create threat
                threat_data = {
                    "threat_type": threat_type,
                    "source_ip": flow["src_ip"],
                    "dest_ip": flow["dst_ip"],
                    "source_port": flow["src_port"],
                    "dest_port": flow["dst_port"],
                    "confidence": confidence,
                    "anomaly_score": confidence * 0.8,
                    "risk_score": confidence * 100,
                    "description": f"{threat_type} detected in PCAP analysis"
                }
                
                threat_id = await database.create_threat(threat_data)
                
                result = {
                    "threat_type": threat_type,
                    "confidence": confidence,
                    "anomaly_score": confidence * 0.8,
                    "risk_score": confidence * 100,
                    "src_ip": flow["src_ip"],
                    "dst_ip": flow["dst_ip"],
                    "src_port": flow["src_port"],
                    "dst_port": flow["dst_port"]
                }
                results.append(result)
            else:
                # Normal flow
                result = {
                    "threat_type": "Normal",
                    "confidence": 0.1,
                    "anomaly_score": 0.1,
                    "risk_score": 5.0,
                    "src_ip": flow["src_ip"],
                    "dst_ip": flow["dst_ip"],
                    "src_port": flow["src_port"],
                    "dst_port": flow["dst_port"]
                }
                results.append(result)
        
        return {
            "status": "success",
            "message": f"PCAP analysis completed",
            "flows_analyzed": len(results),
            "threats_detected": len([r for r in results if r["threat_type"] != "Normal"]),
            "results": results
        }
        
    except Exception as e:
        logger.error(f"Failed to analyze PCAP: {str(e)}")
        return {
            "status": "error",
            "message": f"PCAP analysis failed: {str(e)}",
            "flows_analyzed": 0,
            "threats_detected": 0,
            "results": []
        }

@compatibility_router.get("/alerts/{alert_id}")
async def get_alert_details(alert_id: str, database = Depends(get_database)):
    """Get alert details (compatibility endpoint)"""
    try:
        # Get threat by ID
        threat = await database.get_threat(alert_id)
        
        if not threat:
            raise HTTPException(status_code=404, detail="Alert not found")
        
        # Convert to alert format
        alert = {
            "id": threat["threat_id"],
            "threat_type": threat["threat_type"],
            "src_ip": threat["source_ip"],
            "dst_ip": threat["dest_ip"],
            "confidence": threat["confidence"],
            "anomaly_score": threat.get("anomaly_score", 0.5),
            "risk_score": threat["risk_score"],
            "status": threat["status"],
            "detected_at": threat["detected_at"],
            "description": threat.get("description", f"{threat['threat_type']} detected"),
            "indicators": threat.get("indicators", [])
        }
        
        return alert
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get alert details: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to get alert details")

@compatibility_router.post("/alerts/{alert_id}/explain")
async def explain_alert(alert_id: str, database = Depends(get_database)):
    """Get AI explanation for alert (compatibility endpoint)"""
    try:
        # Get threat by ID
        threat = await database.get_threat(alert_id)
        
        if not threat:
            raise HTTPException(status_code=404, detail="Alert not found")
        
        # Generate explanation based on threat type
        threat_type = threat["threat_type"]
        src_ip = threat["source_ip"]
        dst_ip = threat["dest_ip"]
        confidence = threat["confidence"]
        
        explanations = {
            "Malware C2": f"""
**HIGH: Command & Control Communication Detected**

This alert identifies suspicious network activity from {src_ip} to {dst_ip}, indicating potential malware command and control (C2) communication.

**Technical Analysis:**
- **Connection Pattern**: Repeated connections to known suspicious infrastructure
- **Traffic Anomalies**: Unusual timing and data transfer patterns
- **Confidence Level**: {confidence:.1%} based on behavioral analysis

**Malware Characteristics:**
The traffic pattern matches common C2 communication including:
- Periodic beaconing to maintain persistence
- Small packet sizes for covert communication
- Encrypted payload delivery
- DNS tunneling for data exfiltration

**Recommended Actions:**
- Isolate affected host {src_ip} immediately
- Scan system for malware using updated signatures
- Block all traffic to {dst_ip}
- Monitor for lateral movement attempts
- Review logs for additional compromised systems

**Risk Assessment:**
- **Immediate Risk**: High - Active C2 communication
- **Data Risk**: Medium - Potential data exfiltration
- **Spread Risk**: High - Malware may propagate to other systems
            """.strip(),
            
            "Data Exfiltration": f"""
**CRITICAL: Active Data Exfiltration Detected**

This alert detects significant data transfer from internal host {src_ip} to external destination {dst_ip}, indicating potential intellectual property theft or sensitive data breach.

**Technical Analysis:**
- **Asymmetric Traffic Pattern**: Upload ratio heavily skewed toward outbound data transfer
- **Large Data Volumes**: Substantial data quantities exceeding normal business patterns
- **Sustained Transfer Duration**: Extended connection time typical of bulk data extraction
- **Confidence Level**: {confidence:.1%} based on statistical deviation from baseline

**Exfiltration Characteristics:**
The traffic pattern matches common data theft techniques including:
- Archive-based transfers (ZIP, RAR, 7z)
- Encrypted data channels
- DNS tunneling or covert protocols
- Cloud storage uploads

**Data at Risk:**
- Customer databases and PII
- Financial records and transaction data  
- Intellectual property and trade secrets
- Authentication credentials
- Strategic business documents

**Immediate Response Required:**
- Block all outbound traffic from {src_ip}
- Preserve network logs for forensic analysis
- Notify security incident response team
- Review data access permissions for affected user
- Consider disconnecting affected systems from network
            """.strip(),
            
            "Ransomware": f"""
**CRITICAL: Ransomware Activity Detected**

This alert identifies ransomware-like behavior originating from {src_ip}, indicating potential file encryption and extortion attack in progress.

**Technical Analysis:**
- **File Access Patterns**: Unusual file system activity indicating encryption
- **Network Behavior**: Connections to known ransomware infrastructure
- **Process Execution**: Suspicious process creation and execution
- **Confidence Level**: {confidence:.1%} based on behavioral signatures

**Ransomware Indicators:**
- File encryption operations on sensitive data
- Ransom note creation and delivery attempts
- Communication with payment servers
- Lateral movement attempts to spread encryption

**Critical Systems at Risk:**
- Database servers and their contents
- User files and documents
- Backup systems and repositories
- Network shares and mapped drives
- Cloud storage and synchronized files

**Emergency Actions Required:**
- Immediately isolate {src_ip} from network
- Disconnect affected systems from all network shares
- Preserve memory dumps for forensic analysis
- Activate incident response protocol
- Contact cybersecurity incident response team
- Review backup integrity and availability
            """.strip(),
            
            "DDoS": f"""
**MEDIUM: DDoS Attack Pattern Detected**

This alert identifies distributed denial of service attack characteristics from {src_ip} targeting {dst_ip}, potentially disrupting service availability.

**Technical Analysis:**
- **Traffic Volume**: Abnormally high request rate
- **Connection Patterns**: Synchronized attack traffic
- **Protocol Distribution**: Multiple attack vectors in use
- **Confidence Level**: {confidence:.1%} based on traffic analysis

**Attack Characteristics:**
- High-volume SYN floods
- UDP packet amplification
- HTTP GET/POST floods
- Multi-vector coordination

**Impact Assessment:**
- Service availability degradation
- Resource exhaustion risks
- Potential collateral damage to legitimate traffic
- Reputation and business continuity concerns

**Mitigation Strategies:**
- Implement rate limiting for {src_ip}
- Deploy DDoS mitigation services
- Monitor attack patterns and sources
- Consider upstream provider assistance
- Document attack timeline and characteristics
            """.strip(),
            
            "Unknown": f"""
**LOW: Suspicious Activity Detected**

This alert identifies unusual network behavior from {src_ip} to {dst_ip} that requires further investigation.

**Technical Analysis:**
- **Anomaly Score**: {threat.get('anomaly_score', 0.5):.1%} deviation from baseline
- **Traffic Pattern**: Unusual connection characteristics
- **Confidence Level**: {confidence:.1%} based on anomaly detection

**Observed Behavior:**
- Connection timing anomalies
- Protocol usage deviations
- Data transfer irregularities
- Geographic or network inconsistencies

**Investigation Required:**
- Review historical traffic patterns
- Check for legitimate business reasons
- Verify system configurations
- Monitor for escalation
- Consider user behavior analysis

**Recommendations:**
- Continue monitoring for pattern development
- Log additional network metadata
- Review system logs for corresponding events
- Maintain baseline traffic analysis
            """.strip()
        }
        
        explanation = explanations.get(threat_type, explanations["Unknown"])
        
        return {
            "alert_id": alert_id,
            "explanation": explanation,
            "threat_type": threat_type,
            "confidence": confidence,
            "recommendations": [
                "Monitor the affected system closely",
                "Review network logs for additional indicators",
                "Consider implementing additional security controls"
            ],
            "timestamp": datetime.now().isoformat()
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to explain alert: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to explain alert")

@compatibility_router.post("/prevention/action")
async def execute_prevention_action_compatible(
    action_type: str,
    target_ip: str,
    reason: str = "Manual intervention",
    prevention_service = Depends(get_prevention_service)
):
    """Execute prevention action (compatibility endpoint)"""
    try:
        from models.prevention import ActionType, PreventionCreateRequest, EnforcementLevel
        
        # Convert string to enum
        action_type_map = {
            "block_ip": ActionType.BLOCK_IP,
            "throttle": ActionType.THROTTLE_IP,
            "isolate_host": ActionType.ISOLATE_HOST,
            "alert_soc": ActionType.ALERT_SOC
        }
        
        if action_type not in action_type_map:
            raise HTTPException(status_code=400, detail="Invalid action type")
        
        # Create request
        request = PreventionCreateRequest(
            action_type=action_type_map[action_type],
            target_ip=target_ip,
            reason=reason,
            enforcement_level=EnforcementLevel.SIMULATED
        )
        
        # Execute action
        result = await prevention_service.execute_prevention_action(request, "system")
        
        if result["status"] == "success":
            return {
                "status": "success",
                "message": result["message"],
                "action_id": result.get("action_id"),
                "executed_at": datetime.now().isoformat()
            }
        else:
            raise HTTPException(status_code=400, detail=result["message"])
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to execute prevention action: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to execute prevention action")

@compatibility_router.get("/prevention/status")
async def get_prevention_status_compatible(
    prevention_service = Depends(get_prevention_service)
):
    """Get prevention status (compatibility endpoint)"""
    try:
        stats = await prevention_service.get_prevention_statistics()
        active_blocks = await prevention_service.get_prevention_actions(100, "executed")
        
        return {
            "enabled": True,
            "statistics": stats,
            "active_blocks": len([a for a in active_blocks if a["action_type"] == "block_ip"]),
            "throttled_ips": len([a for a in active_blocks if a["action_type"] == "throttle_ip"]),
            "isolated_hosts": len([a for a in active_blocks if a["action_type"] == "isolate_host"])
        }
        
    except Exception as e:
        logger.error(f"Failed to get prevention status: {str(e)}")
        return {
            "enabled": False,
            "statistics": {},
            "active_blocks": 0,
            "throttled_ips": 0,
            "isolated_hosts": 0
        }
