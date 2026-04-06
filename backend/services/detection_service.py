"""
Detection Service - Production-grade threat detection service
"""

import logging
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta
import json
import hashlib

from database import Database
from models.threat import (
    Threat, ThreatCreateRequest, ThreatUpdateRequest, ThreatType, 
    ThreatStatus, ThreatSeverity, calculate_risk_score, determine_severity
)
from models.prevention import ActionType
from models.ip_reputation import ThreatCategory, categorize_threat

logger = logging.getLogger(__name__)

class DetectionService:
    """Production-grade threat detection service"""
    
    def __init__(self, db: Database):
        self.db = db
        self.detection_rules = self._load_detection_rules()
        self.ml_models = self._load_ml_models()
        
    async def initialize(self):
        """Initialize detection service"""
        logger.info("Initializing detection service...")
        await self._load_baseline_data()
        logger.info("✅ Detection service initialized")
        
    async def health_check(self) -> Dict:
        """Service health check"""
        return {
            "healthy": True,
            "message": "Detection service operational",
            "rules_loaded": len(self.detection_rules),
            "models_loaded": len(self.ml_models)
        }
    
    async def detect_threat(self, flow_data: Dict) -> Optional[Threat]:
        """Detect threats from flow data"""
        try:
            # Extract features
            features = self._extract_features(flow_data)
            
            # Apply detection rules
            rule_matches = self._apply_detection_rules(features)
            
            # Apply ML models
            ml_results = self._apply_ml_models(features)
            
            # Combine results
            combined_score = self._combine_detection_results(rule_matches, ml_results)
            
            # Determine if threat
            if combined_score['confidence'] >= 0.5:  # Detection threshold
                threat_data = self._create_threat_from_detection(
                    flow_data, combined_score, rule_matches, ml_results
                )
                
                # Store threat
                threat_id = await self.db.create_threat(threat_data)
                
                # Update IP reputation
                await self._update_ip_reputation(
                    flow_data['source_ip'], 
                    combined_score['confidence'],
                    threat_data['threat_type']
                )
                
                # Record metrics
                await self.db.record_metric("threat_detected", combined_score['confidence'], {
                    "threat_type": threat_data['threat_type'],
                    "source_ip": flow_data['source_ip']
                })
                
                # Get complete threat data
                threat = await self.db.get_threat(threat_id)
                return threat
                
            return None
            
        except Exception as e:
            logger.error(f"Threat detection failed: {str(e)}")
            return None
    
    async def analyze_threat(self, threat_id: str) -> Optional[Dict]:
        """Perform detailed threat analysis"""
        try:
            threat = await self.db.get_threat(threat_id)
            if not threat:
                return None
            
            # Get historical context
            ip_reputation = await self.db.get_ip_reputation(threat['source_ip'])
            related_threats = await self.db.get_threats(limit=10, status="active")
            related_threats = [t for t in related_threats if t['source_ip'] == threat['source_ip']]
            
            # Behavioral analysis
            behavior_analysis = self._analyze_behavior(threat, related_threats)
            
            # Risk assessment
            risk_assessment = self._assess_risk(threat, ip_reputation, behavior_analysis)
            
            # Mitigation recommendations
            recommendations = self._generate_mitigation_recommendations(threat, risk_assessment)
            
            return {
                "threat": threat,
                "ip_reputation": ip_reputation,
                "related_threats": related_threats,
                "behavior_analysis": behavior_analysis,
                "risk_assessment": risk_assessment,
                "recommendations": recommendations
            }
            
        except Exception as e:
            logger.error(f"Threat analysis failed: {str(e)}")
            return None
    
    async def get_threats(self, limit: int = 100, status: str = None, severity: str = None) -> List[Threat]:
        """Get threats with filtering"""
        try:
            threats = await self.db.get_threats(limit, status)
            
            # Apply additional filtering
            if severity:
                threats = [t for t in threats if t['severity'] == severity]
            
            return threats
            
        except Exception as e:
            logger.error(f"Failed to get threats: {str(e)}")
            return []
    
    async def update_threat(self, threat_id: str, update_data: ThreatUpdateRequest) -> bool:
        """Update threat status"""
        try:
            updates = {}
            
            if update_data.status:
                updates['status'] = update_data.status.value
                if update_data.status == ThreatStatus.RESOLVED:
                    updates['resolved_at'] = datetime.now().isoformat()
            
            if update_data.severity:
                updates['severity'] = update_data.severity.value
            
            if update_data.description:
                updates['description'] = update_data.description
            
            if update_data.resolved_at:
                updates['resolved_at'] = update_data.resolved_at.isoformat()
            
            # Update in database
            success = await self.db.update_prevention_action(threat_id, updates)
            
            if success:
                await self.db.record_metric("threat_updated", 1.0, {
                    "threat_id": threat_id,
                    "updates": list(updates.keys())
                })
            
            return success
            
        except Exception as e:
            logger.error(f"Failed to update threat: {str(e)}")
            return False
    
    async def get_detection_statistics(self) -> Dict:
        """Get detection statistics"""
        try:
            # Get recent metrics
            threat_metrics = await self.db.get_metrics("threat_detected", 24)
            
            # Get threats by type
            all_threats = await self.db.get_threats(limit=1000)
            threats_by_type = {}
            threats_by_severity = {}
            
            for threat in all_threats:
                threat_type = threat['threat_type']
                severity = threat['severity']
                
                threats_by_type[threat_type] = threats_by_type.get(threat_type, 0) + 1
                threats_by_severity[severity] = threats_by_severity.get(severity, 0) + 1
            
            # Calculate rates
            total_threats = len(all_threats)
            active_threats = len([t for t in all_threats if t['status'] == 'active'])
            
            return {
                "total_threats": total_threats,
                "active_threats": active_threats,
                "detection_rate": len(threat_metrics) / 24.0 if threat_metrics else 0.0,
                "threats_by_type": threats_by_type,
                "threats_by_severity": threats_by_severity,
                "recent_detections": threat_metrics
            }
            
        except Exception as e:
            logger.error(f"Failed to get detection statistics: {str(e)}")
            return {}
    
    def _extract_features(self, flow_data: Dict) -> Dict:
        """Extract features from flow data"""
        return {
            "source_ip": flow_data.get('src_ip', ''),
            "dest_ip": flow_data.get('dst_ip', ''),
            "source_port": flow_data.get('src_port', 0),
            "dest_port": flow_data.get('dst_port', 0),
            "protocol": flow_data.get('protocol', 'unknown'),
            "packet_count": flow_data.get('packet_count', 0),
            "bytes_sent": flow_data.get('bytes_sent', 0),
            "bytes_received": flow_data.get('bytes_received', 0),
            "duration": flow_data.get('duration', 0),
            "avg_packet_size": flow_data.get('avg_packet_size', 0),
            "timing_variance": flow_data.get('timing_variance', 0)
        }
    
    def _apply_detection_rules(self, features: Dict) -> List[Dict]:
        """Apply detection rules"""
        matches = []
        
        for rule in self.detection_rules:
            if self._evaluate_rule(rule, features):
                matches.append({
                    "rule_id": rule["id"],
                    "rule_name": rule["name"],
                    "confidence": rule["confidence"],
                    "severity": rule["severity"]
                })
        
        return matches
    
    def _apply_ml_models(self, features: Dict) -> Dict:
        """Apply ML models for detection"""
        # Simplified ML simulation - in production, use real models
        results = {}
        
        for model_name, model in self.ml_models.items():
            # Simulate ML prediction
            score = self._simulate_ml_prediction(features, model_name)
            results[model_name] = {
                "score": score,
                "confidence": min(abs(score), 1.0),
                "prediction": "threat" if score > 0.5 else "normal"
            }
        
        return results
    
    def _combine_detection_results(self, rule_matches: List[Dict], ml_results: Dict) -> Dict:
        """Combine detection results"""
        # Rule-based confidence
        rule_confidence = max([r["confidence"] for r in rule_matches], default=0)
        
        # ML confidence
        ml_confidence = max([r["confidence"] for r in ml_results.values()], default=0)
        
        # Combined confidence (weighted)
        combined_confidence = (rule_confidence * 0.6 + ml_confidence * 0.4)
        
        # Determine threat type
        threat_type = self._determine_threat_type(rule_matches, ml_results)
        
        return {
            "confidence": combined_confidence,
            "threat_type": threat_type,
            "rule_matches": rule_matches,
            "ml_results": ml_results
        }
    
    def _create_threat_from_detection(self, flow_data: Dict, detection_result: Dict, 
                                    rule_matches: List[Dict], ml_results: Dict) -> Dict:
        """Create threat from detection results"""
        threat_type = detection_result['threat_type']
        confidence = detection_result['confidence']
        
        # Calculate anomaly score (simplified)
        anomaly_score = confidence * 0.8
        
        # Calculate risk score
        risk_score = calculate_risk_score(confidence, anomaly_score, threat_type)
        
        # Determine severity
        severity = determine_severity(risk_score)
        
        # Create indicators
        indicators = []
        for match in rule_matches:
            indicators.append({
                "type": "rule_match",
                "value": match["rule_id"],
                "confidence": match["confidence"],
                "description": f"Rule {match['rule_name']} triggered"
            })
        
        return {
            "threat_type": threat_type,
            "source_ip": flow_data['src_ip'],
            "dest_ip": flow_data['dst_ip'],
            "source_port": flow_data.get('src_port'),
            "dest_port": flow_data.get('dst_port'),
            "confidence": confidence,
            "anomaly_score": anomaly_score,
            "risk_score": risk_score,
            "severity": severity.value,
            "description": f"{threat_type} detected with {confidence:.1%} confidence",
            "indicators": indicators,
            "metadata": {
                "detection_method": "automated",
                "rule_matches": len(rule_matches),
                "ml_predictions": len(ml_results)
            }
        }
    
    def _evaluate_rule(self, rule: Dict, features: Dict) -> bool:
        """Evaluate detection rule"""
        conditions = rule.get('conditions', {})
        
        for condition in conditions:
            field = condition['field']
            operator = condition['operator']
            value = condition['value']
            
            if field not in features:
                continue
            
            feature_value = features[field]
            
            if operator == 'equals':
                if feature_value != value:
                    return False
            elif operator == 'greater_than':
                if feature_value <= value:
                    return False
            elif operator == 'less_than':
                if feature_value >= value:
                    return False
            elif operator == 'contains':
                if value not in str(feature_value):
                    return False
        
        return True
    
    def _determine_threat_type(self, rule_matches: List[Dict], ml_results: Dict) -> ThreatType:
        """Determine threat type from detection results"""
        # Check rule matches first
        for match in rule_matches:
            if "threat_type" in match:
                return ThreatType(match["threat_type"])
        
        # Check ML results
        for model_name, result in ml_results.items():
            if result["prediction"] == "threat" and "threat_type" in result:
                return ThreatType(result["threat_type"])
        
        # Default based on common patterns
        return ThreatType.UNKNOWN
    
    def _simulate_ml_prediction(self, features: Dict, model_name: str) -> float:
        """Simulate ML prediction"""
        # Simplified simulation - in production, use real ML models
        base_score = 0.3
        
        # Adjust based on features
        if features.get('bytes_sent', 0) > 1000000:  # Large upload
            base_score += 0.3
        
        if features.get('dest_port') in [443, 80]:  # Web traffic
            base_score += 0.1
        
        if features.get('duration', 0) > 300:  # Long connection
            base_score += 0.2
        
        # Add some randomness
        import random
        base_score += random.uniform(-0.1, 0.1)
        
        return max(0, min(1, base_score))
    
    async def _update_ip_reputation(self, ip_address: str, confidence: float, threat_type: str):
        """Update IP reputation"""
        # Calculate reputation score (negative for threats)
        reputation_score = -confidence
        
        # Get threat category
        category = categorize_threat(threat_type)
        
        # Update in database
        await self.db.update_ip_reputation(
            ip_address, 
            reputation_score,
            {"threat_type": threat_type, "category": category.value}
        )
    
    def _analyze_behavior(self, threat: Dict, related_threats: List[Dict]) -> Dict:
        """Analyze threat behavior"""
        return {
            "pattern": "repeated_offender" if len(related_threats) > 2 else "isolated_incident",
            "frequency": len(related_threats),
            "time_span": self._calculate_time_span(related_threats),
            "escalation": self._check_escalation(related_threats)
        }
    
    def _assess_risk(self, threat: Dict, ip_reputation: Dict, behavior: Dict) -> Dict:
        """Assess overall risk"""
        base_risk = threat['risk_score']
        
        # Adjust based on IP reputation
        if ip_reputation:
            rep_score = ip_reputation['reputation_score']
            if rep_score < -0.5:
                base_risk += 20
            elif rep_score < -0.2:
                base_risk += 10
            elif rep_score > 0.5:
                base_risk -= 10
        
        # Adjust based on behavior
        if behavior['pattern'] == 'repeated_offender':
            base_risk += 15
        
        return {
            "risk_score": min(100, base_risk),
            "risk_level": "critical" if base_risk >= 80 else "high" if base_risk >= 60 else "medium" if base_risk >= 40 else "low",
            "factors": {
                "base_risk": threat['risk_score'],
                "ip_reputation": ip_reputation['reputation_score'] if ip_reputation else 0,
                "behavior_pattern": behavior['pattern']
            }
        }
    
    def _generate_mitigation_recommendations(self, threat: Dict, risk_assessment: Dict) -> List[str]:
        """Generate mitigation recommendations"""
        recommendations = []
        
        threat_type = threat['threat_type']
        risk_level = risk_assessment['risk_level']
        
        if risk_level in ['critical', 'high']:
            recommendations.append(f"Block source IP {threat['source_ip']} immediately")
            recommendations.append("Isolate affected host from network")
        
        if threat_type == ThreatType.DATA_EXFILTRATION:
            recommendations.append("Monitor outbound data transfers")
            recommendations.append("Review access logs for data access")
        elif threat_type == ThreatType.MALWARE_C2:
            recommendations.append("Scan host for malware")
            recommendations.append("Block known C2 domains")
        elif threat_type == ThreatType.RANSOMWARE:
            recommendations.append("Disconnect host immediately")
            recommendations.append("Initiate incident response protocol")
        
        return recommendations
    
    def _calculate_time_span(self, threats: List[Dict]) -> str:
        """Calculate time span of threats"""
        if len(threats) < 2:
            return "N/A"
        
        times = [t['detected_at'] for t in threats if t['detected_at']]
        if len(times) < 2:
            return "N/A"
        
        time_span = max(times) - min(times)
        hours = time_span.total_seconds() / 3600
        
        if hours < 1:
            return f"{int(time_span.total_seconds() / 60)} minutes"
        elif hours < 24:
            return f"{int(hours)} hours"
        else:
            return f"{int(hours / 24)} days"
    
    def _check_escalation(self, threats: List[Dict]) -> bool:
        """Check if threats are escalating"""
        if len(threats) < 2:
            return False
        
        # Check if confidence scores are increasing
        confidences = [t['confidence'] for t in threats]
        return confidences[-1] > confidences[0] * 1.2
    
    def _load_detection_rules(self) -> List[Dict]:
        """Load detection rules"""
        return [
            {
                "id": "rule_001",
                "name": "Large Data Upload",
                "confidence": 0.8,
                "severity": "high",
                "conditions": [
                    {"field": "bytes_sent", "operator": "greater_than", "value": 10000000}
                ]
            },
            {
                "id": "rule_002", 
                "name": "Suspicious Port",
                "confidence": 0.6,
                "severity": "medium",
                "conditions": [
                    {"field": "dest_port", "operator": "equals", "value": 4444}
                ]
            },
            {
                "id": "rule_003",
                "name": "Long Connection",
                "confidence": 0.5,
                "severity": "low",
                "conditions": [
                    {"field": "duration", "operator": "greater_than", "value": 3600}
                ]
            }
        ]
    
    def _load_ml_models(self) -> Dict:
        """Load ML models"""
        return {
            "anomaly_detector": {"type": "isolation_forest", "version": "1.0"},
            "threat_classifier": {"type": "random_forest", "version": "1.0"},
            "behavior_analyzer": {"type": "lstm", "version": "1.0"}
        }
    
    async def _load_baseline_data(self):
        """Load baseline data for comparison"""
        # In production, load historical baseline data
        pass
